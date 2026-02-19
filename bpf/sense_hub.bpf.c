/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/*
 * sense_hub.bpf.c — The organism's sensory nervous system (kernel side).
 *
 * A single BPF program that maintains all sensory counters in one
 * BPF_F_MMAPABLE array. Userspace reads the array via mmap — no syscalls,
 * no context switches. Just a pointer dereference.
 *
 * Counter layout: 16 x u64 = 128 bytes = 2 cache lines on x86_64.
 * Read cost: ~20-50ns (two L3 cache line fetches on Zen 3).
 *
 * Tracepoints attached:
 *   - sock/inet_sock_set_state        TCP state tracking
 *   - syscalls/sys_enter_socket       socket creation (save args)
 *   - syscalls/sys_exit_socket        socket creation (update counters)
 *   - syscalls/sys_exit_openat        file descriptor opened
 *   - syscalls/sys_enter_close        file/socket closed
 *   - syscalls/sys_exit_mmap          memory mapping created
 *   - syscalls/sys_enter_munmap       memory mapping removed
 *   - sched/sched_switch              context switches + wait time
 *   - sched/sched_migrate_task        CPU migrations
 *   - sched/sched_stat_runtime        CPU runtime accumulation
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

/* ─── Constants ────────────────────────────────────────────────────── */

#ifndef BPF_F_MMAPABLE
#define BPF_F_MMAPABLE (1U << 10)
#endif

#define AF_INET     2
#define AF_INET6    10
#define AF_UNIX     1
#define SOCK_STREAM 1
#define SOCK_DGRAM  2
#define IPPROTO_TCP 6
#define TCP_CLOSE   7

/* Socket type tags for the fd tracking map */
#define STYPE_UDP   1
#define STYPE_UNIX  2

/* ─── PID filter (set from userspace via .rodata) ──────────────────── */

const volatile __u32 target_tgid = 0;

static __always_inline bool is_target(void)
{
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    return target_tgid == 0 || tgid == target_tgid;
}

static __always_inline __u32 get_tid(void)
{
    return (__u32)bpf_get_current_pid_tgid();
}

/* ─── Counter indices (MUST match Rust SenseCounters layout) ───────── */

enum sense_idx {
    /* Network (cache line 0: bytes 0-63) */
    NET_TCP_ESTABLISHED = 0,
    NET_TCP_LISTEN      = 1,
    NET_TCP_TIME_WAIT   = 2,
    NET_TCP_CLOSE_WAIT  = 3,
    NET_TCP_OTHER       = 4,
    NET_UDP_ACTIVE      = 5,
    NET_UNIX_ACTIVE     = 6,
    FD_OPEN_OPS         = 7,

    /* Files + Memory + Scheduler (cache line 1: bytes 64-127) */
    FD_CURRENT          = 8,
    MEM_MMAP_COUNT      = 9,
    MEM_MUNMAP_COUNT    = 10,
    MEM_PAGE_FAULTS     = 11,
    SCHED_CTX_SWITCHES  = 12,
    SCHED_MIGRATIONS    = 13,
    SCHED_RUNTIME_NS    = 14,
    SCHED_WAIT_NS       = 15,

    NUM_COUNTERS        = 16,
};

/* ─── The mmapable counter array ────────────────────────────────────── *
 * Userspace mmaps this directly — reads are pointer dereferences.      *
 * BPF programs update via __sync_fetch_and_add (lock xadd on x86).     */

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, NUM_COUNTERS);
    __type(key, __u32);
    __type(value, __u64);
    __uint(map_flags, BPF_F_MMAPABLE);
} counters SEC(".maps");

/* ─── Helper maps (BPF-internal, not exposed to userspace) ──────────── */

/* Track socket FDs: fd → socket_type (STYPE_UDP or STYPE_UNIX).
 * TCP is tracked via inet_sock_set_state, not here. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u8);
} socket_fds SEC(".maps");

/* Temp storage for socket() enter args: tid → {domain, type} */
struct socket_args {
    __u32 domain;
    __u32 type;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, struct socket_args);
} socket_enter SEC(".maps");

/* Sched switch-out timestamps: tid → ktime_ns */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u64);
} switch_ts SEC(".maps");

/* Our thread IDs (populated from userspace for sched_switch tracking) */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u8);
} our_tids SEC(".maps");

/* ─── Atomic counter helpers ────────────────────────────────────────── */

static __always_inline void counter_add(__u32 idx, __u64 delta)
{
    __u64 *val = bpf_map_lookup_elem(&counters, &idx);
    if (val)
        __sync_fetch_and_add(val, delta);
}

static __always_inline void counter_sub(__u32 idx, __u64 delta)
{
    __u64 *val = bpf_map_lookup_elem(&counters, &idx);
    if (val)
        __sync_fetch_and_sub(val, delta);
}

/* ─── TCP state mapping ─────────────────────────────────────────────── */

static __always_inline __u32 tcp_state_to_idx(int state)
{
    switch (state) {
    case 1:  return NET_TCP_ESTABLISHED;  /* TCP_ESTABLISHED */
    case 10: return NET_TCP_LISTEN;       /* TCP_LISTEN */
    case 6:  return NET_TCP_TIME_WAIT;    /* TCP_TIME_WAIT */
    case 8:  return NET_TCP_CLOSE_WAIT;   /* TCP_CLOSE_WAIT */
    default: return NET_TCP_OTHER;
    }
}

/* ═══════════════════════════════════════════════════════════════════════
 * TRACEPOINT PROGRAMS
 * ═══════════════════════════════════════════════════════════════════════ */

/* ─── 1. TCP state transitions ──────────────────────────────────────── *
 * Fires on every TCP state change system-wide. We soft-filter by PID   *
 * when in process context, but accept softirq-context events (where    *
 * current->tgid is the interrupted task, not the socket owner).        */

SEC("tracepoint/sock/inet_sock_set_state")
int sense_tcp_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
    int oldstate = ctx->oldstate;
    int newstate = ctx->newstate;

    /* Only TCP */
    if (ctx->protocol != IPPROTO_TCP)
        return 0;

    /* Soft PID filter: skip non-target when we can identify the caller.
     * tgid=0 means kernel/softirq context — let those through. */
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (target_tgid != 0 && tgid != target_tgid && tgid != 0)
        return 0;

    /* Decrement old state counter (TCP_CLOSE = socket birth/death, skip) */
    if (oldstate != TCP_CLOSE) {
        __u32 old_idx = tcp_state_to_idx(oldstate);
        counter_sub(old_idx, 1);
    }

    /* Increment new state counter */
    if (newstate != TCP_CLOSE) {
        __u32 new_idx = tcp_state_to_idx(newstate);
        counter_add(new_idx, 1);
    }

    return 0;
}

/* ─── 2. Socket creation (enter) — save args ───────────────────────── */

SEC("tracepoint/syscalls/sys_enter_socket")
int sense_socket_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    __u32 tid = get_tid();
    struct socket_args args = {
        .domain = (__u32)ctx->args[0],
        .type   = (__u32)ctx->args[1] & 0xFF, /* mask out SOCK_NONBLOCK etc */
    };
    bpf_map_update_elem(&socket_enter, &tid, &args, BPF_ANY);
    return 0;
}

/* ─── 3. Socket creation (exit) — update counters ──────────────────── */

SEC("tracepoint/syscalls/sys_exit_socket")
int sense_socket_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    __u32 tid = get_tid();
    struct socket_args *args = bpf_map_lookup_elem(&socket_enter, &tid);
    if (!args)
        return 0;

    struct socket_args local = *args;
    bpf_map_delete_elem(&socket_enter, &tid);

    long fd = ctx->ret;
    if (fd < 0)
        return 0;

    /* Classify socket and track in socket_fds */
    __u32 ufd = (__u32)fd;
    if (local.domain == AF_INET || local.domain == AF_INET6) {
        if (local.type == SOCK_DGRAM) {
            /* UDP */
            __u8 stype = STYPE_UDP;
            bpf_map_update_elem(&socket_fds, &ufd, &stype, BPF_ANY);
            counter_add(NET_UDP_ACTIVE, 1);
        }
        /* TCP tracked by inet_sock_set_state, not here */
    } else if (local.domain == AF_UNIX) {
        __u8 stype = STYPE_UNIX;
        bpf_map_update_elem(&socket_fds, &ufd, &stype, BPF_ANY);
        counter_add(NET_UNIX_ACTIVE, 1);
    }

    /* Every socket is also an fd */
    counter_add(FD_CURRENT, 1);
    counter_add(FD_OPEN_OPS, 1);

    return 0;
}

/* ─── 4. File open (openat exit) ────────────────────────────────────── */

SEC("tracepoint/syscalls/sys_exit_openat")
int sense_openat_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    if (ctx->ret >= 0) {
        counter_add(FD_CURRENT, 1);
        counter_add(FD_OPEN_OPS, 1);
    }

    return 0;
}

/* ─── 5. File/socket close ──────────────────────────────────────────── *
 * On Linux, close() almost always succeeds. Even on EINTR the fd is    *
 * released. Safe to decrement on sys_enter (before the actual close).  */

SEC("tracepoint/syscalls/sys_enter_close")
int sense_close_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    __u32 fd = (__u32)ctx->args[0];

    /* Decrement current fd count */
    counter_sub(FD_CURRENT, 1);

    /* Check if this fd was a tracked socket */
    __u8 *stype = bpf_map_lookup_elem(&socket_fds, &fd);
    if (stype) {
        __u8 t = *stype;
        bpf_map_delete_elem(&socket_fds, &fd);
        if (t == STYPE_UDP)
            counter_sub(NET_UDP_ACTIVE, 1);
        else if (t == STYPE_UNIX)
            counter_sub(NET_UNIX_ACTIVE, 1);
    }

    return 0;
}

/* ─── 6. Memory map (mmap exit) ─────────────────────────────────────── */

SEC("tracepoint/syscalls/sys_exit_mmap")
int sense_mmap_exit(struct trace_event_raw_sys_exit *ctx)
{
    if (!is_target())
        return 0;

    /* ret >= 0 means success (mapped address); negative = -errno */
    if (ctx->ret >= 0)
        counter_add(MEM_MMAP_COUNT, 1);

    return 0;
}

/* ─── 7. Memory unmap ───────────────────────────────────────────────── */

SEC("tracepoint/syscalls/sys_enter_munmap")
int sense_munmap_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_target())
        return 0;

    counter_add(MEM_MUNMAP_COUNT, 1);
    return 0;
}

/* ─── 8. Page faults ────────────────────────────────────────────────── *
 * NOTE: exceptions/page_fault_user uses arch-specific event class with  *
 * no dedicated struct in vmlinux.h. Page fault counter is seeded from   *
 * /proc/self/stat (field 10: minflt) at init and not tracked live.      *
 * MEM_PAGE_FAULTS slot reserved for future kprobe-based tracking.       */

/* ─── 9. Context switches (sched_switch) ────────────────────────────── *
 * When prev is our thread: switched OUT → save timestamp, count switch. *
 * When next is our thread: switched IN  → compute wait time.           */

SEC("tracepoint/sched/sched_switch")
int sense_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
    __u64 now = bpf_ktime_get_ns();
    __u32 prev_pid = ctx->prev_pid;
    __u32 next_pid = ctx->next_pid;

    /* Switched OUT: one of our threads got preempted/yielded */
    __u8 *is_prev = bpf_map_lookup_elem(&our_tids, &prev_pid);
    if (is_prev) {
        counter_add(SCHED_CTX_SWITCHES, 1);
        bpf_map_update_elem(&switch_ts, &prev_pid, &now, BPF_ANY);
    }

    /* Switched IN: one of our threads resumed */
    __u8 *is_next = bpf_map_lookup_elem(&our_tids, &next_pid);
    if (is_next) {
        __u64 *ts = bpf_map_lookup_elem(&switch_ts, &next_pid);
        if (ts && *ts > 0) {
            __u64 wait = now - *ts;
            counter_add(SCHED_WAIT_NS, wait);
            __u64 zero = 0;
            bpf_map_update_elem(&switch_ts, &next_pid, &zero, BPF_ANY);
        }
    }

    return 0;
}

/* ─── 10. CPU migrations ────────────────────────────────────────────── */

SEC("tracepoint/sched/sched_migrate_task")
int sense_migrate(struct trace_event_raw_sched_migrate_task *ctx)
{
    __u32 pid = ctx->pid;
    __u8 *is_ours = bpf_map_lookup_elem(&our_tids, &pid);
    if (is_ours)
        counter_add(SCHED_MIGRATIONS, 1);

    return 0;
}

/* ─── 11. CPU runtime accumulation ──────────────────────────────────── */

SEC("tracepoint/sched/sched_stat_runtime")
int sense_runtime(struct trace_event_raw_sched_stat_runtime *ctx)
{
    if (!is_target())
        return 0;

    __u64 runtime = ctx->runtime;
    counter_add(SCHED_RUNTIME_NS, runtime);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";

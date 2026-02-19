/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/* Common definitions shared across all deep-inspector BPF programs. */

#ifndef __DEEP_INSPECTOR_COMMON_H
#define __DEEP_INSPECTOR_COMMON_H

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

/* ─── Target PID filter (set from userspace via .rodata rewrite) ──────── */

const volatile __u32 target_tgid = 0;

/* ─── Shared constants ────────────────────────────────────────────────── */

#define MAX_STACK_DEPTH  127
#define MAX_ENTRIES      65536
#define MAX_STACKS       16384

/* ─── Off-CPU types (shared between BPF and userspace via aya maps) ──── */

struct offcpu_key {
    __s32 stack_id;
    __u32 tid;
};

struct offcpu_val {
    __u64 total_ns;
    __u64 count;
    __u64 max_ns;
};

/* ─── Syscall latency types ──────────────────────────────────────────── */

struct syscall_stats {
    __u64 count;
    __u64 total_ns;
    __u64 max_ns;
    __u64 min_ns;
};

/* ─── Lock contention types ──────────────────────────────────────────── */

struct lock_key {
    __u64 addr;      /* futex address (userspace VA) */
    __s32 stack_id;  /* stack trace at contention point */
    __u32 _pad;
};

struct lock_val {
    __u64 total_wait_ns;
    __u64 count;
    __u64 max_wait_ns;
};

/* ─── Page fault types ───────────────────────────────────────────────── */

struct fault_key {
    __s32 stack_id;
    __u32 tid;
};

struct fault_val {
    __u64 count;
    __u64 major_count;
};

/* ─── Helper: check if current task belongs to our target process ───── */

static __always_inline bool is_target(void)
{
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    return tgid == target_tgid;
}

static __always_inline __u32 get_tid(void)
{
    return (__u32)bpf_get_current_pid_tgid();
}

#endif /* __DEEP_INSPECTOR_COMMON_H */

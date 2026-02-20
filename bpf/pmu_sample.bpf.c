/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/*
 * pmu_sample.bpf.c — Zero-copy PMU sample capture via BPF perf_event programs.
 *
 * Attaches to hardware PMU counter overflows (LLC miss, branch miss, DTLB miss).
 * On every overflow, captures the instruction pointer and writes it to a shared
 * BPF_F_MMAPABLE circular buffer. Userspace reads via volatile mmap — no syscalls.
 *
 * This replaces the perf_event ring buffer path for rare events where period=1
 * captures literally every single hardware event with zero statistical compromise.
 *
 * Three entry points, one shared buffer:
 *   pmu_llc    (event_type=2) — Last-Level Cache miss
 *   pmu_branch (event_type=3) — Branch misprediction
 *   pmu_dtlb   (event_type=4) — Data TLB miss
 *
 * Cycles (event_type=0) and L1D misses (event_type=1) stay on the perf_event2
 * ring buffer path — they're too frequent for BPF overhead.
 */

#include "common.h"

/* ─── Shared mmapable circular buffer for all PMU sample events ──────── */

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_MMAPABLE);
    __type(key, __u32);
    __type(value, struct pmu_sample_timeline);
} pmu_sample_buf SEC(".maps");

/* ─── Common emission logic (inlined into each entry point) ──────────── */

/*
 * Write one PMU sample to the circular buffer.
 *
 * Protocol (identical to timeline events):
 * 1. Atomic write_idx increment claims a slot
 * 2. Payload fields written first (ip, tid, event_type)
 * 3. ts_ns written LAST — non-zero signals completion to reader
 *
 * Runs in NMI context — only BPF helpers safe in NMI are used.
 */
static __always_inline int emit_pmu_sample(struct bpf_perf_event_data *ctx, __u8 etype)
{
    /* Filter: only our process */
    if (!is_target())
        return 0;

    /* Instruction pointer from the interrupted context */
    __u64 ip = ctx->regs.ip;

    /* Skip kernel-space IPs (above canonical boundary) */
    if (ip >= 0xFFFF800000000000ULL)
        return 0;

    /* Look up the shared circular buffer */
    __u32 zero = 0;
    struct pmu_sample_timeline *tl = bpf_map_lookup_elem(&pmu_sample_buf, &zero);
    if (!tl)
        return 0;

    /* Atomically claim a slot */
    __u64 idx = __sync_fetch_and_add(&tl->hdr.write_idx, 1);
    __u32 slot = (__u32)(idx & PMU_SAMPLE_MASK);

    /* Bounds check satisfies verifier (always true due to mask) */
    if (slot < PMU_SAMPLE_CAPACITY) {
        tl->events[slot].ip = ip;
        tl->events[slot].tid = get_tid();
        tl->events[slot].event_type = etype;
        /* ts_ns LAST — completion marker (x86_64 TSO ordering) */
        tl->events[slot].ts_ns = bpf_ktime_get_ns();
    }

    return 0;
}

/* ─── Entry points (one per PMU event type) ──────────────────────────── */

SEC("perf_event")
int pmu_llc(struct bpf_perf_event_data *ctx)
{
    return emit_pmu_sample(ctx, 2);  /* LLC miss */
}

SEC("perf_event")
int pmu_branch(struct bpf_perf_event_data *ctx)
{
    return emit_pmu_sample(ctx, 3);  /* Branch miss */
}

SEC("perf_event")
int pmu_dtlb(struct bpf_perf_event_data *ctx)
{
    return emit_pmu_sample(ctx, 4);  /* DTLB miss */
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";

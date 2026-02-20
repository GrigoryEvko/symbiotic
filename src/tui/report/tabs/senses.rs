//! Senses tab -- organism identity, memory maps, files, network, scheduler,
//! BPF zero-copy counters, and health awareness.
//!
//! Displays the full organism self-awareness state from the SensorySnapshot,
//! including all 96 BPF counters grouped by subsystem with color-coded
//! anomaly highlighting.

use ratatui::text::{Line, Span};
use crate::display::{format_bytes, format_number};
use crate::tui::report::data::ReportData;
use crate::tui::report::style::*;

/// Format nanoseconds into human-readable duration.
fn format_ns(ns: u64) -> String {
    if ns == 0 {
        return "0".to_string();
    }
    if ns < 1_000 {
        format!("{}ns", ns)
    } else if ns < 1_000_000 {
        format!("{:.1}us", ns as f64 / 1_000.0)
    } else if ns < 1_000_000_000 {
        format!("{:.2}ms", ns as f64 / 1_000_000.0)
    } else {
        format!("{:.2}s", ns as f64 / 1_000_000_000.0)
    }
}

/// Format a rate (events per second).
fn format_rate(count: u64, duration_secs: f64) -> String {
    if duration_secs <= 0.0 || count == 0 {
        return "0/s".to_string();
    }
    let rate = count as f64 / duration_secs;
    if rate < 1.0 {
        format!("{:.2}/s", rate)
    } else if rate < 1_000.0 {
        format!("{:.0}/s", rate)
    } else if rate < 1_000_000.0 {
        format!("{:.1}K/s", rate / 1_000.0)
    } else {
        format!("{:.1}M/s", rate / 1_000_000.0)
    }
}

pub fn build(data: &ReportData, _width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(120);
    let duration_secs = data.duration.as_secs_f64();

    let senses = match data.snapshot.sensory_snapshot.as_ref() {
        Some(s) => s,
        None => {
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "  No sensory data available.",
                dim_style(),
            ));
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "  The sensory system captures the organism's self-awareness",
                dim_style(),
            ));
            lines.push(Line::styled(
                "  via 96 BPF counters (zero-copy, <50ns per snapshot).",
                dim_style(),
            ));
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "  Possible reasons:",
                label_style(),
            ));
            lines.push(Line::styled(
                "    - eBPF feature not enabled (compile with --features ebpf)",
                dim_style(),
            ));
            lines.push(Line::styled(
                "    - Not running as root (BPF requires CAP_BPF/CAP_SYS_ADMIN)",
                dim_style(),
            ));
            lines.push(Line::styled(
                "    - Kernel too old (requires 5.7+ for BPF_F_MMAPABLE)",
                dim_style(),
            ));
            lines.push(Line::styled(
                "    - Profiling not started (call BenchProfiler::start())",
                dim_style(),
            ));
            return lines;
        }
    };

    // ── Identity ─────────────────────────────────────────────────────
    lines.push(Line::styled("  ORGANISM IDENTITY", header_style()));
    lines.push(Line::raw(""));

    let id = &senses.identity;
    let exe_short = id.exe.rsplit('/').next().unwrap_or(&id.exe);
    lines.push(Line::from(vec![
        Span::styled("  Process:  ", label_style()),
        Span::styled(exe_short.to_string(), value_style()),
        Span::styled(
            format!("  pid={}  uid={}  gid={}", id.pid, id.uid, id.gid),
            dim_style(),
        ),
    ]));

    lines.push(Line::from(vec![
        Span::styled("  Threads:  ", label_style()),
        Span::styled(format_number(id.threads as u64), value_style()),
        Span::styled(
            format!("  seccomp={}  cgroup={}", id.seccomp, short_cgroup(&id.cgroup)),
            dim_style(),
        ),
    ]));

    if !id.cpus_allowed.is_empty() {
        lines.push(Line::from(vec![
            Span::styled("  Affinity: ", label_style()),
            Span::raw(format!(
                "CPUs=[{}]  Mem=[{}]",
                id.cpus_allowed,
                if id.mems_allowed.is_empty() { "all" } else { &id.mems_allowed }
            )),
        ]));
    }

    if !id.capabilities.is_empty() && id.capabilities != "0000000000000000" {
        lines.push(Line::from(vec![
            Span::styled("  Caps:     ", label_style()),
            Span::styled(id.capabilities.clone(), dim_style()),
        ]));
    }
    lines.push(Line::raw(""));

    // ── Memory Layout ────────────────────────────────────────────────
    lines.push(Line::styled("  MEMORY LAYOUT", header_style()));
    lines.push(Line::raw(""));

    let mem = &senses.memory;
    let agg = &mem.aggregate;

    // Show aggregate memory stats when available (from /proc/self/smaps_rollup)
    if agg.rss_bytes > 0 {
        lines.push(Line::from(vec![
            Span::styled("  RSS: ", label_style()),
            Span::styled(format_bytes(agg.rss_bytes), value_style()),
            Span::raw(format!(
                "  PSS: {}  Swap: {}  Anon: {}  Private dirty: {}",
                format_bytes(agg.pss_bytes),
                format_bytes(agg.swap_bytes),
                format_bytes(agg.anonymous_bytes),
                format_bytes(agg.private_dirty_bytes),
            )),
        ]));
    }

    lines.push(Line::raw(format!(
        "  {} mappings, {} total virtual",
        format_number(mem.num_mappings as u64),
        format_bytes(mem.total_virtual_bytes),
    )));

    for cat in mem.by_category.iter().take(6) {
        lines.push(Line::raw(format!(
            "    {:<12} {} ({} regions, largest {})",
            format!("{}:", cat.category),
            format_bytes(cat.total_bytes),
            cat.count,
            format_bytes(cat.largest_bytes),
        )));
    }
    lines.push(Line::raw(""));

    // ── Memory Pressure (BPF counters) ───────────────────────────────
    let has_mem_counters = mem.page_faults_minor > 0
        || mem.page_faults_major > 0
        || mem.brk_calls > 0
        || mem.direct_reclaim_count > 0
        || mem.rss_anon_bytes > 0;

    if has_mem_counters {
        lines.push(Line::styled("  MEMORY PRESSURE (BPF)", header_style()));
        lines.push(Line::raw(""));

        // Page faults -- major faults get red (they hit disk)
        let minor_style = if mem.page_faults_minor > 100_000 { warn_style() } else { dim_style() };
        let major_style = if mem.page_faults_major > 0 { bad_style() } else { dim_style() };

        lines.push(Line::from(vec![
            Span::styled("  Page faults:  ", label_style()),
            Span::styled(format!("{} minor", format_number(mem.page_faults_minor)), minor_style),
            Span::raw("  "),
            Span::styled(format!("{} major", format_number(mem.page_faults_major)), major_style),
            Span::styled(
                format!(
                    "  ({}  {})",
                    format_rate(mem.page_faults_minor, duration_secs),
                    if mem.page_faults_major > 0 {
                        format!("{} major/s", format_rate(mem.page_faults_major, duration_secs))
                    } else {
                        String::new()
                    }
                ),
                dim_style(),
            ),
        ]));

        if mem.brk_calls > 0 {
            lines.push(Line::from(vec![
                Span::styled("  Heap growth:  ", label_style()),
                Span::raw(format!("{} brk() calls", format_number(mem.brk_calls))),
            ]));
        }

        // RSS from rss_stat tracepoint
        if mem.rss_anon_bytes > 0 || mem.rss_file_bytes > 0 {
            lines.push(Line::from(vec![
                Span::styled("  RSS (live):   ", label_style()),
                Span::raw(format!(
                    "anon={}  file={}  shmem={}  swap_ent={}",
                    format_bytes(mem.rss_anon_bytes),
                    format_bytes(mem.rss_file_bytes),
                    format_bytes(mem.rss_shmem_bytes),
                    format_number(mem.rss_swap_entries),
                )),
            ]));
        }

        // Direct reclaim is always bad -- kernel stalling our threads
        if mem.direct_reclaim_count > 0 {
            lines.push(Line::from(vec![
                Span::styled("  Direct reclaim: ", label_style()),
                Span::styled(
                    format!(
                        "{} stalls, {} total",
                        format_number(mem.direct_reclaim_count),
                        format_ns(mem.direct_reclaim_ns),
                    ),
                    bad_style(),
                ),
            ]));
        }

        if mem.swap_out_pages > 0 {
            lines.push(Line::from(vec![
                Span::styled("  Swap out:     ", label_style()),
                Span::styled(
                    format!("{} pages", format_number(mem.swap_out_pages)),
                    bad_style(),
                ),
            ]));
        }

        // THP, NUMA, compaction, fragmentation
        let has_advanced = mem.thp_collapse_ok > 0
            || mem.thp_collapse_fail > 0
            || mem.numa_migrate_pages > 0
            || mem.compaction_stalls > 0
            || mem.extfrag_events > 0;

        if has_advanced {
            lines.push(Line::from(vec![
                Span::styled("  THP:          ", label_style()),
                Span::raw(format!(
                    "{} collapsed, {} failed",
                    format_number(mem.thp_collapse_ok),
                    format_number(mem.thp_collapse_fail),
                )),
            ]));

            if mem.numa_migrate_pages > 0 {
                lines.push(Line::from(vec![
                    Span::styled("  NUMA migrate: ", label_style()),
                    Span::styled(
                        format!("{} pages", format_number(mem.numa_migrate_pages)),
                        warn_style(),
                    ),
                ]));
            }

            if mem.compaction_stalls > 0 {
                lines.push(Line::from(vec![
                    Span::styled("  Compaction:   ", label_style()),
                    Span::styled(
                        format!("{} stalls", format_number(mem.compaction_stalls)),
                        warn_style(),
                    ),
                ]));
            }

            if mem.extfrag_events > 0 {
                lines.push(Line::from(vec![
                    Span::styled("  Ext. frag:    ", label_style()),
                    Span::raw(format!("{} events", format_number(mem.extfrag_events))),
                ]));
            }
        }

        lines.push(Line::raw(""));
    }

    // ── File Descriptors + I/O ───────────────────────────────────────
    lines.push(Line::styled("  FILE DESCRIPTORS + I/O", header_style()));
    lines.push(Line::raw(""));

    let files = &senses.files;
    let io = &files.io_counters;

    lines.push(Line::from(vec![
        Span::styled("  Open FDs:     ", label_style()),
        Span::styled(format_number(files.summary.total as u64), value_style()),
        Span::styled(
            format!(
                "  ({} files, {} sockets, {} pipes, {} epoll/event, {} other)",
                files.summary.regular_files,
                files.summary.sockets,
                files.summary.pipes,
                files.summary.epoll_event,
                files.summary.other,
            ),
            dim_style(),
        ),
    ]));

    // VFS-level I/O
    if io.read_bytes > 0 || io.write_bytes > 0 {
        lines.push(Line::from(vec![
            Span::styled("  VFS I/O:      ", label_style()),
            Span::raw(format!(
                "read {}  written {}",
                format_bytes(io.read_bytes),
                format_bytes(io.write_bytes),
            )),
            Span::styled(
                format!(
                    "  ({} rd ops, {} wr ops)",
                    format_number(io.read_syscalls),
                    format_number(io.write_syscalls),
                ),
                dim_style(),
            ),
        ]));

        if duration_secs > 0.0 {
            lines.push(Line::from(vec![
                Span::styled("  Throughput:   ", label_style()),
                Span::raw(format!(
                    "read {}/s  write {}/s",
                    format_bytes((io.read_bytes as f64 / duration_secs) as u64),
                    format_bytes((io.write_bytes as f64 / duration_secs) as u64),
                )),
            ]));
        }
    }

    // Disk-level I/O (block layer, BPF only)
    if io.disk_io_count > 0 {
        let avg_latency = if io.disk_io_count > 0 {
            io.disk_io_latency_ns / io.disk_io_count
        } else {
            0
        };
        let lat_style = if avg_latency > 10_000_000 {
            bad_style() // >10ms average is bad
        } else if avg_latency > 1_000_000 {
            warn_style() // >1ms is concerning
        } else {
            dim_style()
        };

        lines.push(Line::from(vec![
            Span::styled("  Disk I/O:     ", label_style()),
            Span::raw(format!(
                "{} requests, read {} write {}",
                format_number(io.disk_io_count),
                format_bytes(io.disk_read_bytes),
                format_bytes(io.disk_write_bytes),
            )),
        ]));
        lines.push(Line::from(vec![
            Span::styled("  Disk latency: ", label_style()),
            Span::styled(
                format!("{} total, {} avg", format_ns(io.disk_io_latency_ns), format_ns(avg_latency)),
                lat_style,
            ),
        ]));
    }

    // Page cache and readahead
    if io.page_cache_misses > 0 || io.readahead_pages > 0 {
        lines.push(Line::from(vec![
            Span::styled("  Page cache:   ", label_style()),
            Span::raw(format!(
                "{} misses, {} readahead pages",
                format_number(io.page_cache_misses),
                format_number(io.readahead_pages),
            )),
        ]));
    }

    if io.write_throttle_jiffies > 0 {
        lines.push(Line::from(vec![
            Span::styled("  Write throttle: ", label_style()),
            Span::styled(
                format!("{} jiffies (dirty page backpressure)", format_number(io.write_throttle_jiffies)),
                warn_style(),
            ),
        ]));
    }
    lines.push(Line::raw(""));

    // ── Network ──────────────────────────────────────────────────────
    let net = &senses.network;
    let ns = &net.summary;
    let has_network = ns.tcp_established > 0
        || ns.tcp_listen > 0
        || ns.udp_count > 0
        || ns.unix_count > 0
        || ns.tx_bytes > 0
        || ns.rx_bytes > 0;

    if has_network {
        lines.push(Line::styled("  NETWORK", header_style()));
        lines.push(Line::raw(""));

        lines.push(Line::from(vec![
            Span::styled("  Sockets:      ", label_style()),
            Span::raw(format!(
                "{} established, {} listen, {} time_wait, {} other, {} UDP, {} UNIX",
                ns.tcp_established,
                ns.tcp_listen,
                ns.tcp_time_wait,
                ns.tcp_other,
                ns.udp_count,
                ns.unix_count,
            )),
        ]));

        if ns.tx_bytes > 0 || ns.rx_bytes > 0 {
            lines.push(Line::from(vec![
                Span::styled("  Traffic:      ", label_style()),
                Span::raw(format!(
                    "TX {} ({}/s)  RX {} ({}/s)",
                    format_bytes(ns.tx_bytes),
                    format_bytes((ns.tx_bytes as f64 / duration_secs.max(0.001)) as u64),
                    format_bytes(ns.rx_bytes),
                    format_bytes((ns.rx_bytes as f64 / duration_secs.max(0.001)) as u64),
                )),
            ]));
        }

        if ns.total_tx_queued > 0 || ns.total_rx_queued > 0 {
            lines.push(Line::from(vec![
                Span::styled("  Queued:       ", label_style()),
                Span::raw(format!(
                    "TX={}  RX={}",
                    format_bytes(ns.total_tx_queued),
                    format_bytes(ns.total_rx_queued),
                )),
            ]));
        }

        // Network health (BPF only)
        let has_health = ns.tcp_retransmit_count > 0
            || ns.tcp_rst_sent > 0
            || ns.tcp_error_count > 0
            || ns.skb_drop_count > 0;

        if has_health {
            let retx_style = if ns.tcp_retransmit_count > 100 { bad_style() }
                else if ns.tcp_retransmit_count > 0 { warn_style() }
                else { dim_style() };

            lines.push(Line::from(vec![
                Span::styled("  Health:       ", label_style()),
                Span::styled(
                    format!("{} retransmits", format_number(ns.tcp_retransmit_count)),
                    retx_style,
                ),
                Span::raw(format!(
                    "  {} RSTs  {} errors  {} drops",
                    format_number(ns.tcp_rst_sent),
                    format_number(ns.tcp_error_count),
                    format_number(ns.skb_drop_count),
                )),
            ]));
        }

        // TCP performance (BPF only)
        if ns.tcp_min_srtt_us > 0 || ns.tcp_max_srtt_us > 0 {
            lines.push(Line::from(vec![
                Span::styled("  TCP RTT:      ", label_style()),
                Span::raw(format!(
                    "min={}us  max={}us  cwnd={}  loss={}",
                    format_number(ns.tcp_min_srtt_us),
                    format_number(ns.tcp_max_srtt_us),
                    format_number(ns.tcp_last_cwnd),
                    format_number(ns.tcp_cong_loss),
                )),
            ]));
        }

        lines.push(Line::raw(""));
    }

    // ── Scheduler ────────────────────────────────────────────────────
    lines.push(Line::styled("  SCHEDULER", header_style()));
    lines.push(Line::raw(""));

    let sched = &senses.scheduler;
    let ps = &sched.process;

    // Context switches -- high involuntary = contention
    let invol_style = if ps.involuntary_switches > 10_000 { warn_style() } else { dim_style() };
    lines.push(Line::from(vec![
        Span::styled("  Ctx switches: ", label_style()),
        Span::raw(format!("{} voluntary", format_number(ps.voluntary_switches))),
        Span::raw("  "),
        Span::styled(
            format!("{} involuntary", format_number(ps.involuntary_switches)),
            invol_style,
        ),
        Span::styled(
            format!(
                "  ({}  {})",
                format_rate(ps.voluntary_switches, duration_secs),
                format_rate(ps.involuntary_switches, duration_secs),
            ),
            dim_style(),
        ),
    ]));

    if ps.nr_migrations > 0 {
        let mig_style = if ps.nr_migrations > 1_000 { warn_style() } else { dim_style() };
        lines.push(Line::from(vec![
            Span::styled("  Migrations:   ", label_style()),
            Span::styled(
                format!("{} ({})", format_number(ps.nr_migrations), format_rate(ps.nr_migrations, duration_secs)),
                mig_style,
            ),
        ]));
    }

    if !ps.policy.is_empty() {
        lines.push(Line::from(vec![
            Span::styled("  Policy:       ", label_style()),
            Span::raw(format!("{}  nice={}", ps.policy, ps.nice)),
        ]));
    }

    // CPU time breakdown
    if ps.run_time_ns > 0 {
        let total = ps.run_time_ns + ps.wait_time_ns;
        let run_pct = if total > 0 { ps.run_time_ns as f64 / total as f64 * 100.0 } else { 0.0 };
        lines.push(Line::from(vec![
            Span::styled("  CPU time:     ", label_style()),
            Span::raw(format!(
                "run={}  wait={}  ({:.1}% on CPU)",
                format_ns(ps.run_time_ns),
                format_ns(ps.wait_time_ns),
                run_pct,
            )),
        ]));
    }

    // Sleep/iowait/blocked breakdown (BPF only, from schedstats tracepoints)
    if ps.sleep_ns > 0 || ps.iowait_ns > 0 || ps.blocked_ns > 0 {
        let iowait_style = if ps.iowait_ns > 100_000_000 { warn_style() } else { dim_style() };
        let blocked_style = if ps.blocked_ns > 100_000_000 { warn_style() } else { dim_style() };

        lines.push(Line::from(vec![
            Span::styled("  Off-CPU:      ", label_style()),
            Span::raw(format!("sleep={}", format_ns(ps.sleep_ns))),
            Span::raw("  "),
            Span::styled(format!("iowait={}", format_ns(ps.iowait_ns)), iowait_style),
            Span::raw("  "),
            Span::styled(format!("blocked={}", format_ns(ps.blocked_ns)), blocked_style),
        ]));
    }

    // Wakeups
    if ps.wakeups_received > 0 || ps.wakeups_sent > 0 {
        lines.push(Line::from(vec![
            Span::styled("  Wakeups:      ", label_style()),
            Span::raw(format!(
                "{} received  {} sent",
                format_number(ps.wakeups_received),
                format_number(ps.wakeups_sent),
            )),
        ]));
    }

    // Thread lifecycle
    if ps.threads_created > 0 || ps.threads_exited > 0 {
        lines.push(Line::from(vec![
            Span::styled("  Threads:      ", label_style()),
            Span::raw(format!(
                "{} created  {} exited",
                format_number(ps.threads_created),
                format_number(ps.threads_exited),
            )),
        ]));
    }

    if ps.cpu_freq_changes > 0 {
        lines.push(Line::from(vec![
            Span::styled("  Freq changes: ", label_style()),
            Span::raw(format_number(ps.cpu_freq_changes)),
        ]));
    }
    lines.push(Line::raw(""));

    // ── Contention ───────────────────────────────────────────────────
    let has_contention = ps.futex_wait_count > 0
        || ps.kernel_lock_count > 0
        || ps.softirq_stolen_ns > 0;

    if has_contention {
        lines.push(Line::styled("  CONTENTION", header_style()));
        lines.push(Line::raw(""));

        if ps.futex_wait_count > 0 {
            let avg_futex = if ps.futex_wait_count > 0 {
                ps.futex_wait_ns / ps.futex_wait_count
            } else {
                0
            };
            let futex_style = if avg_futex > 1_000_000 { bad_style() }
                else if avg_futex > 100_000 { warn_style() }
                else { dim_style() };

            lines.push(Line::from(vec![
                Span::styled("  Futex waits:  ", label_style()),
                Span::styled(
                    format!(
                        "{} waits, {} total, {} avg",
                        format_number(ps.futex_wait_count),
                        format_ns(ps.futex_wait_ns),
                        format_ns(avg_futex),
                    ),
                    futex_style,
                ),
            ]));
        }

        if ps.kernel_lock_count > 0 {
            let avg_lock = if ps.kernel_lock_count > 0 {
                ps.kernel_lock_ns / ps.kernel_lock_count
            } else {
                0
            };
            let lock_style = if avg_lock > 1_000_000 { bad_style() }
                else if avg_lock > 100_000 { warn_style() }
                else { dim_style() };

            lines.push(Line::from(vec![
                Span::styled("  Kernel locks: ", label_style()),
                Span::styled(
                    format!(
                        "{} contentions, {} total, {} avg",
                        format_number(ps.kernel_lock_count),
                        format_ns(ps.kernel_lock_ns),
                        format_ns(avg_lock),
                    ),
                    lock_style,
                ),
            ]));
        }

        if ps.softirq_stolen_ns > 0 {
            let stolen_style = if ps.softirq_stolen_ns > 10_000_000 { warn_style() } else { dim_style() };
            lines.push(Line::from(vec![
                Span::styled("  Softirq steal:", label_style()),
                Span::styled(
                    format!(" {} stolen by interrupt handlers", format_ns(ps.softirq_stolen_ns)),
                    stolen_style,
                ),
            ]));
        }

        lines.push(Line::raw(""));
    }

    // Top threads by wait%
    let top_waiters: Vec<_> = sched
        .threads
        .iter()
        .filter(|t| t.wait_percent > 10.0)
        .take(5)
        .collect();

    if !top_waiters.is_empty() {
        lines.push(Line::styled("  HIGH-WAIT THREADS", header_style()));
        lines.push(Line::raw(""));
        for t in &top_waiters {
            let tw_style = if t.wait_percent > 80.0 { bad_style() }
                else if t.wait_percent > 50.0 { warn_style() }
                else { dim_style() };
            lines.push(Line::from(vec![
                Span::raw(format!("    tid={:<6} ", t.tid)),
                Span::styled(format!("{:<20}", t.name), label_style()),
                Span::styled(format!("{:.0}% wait", t.wait_percent), tw_style),
                Span::styled(
                    format!("  run={}  wait={}", format_ns(t.run_time_ns), format_ns(t.wait_time_ns)),
                    dim_style(),
                ),
            ]));
        }
        lines.push(Line::raw(""));
    }

    // ── Health / Reliability ─────────────────────────────────────────
    let health = &senses.health;
    let has_health_data = health.signal_fatal_count > 0
        || health.oom_kills_system > 0
        || health.oom_kill_us > 0
        || health.reclaim_stall_loops > 0
        || health.thermal_max_trip > 0
        || health.mce_count > 0
        || health.signal_last_signo > 0;

    if has_health_data {
        lines.push(Line::styled("  HEALTH / RELIABILITY", header_style()));
        lines.push(Line::raw(""));

        if health.signal_fatal_count > 0 {
            lines.push(Line::from(vec![
                Span::styled("  Fatal signals:  ", label_style()),
                Span::styled(
                    format!("{} (last signo={})", format_number(health.signal_fatal_count), health.signal_last_signo),
                    bad_style(),
                ),
            ]));
        } else if health.signal_last_signo > 0 {
            lines.push(Line::from(vec![
                Span::styled("  Last signal:    ", label_style()),
                Span::raw(format!("signo={}", health.signal_last_signo)),
            ]));
        }

        if health.oom_kill_us > 0 {
            lines.push(Line::from(vec![
                Span::styled("  OOM VICTIM:     ", label_style()),
                Span::styled("THIS PROCESS WAS OOM-KILLED", bad_style()),
            ]));
        }

        if health.oom_kills_system > 0 {
            lines.push(Line::from(vec![
                Span::styled("  OOM kills:      ", label_style()),
                Span::styled(
                    format!("{} system-wide", format_number(health.oom_kills_system)),
                    bad_style(),
                ),
            ]));
        }

        if health.reclaim_stall_loops > 0 {
            lines.push(Line::from(vec![
                Span::styled("  Reclaim stalls: ", label_style()),
                Span::styled(
                    format!("{} loops", format_number(health.reclaim_stall_loops)),
                    warn_style(),
                ),
            ]));
        }

        if health.thermal_max_trip > 0 {
            let trip_name = match health.thermal_max_trip {
                0 => "ACTIVE",
                1 => "PASSIVE",
                2 => "HOT",
                3 => "CRITICAL",
                _ => "UNKNOWN",
            };
            let therm_style = if health.thermal_max_trip >= 2 { bad_style() } else { warn_style() };
            lines.push(Line::from(vec![
                Span::styled("  Thermal:        ", label_style()),
                Span::styled(format!("trip={} ({})", health.thermal_max_trip, trip_name), therm_style),
            ]));
        }

        if health.mce_count > 0 {
            lines.push(Line::from(vec![
                Span::styled("  MCE:            ", label_style()),
                Span::styled(
                    format!("{} machine check exceptions (HARDWARE ERROR)", format_number(health.mce_count)),
                    bad_style(),
                ),
            ]));
        }

        lines.push(Line::raw(""));
    }

    lines
}

/// Shorten a cgroup path for display: "0::/system.slice/foo.service" -> "/system.slice/foo.service"
fn short_cgroup(cg: &str) -> &str {
    if let Some(idx) = cg.find("::") {
        &cg[idx + 2..]
    } else if cg.is_empty() {
        "(none)"
    } else {
        cg
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_ns() {
        assert_eq!(format_ns(0), "0");
        assert_eq!(format_ns(500), "500ns");
        assert_eq!(format_ns(1_500), "1.5us");
        assert_eq!(format_ns(1_500_000), "1.50ms");
        assert_eq!(format_ns(1_500_000_000), "1.50s");
        assert_eq!(format_ns(150_000_000_000), "150.00s");
    }

    #[test]
    fn test_format_rate() {
        assert_eq!(format_rate(0, 1.0), "0/s");
        assert_eq!(format_rate(100, 0.0), "0/s");
        assert_eq!(format_rate(10, 100.0), "0.10/s");
        assert_eq!(format_rate(500, 1.0), "500/s");
        assert_eq!(format_rate(5_000, 1.0), "5.0K/s");
        assert_eq!(format_rate(5_000_000, 1.0), "5.0M/s");
    }

    #[test]
    fn test_short_cgroup() {
        assert_eq!(short_cgroup("0::/system.slice/foo.service"), "/system.slice/foo.service");
        assert_eq!(short_cgroup(""), "(none)");
        assert_eq!(short_cgroup("some-raw-path"), "some-raw-path");
    }

    #[test]
    fn test_empty_state_message() {
        use std::time::Duration;
        use crate::bench_integration::BenchSnapshot;

        let data = ReportData {
            name: "test".to_string(),
            duration: Duration::from_secs(1),
            snapshot: BenchSnapshot::default(),
            bottlenecks: Vec::new(),
            contentions: Vec::new(),
            insights: Vec::new(),
            attributed_fns: Vec::new(),
            #[cfg(feature = "profiling")]
            region_tree: None,
            #[cfg(feature = "line-profiler")]
            line_trace: None,
        };

        let result = build(&data, 120);
        // Should have multiple lines explaining why data is unavailable
        assert!(result.len() > 5, "empty state should provide explanatory message");
    }

    #[test]
    fn test_build_with_sensory_data() {
        use std::sync::Arc;
        use std::time::Duration;
        use crate::bench_integration::BenchSnapshot;
        use crate::senses::{
            SensorySnapshot,
            identity::IdentitySense,
            memory::{MemorySense, MemoryAggregate},
            files::{FileSense, FdSummary, IoCounters},
            network::{NetworkSense, NetSummary},
            scheduler::{SchedulerSense, ProcessSchedStats},
            health::HealthSense,
        };

        let senses = SensorySnapshot {
            identity: Arc::new(IdentitySense {
                pid: 1234,
                exe: "/usr/bin/test-app".to_string(),
                cmdline: vec!["test-app".to_string()],
                threads: 4,
                uid: 0,
                gid: 0,
                capabilities: "0000003fffffffff".to_string(),
                seccomp: "disabled".to_string(),
                cgroup: "0::/user.slice/session.scope".to_string(),
                limits: Vec::new(),
                cpus_allowed: "0-15".to_string(),
                mems_allowed: "0".to_string(),
            }),
            memory: MemorySense {
                regions: Vec::new(),
                aggregate: MemoryAggregate {
                    rss_bytes: 50_000_000,
                    pss_bytes: 45_000_000,
                    swap_bytes: 0,
                    anonymous_bytes: 30_000_000,
                    private_dirty_bytes: 20_000_000,
                    ..MemoryAggregate::default()
                },
                by_category: Vec::new(),
                total_virtual_bytes: 1_000_000_000,
                num_mappings: 120,
                page_faults_minor: 50_000,
                page_faults_major: 2,
                brk_calls: 10,
                rss_anon_bytes: 30_000_000,
                rss_file_bytes: 15_000_000,
                rss_swap_entries: 0,
                rss_shmem_bytes: 0,
                direct_reclaim_count: 0,
                direct_reclaim_ns: 0,
                swap_out_pages: 0,
                thp_collapse_ok: 5,
                thp_collapse_fail: 1,
                numa_migrate_pages: 0,
                compaction_stalls: 0,
                extfrag_events: 0,
            },
            files: FileSense {
                open_fds: Vec::new(),
                io_counters: IoCounters {
                    read_bytes: 100_000_000,
                    write_bytes: 50_000_000,
                    read_syscalls: 1000,
                    write_syscalls: 500,
                    disk_io_count: 50,
                    disk_read_bytes: 10_000_000,
                    disk_write_bytes: 5_000_000,
                    disk_io_latency_ns: 500_000_000,
                    page_cache_misses: 200,
                    readahead_pages: 100,
                    ..IoCounters::default()
                },
                summary: FdSummary {
                    total: 25,
                    regular_files: 10,
                    sockets: 3,
                    pipes: 2,
                    epoll_event: 1,
                    other: 9,
                },
            },
            network: NetworkSense {
                tcp_connections: Vec::new(),
                udp_sockets: Vec::new(),
                unix_sockets: Vec::new(),
                summary: NetSummary {
                    tcp_established: 2,
                    tcp_listen: 1,
                    tcp_retransmit_count: 5,
                    tcp_min_srtt_us: 100,
                    tcp_max_srtt_us: 5000,
                    ..NetSummary::default()
                },
            },
            scheduler: SchedulerSense {
                process: ProcessSchedStats {
                    voluntary_switches: 5000,
                    involuntary_switches: 200,
                    run_time_ns: 2_000_000_000,
                    wait_time_ns: 500_000_000,
                    policy: "SCHED_NORMAL".to_string(),
                    nice: 0,
                    nr_migrations: 50,
                    futex_wait_count: 100,
                    futex_wait_ns: 50_000_000,
                    threads_created: 4,
                    sleep_ns: 300_000_000,
                    iowait_ns: 50_000_000,
                    blocked_ns: 20_000_000,
                    wakeups_received: 1000,
                    wakeups_sent: 800,
                    kernel_lock_count: 30,
                    kernel_lock_ns: 3_000_000,
                    softirq_stolen_ns: 1_000_000,
                    threads_exited: 0,
                    cpu_freq_changes: 10,
                    ..ProcessSchedStats::default()
                },
                threads: Vec::new(),
            },
            health: HealthSense {
                signal_fatal_count: 0,
                signal_last_signo: 0,
                oom_kills_system: 0,
                oom_kill_us: 0,
                reclaim_stall_loops: 0,
                thermal_max_trip: 0,
                mce_count: 0,
            },
        };

        let data = ReportData {
            name: "test".to_string(),
            duration: Duration::from_secs(10),
            snapshot: {
                let mut snap = BenchSnapshot::default();
                snap.sensory_snapshot = Some(senses);
                snap
            },
            bottlenecks: Vec::new(),
            contentions: Vec::new(),
            insights: Vec::new(),
            attributed_fns: Vec::new(),
            #[cfg(feature = "profiling")]
            region_tree: None,
            #[cfg(feature = "line-profiler")]
            line_trace: None,
        };

        let result = build(&data, 120);

        // Verify all sections are present
        let text: String = result.iter()
            .map(|l| {
                l.spans.iter().map(|s| s.content.as_ref()).collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");

        assert!(text.contains("ORGANISM IDENTITY"), "missing identity section");
        assert!(text.contains("test-app"), "missing process name");
        assert!(text.contains("pid=1234"), "missing PID");
        assert!(text.contains("MEMORY LAYOUT"), "missing memory section");
        assert!(text.contains("MEMORY PRESSURE"), "missing memory pressure section");
        assert!(text.contains("50,000 minor"), "missing minor page faults");
        assert!(text.contains("2 major"), "missing major page faults");
        assert!(text.contains("FILE DESCRIPTORS"), "missing files section");
        assert!(text.contains("25"), "missing FD count");
        assert!(text.contains("Disk I/O"), "missing disk I/O");
        assert!(text.contains("NETWORK"), "missing network section");
        assert!(text.contains("retransmits"), "missing retransmit count");
        assert!(text.contains("TCP RTT"), "missing TCP RTT");
        assert!(text.contains("SCHEDULER"), "missing scheduler section");
        assert!(text.contains("5,000 voluntary"), "missing vol switches");
        assert!(text.contains("CONTENTION"), "missing contention section");
        assert!(text.contains("Futex"), "missing futex data");
        assert!(text.contains("Kernel locks"), "missing kernel lock data");
    }

    #[test]
    fn test_health_display() {
        use std::sync::Arc;
        use std::time::Duration;
        use crate::bench_integration::BenchSnapshot;
        use crate::senses::{
            SensorySnapshot,
            identity::IdentitySense,
            memory::MemorySense,
            files::FileSense,
            network::NetworkSense,
            scheduler::SchedulerSense,
            health::HealthSense,
        };

        let senses = SensorySnapshot {
            identity: Arc::new(IdentitySense::default()),
            memory: MemorySense::default(),
            files: FileSense::default(),
            network: NetworkSense::default(),
            scheduler: SchedulerSense::default(),
            health: HealthSense {
                signal_fatal_count: 1,
                signal_last_signo: 11, // SIGSEGV
                oom_kills_system: 2,
                oom_kill_us: 1,
                reclaim_stall_loops: 50,
                thermal_max_trip: 2,
                mce_count: 1,
            },
        };

        let data = ReportData {
            name: "test".to_string(),
            duration: Duration::from_secs(1),
            snapshot: {
                let mut snap = BenchSnapshot::default();
                snap.sensory_snapshot = Some(senses);
                snap
            },
            bottlenecks: Vec::new(),
            contentions: Vec::new(),
            insights: Vec::new(),
            attributed_fns: Vec::new(),
            #[cfg(feature = "profiling")]
            region_tree: None,
            #[cfg(feature = "line-profiler")]
            line_trace: None,
        };

        let result = build(&data, 120);
        let text: String = result.iter()
            .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");

        assert!(text.contains("HEALTH"), "missing health section");
        assert!(text.contains("Fatal signals"), "missing fatal signal display");
        assert!(text.contains("signo=11"), "missing signal number");
        assert!(text.contains("OOM VICTIM"), "missing OOM victim warning");
        assert!(text.contains("OOM kills"), "missing system OOM count");
        assert!(text.contains("Thermal"), "missing thermal data");
        assert!(text.contains("HOT"), "missing thermal trip name");
        assert!(text.contains("MCE"), "missing MCE data");
        assert!(text.contains("HARDWARE ERROR"), "missing MCE severity marker");
    }
}

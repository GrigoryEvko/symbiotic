//! Senses tab — organism identity, memory maps, files, network, scheduler.

use ratatui::text::{Line, Span};
use crate::display::{format_bytes, format_number};
use crate::tui::report::data::ReportData;
use crate::tui::report::style::*;

pub fn build(data: &ReportData, _width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(40);

    let senses = match data.snapshot.sensory_snapshot.as_ref() {
        Some(s) => s,
        None => {
            lines.push(Line::styled("  No sensory data available.", dim_style()));
            return lines;
        }
    };

    lines.push(Line::styled("  ORGANISM SENSES (/proc/self)", header_style()));
    lines.push(Line::raw(""));

    // ── Identity ─────────────────────────────────────────────────────
    let id = &senses.identity;
    let exe_short = id.exe.rsplit('/').next().unwrap_or(&id.exe);
    lines.push(Line::from(vec![
        Span::styled("  Identity: ", label_style()),
        Span::styled(exe_short.to_string(), value_style()),
        Span::raw(format!(" (pid {}, uid {}, {} threads, seccomp={})",
            id.pid, id.uid, id.threads, id.seccomp)),
    ]));

    if !id.cpus_allowed.is_empty() {
        lines.push(Line::raw(format!("  CPUs allowed: {}   Capabilities: {}",
            id.cpus_allowed,
            if id.capabilities.is_empty() { "none" } else { &id.capabilities })));
    }
    lines.push(Line::raw(""));

    // ── Memory layout ────────────────────────────────────────────────
    lines.push(Line::styled("  MEMORY LAYOUT", header_style()));
    lines.push(Line::raw(""));

    let mem = &senses.memory;
    let agg = &mem.aggregate;
    lines.push(Line::raw(format!("  {} mappings, RSS {} PSS {} Swap {} ({})",
        mem.num_mappings,
        format_bytes(agg.rss_bytes), format_bytes(agg.pss_bytes),
        format_bytes(agg.swap_bytes), format_bytes(mem.total_virtual_bytes))));

    for cat in mem.by_category.iter().take(5) {
        lines.push(Line::raw(format!("    {}: {} ({} regions, largest {})",
            cat.category, format_bytes(cat.total_bytes),
            cat.count, format_bytes(cat.largest_bytes))));
    }
    lines.push(Line::raw(""));

    // ── File descriptors ─────────────────────────────────────────────
    lines.push(Line::styled("  FILE DESCRIPTORS", header_style()));
    lines.push(Line::raw(""));

    let files = &senses.files;
    let io = &files.io_counters;
    lines.push(Line::raw(format!("  {} open FDs ({} files, {} sockets, {} pipes)",
        files.summary.total, files.summary.regular_files,
        files.summary.sockets, files.summary.pipes)));
    lines.push(Line::raw(format!("  I/O: read {} written {}",
        format_bytes(io.read_bytes), format_bytes(io.write_bytes))));
    lines.push(Line::raw(""));

    // ── Network ──────────────────────────────────────────────────────
    let net = &senses.network;
    let ns = &net.summary;
    if ns.tcp_established > 0 || ns.tcp_listen > 0 || ns.udp_count > 0 || ns.unix_count > 0 {
        lines.push(Line::styled("  NETWORK", header_style()));
        lines.push(Line::raw(""));
        lines.push(Line::raw(format!("  {} established, {} listen, {} UDP, {} UNIX",
            ns.tcp_established, ns.tcp_listen, ns.udp_count, ns.unix_count)));
        lines.push(Line::raw(format!("  Queued: tx={} rx={}",
            format_bytes(ns.total_tx_queued), format_bytes(ns.total_rx_queued))));
        lines.push(Line::raw(""));
    }

    // ── Scheduler ────────────────────────────────────────────────────
    lines.push(Line::styled("  SCHEDULER", header_style()));
    lines.push(Line::raw(""));

    let sched = &senses.scheduler;
    let ps = &sched.process;
    lines.push(Line::raw(format!("  {} vol + {} invol switches, {} migrations, policy={}",
        format_number(ps.voluntary_switches), format_number(ps.involuntary_switches),
        format_number(ps.nr_migrations), ps.policy)));

    // Top threads by wait%
    let top_waiters: Vec<_> = sched.threads.iter()
        .filter(|t| t.wait_percent > 10.0)
        .take(5)
        .collect();
    if !top_waiters.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::raw("  High-wait threads:"));
        for t in &top_waiters {
            lines.push(Line::raw(format!("    {}: {:.0}% wait", t.name, t.wait_percent)));
        }
    }
    lines.push(Line::raw(""));

    lines
}

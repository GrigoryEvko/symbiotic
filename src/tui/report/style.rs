//! Shared color and style helpers for the report viewer.
//!
//! Centralizes all style decisions so tab builders produce consistent output.

use ratatui::style::{Color, Modifier, Style};

/// Style for IPC values — green > 2, yellow > 1, red otherwise.
pub fn ipc_style(ipc: f64) -> Style {
    if ipc > 2.0 {
        Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)
    } else if ipc > 1.0 {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(Color::Red)
    }
}

/// Style for severity levels (Critical / Warning / Info).
pub fn severity_style(severity: &crate::analysis::Severity) -> Style {
    match severity {
        crate::analysis::Severity::Critical => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        crate::analysis::Severity::Warning => Style::default().fg(Color::Yellow),
        crate::analysis::Severity::Info => Style::default().fg(Color::Cyan),
    }
}

/// Icon string for severity levels.
pub fn severity_icon(severity: &crate::analysis::Severity) -> &'static str {
    match severity {
        crate::analysis::Severity::Critical => "✗",
        crate::analysis::Severity::Warning => "⚠",
        crate::analysis::Severity::Info => "ℹ",
    }
}

/// Icon string for bottleneck types.
pub fn bottleneck_icon(bt: &crate::analysis::BottleneckType) -> &'static str {
    match bt {
        crate::analysis::BottleneckType::CpuBound => "⚠",
        crate::analysis::BottleneckType::MemoryBandwidth => "⚠",
        crate::analysis::BottleneckType::CacheMisses => "✗",
        crate::analysis::BottleneckType::LockContention => "⚡",
        crate::analysis::BottleneckType::IoWait => "⏳",
    }
}

/// Style for bottleneck types.
pub fn bottleneck_style(bt: &crate::analysis::BottleneckType) -> Style {
    match bt {
        crate::analysis::BottleneckType::CpuBound => Style::default().fg(Color::Yellow),
        crate::analysis::BottleneckType::MemoryBandwidth => Style::default().fg(Color::Red),
        crate::analysis::BottleneckType::CacheMisses => Style::default().fg(Color::Red),
        crate::analysis::BottleneckType::LockContention => Style::default().fg(Color::Blue),
        crate::analysis::BottleneckType::IoWait => Style::default().fg(Color::Cyan),
    }
}

/// Section header style (bold yellow).
pub fn header_style() -> Style {
    Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
}

/// Dimmed style for secondary information.
pub fn dim_style() -> Style {
    Style::default().fg(Color::DarkGray)
}

/// Metric label style.
pub fn label_style() -> Style {
    Style::default().fg(Color::White)
}

/// Metric value style (bright).
pub fn value_style() -> Style {
    Style::default().fg(Color::White).add_modifier(Modifier::BOLD)
}

/// Good indicator style (green).
pub fn good_style() -> Style {
    Style::default().fg(Color::Green)
}

/// Warning indicator style (yellow).
pub fn warn_style() -> Style {
    Style::default().fg(Color::Yellow)
}

/// Bad indicator style (red).
pub fn bad_style() -> Style {
    Style::default().fg(Color::Red)
}

/// Build an ASCII bar from a percentage value (0–100).
/// Returns a string like `[████████░░░░░░░░]` of the given `width`.
pub fn pct_bar(pct: f64, width: usize) -> String {
    let ratio = (pct / 100.0).clamp(0.0, 1.0);
    let filled = (ratio * width as f64) as usize;
    let empty = width.saturating_sub(filled);
    format!("[{}{}]", "█".repeat(filled), "░".repeat(empty))
}

/// Style for a percentage-based bar (green < 50, yellow < 80, red >= 80).
pub fn pct_bar_style(pct: f64) -> Style {
    if pct >= 80.0 {
        Style::default().fg(Color::Red)
    } else if pct >= 50.0 {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(Color::Green)
    }
}

/// Core utilization indicator text.
pub fn cores_indicator(cores: f64) -> (&'static str, Style) {
    if cores > 4.0 {
        ("PARALLEL", good_style())
    } else if cores > 1.5 {
        ("MODERATE", warn_style())
    } else {
        ("SERIAL", bad_style())
    }
}

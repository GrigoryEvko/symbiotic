//! Display utilities for performance metrics visualization

/// Create an ASCII progress bar
///
/// # Arguments
/// * `value` - Current value (0.0 to max_value)
/// * `max_value` - Maximum value (typically 100.0 for percentages)
/// * `width` - Width of the bar in characters
/// * `filled_char` - Character for filled portion
/// * `empty_char` - Character for empty portion
pub fn progress_bar(value: f64, max_value: f64, width: usize) -> String {
    let ratio = (value / max_value).min(1.0).max(0.0);
    let filled = (ratio * width as f64) as usize;
    let empty = width.saturating_sub(filled);

    format!("[{}{}]",
        "█".repeat(filled),
        "░".repeat(empty)
    )
}

/// Create a gradient progress bar with partial fill character
pub fn gradient_progress_bar(value: f64, max_value: f64, width: usize) -> String {
    let ratio = (value / max_value).min(1.0).max(0.0);
    let filled_exact = ratio * width as f64;
    let filled_full = filled_exact as usize;
    let partial = filled_exact - filled_full as f64;

    let mut bar = String::with_capacity(width + 2);
    bar.push('[');

    // Full blocks
    for _ in 0..filled_full {
        bar.push('█');
    }

    // Partial block if needed
    if filled_full < width {
        if partial > 0.75 {
            bar.push('▓');
        } else if partial > 0.5 {
            bar.push('▒');
        } else if partial > 0.25 {
            bar.push('░');
        } else {
            bar.push('░');
        }

        // Empty blocks
        for _ in (filled_full + 1)..width {
            bar.push('░');
        }
    }

    bar.push(']');
    bar
}

/// Format a CPU core utilization line with bar
pub fn format_core_usage(core_id: usize, usage_percent: f64, width: usize) -> String {
    let bar = gradient_progress_bar(usage_percent, 100.0, width);
    format!("{} C{:2}:{:3.0}%", bar, core_id, usage_percent)
}

/// Format a thread display line with bar
pub fn format_thread_display(
    thread_id: &str,
    thread_name: &str,
    cpu_core: Option<usize>,
    work_percent: f64,
    duration_ms: f64,
    bar_width: usize,
) -> String {
    let bar = gradient_progress_bar(work_percent, 100.0, bar_width);
    let cpu_str = cpu_core.map(|c| format!("C{:<2}", c))
        .unwrap_or_else(|| "--".to_string());

    format!("│  {}: {} {:20} CPU: {}  {:6.1}ms  Work: {:3.0}%",
        thread_id, bar, thread_name, cpu_str, duration_ms, work_percent)
}

/// Format bytes in human readable form
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit_idx = 0;

    while value >= 1024.0 && unit_idx < UNITS.len() - 1 {
        value /= 1024.0;
        unit_idx += 1;
    }

    if unit_idx == 0 {
        format!("{} {}", bytes, UNITS[0])
    } else {
        format!("{:.1} {}", value, UNITS[unit_idx])
    }
}

/// Format large numbers with commas
pub fn format_number(n: u64) -> String {
    let s = n.to_string();
    let mut result = String::new();
    let mut count = 0;

    for c in s.chars().rev() {
        if count > 0 && count % 3 == 0 {
            result.push(',');
        }
        result.push(c);
        count += 1;
    }

    result.chars().rev().collect()
}

/// Right-pad text to fixed width
pub fn pad_right(text: &str, width: usize) -> String {
    if text.len() >= width {
        text[..width].to_string()
    } else {
        format!("{:<width$}", text, width = width)
    }
}

/// Left-pad text to fixed width (for numbers)
pub fn pad_left(text: &str, width: usize) -> String {
    if text.len() >= width {
        text[..width].to_string()
    } else {
        format!("{:>width$}", text, width = width)
    }
}

/// Truncate or pad text to ensure exact width
pub fn truncate_or_pad(text: &str, width: usize) -> String {
    if text.len() > width {
        if width > 3 {
            format!("{}...", &text[..width - 3])
        } else {
            text[..width].to_string()
        }
    } else {
        pad_right(text, width)
    }
}

/// Format a label:value pair with proper spacing
pub fn format_metric(label: &str, value: &str, total_width: usize) -> String {
    let label_width = label.len();
    let value_width = value.len();
    let padding = total_width.saturating_sub(label_width + value_width + 2); // +2 for ": "

    format!("{}: {}{}", label, " ".repeat(padding), value)
}

/// Create a fixed-width progress bar that always has exact width
pub fn fixed_width_progress_bar(value: f64, max_value: f64, width: usize) -> String {
    if width < 2 {
        return "[]".to_string();
    }

    let bar_inner_width = width - 2; // Account for brackets
    let ratio = (value / max_value).min(1.0).max(0.0);
    let filled = (ratio * bar_inner_width as f64) as usize;
    let empty = bar_inner_width.saturating_sub(filled);

    format!("[{}{}]",
        "█".repeat(filled),
        "░".repeat(empty)
    )
}

/// Format a Duration as human-readable string
pub fn format_duration(duration: std::time::Duration) -> String {
    let secs = duration.as_secs();
    let millis = duration.subsec_millis();

    if secs >= 60 {
        let mins = secs / 60;
        let remaining = secs % 60;
        format!("{:02}:{:02}.{:03}", mins, remaining, millis)
    } else {
        format!("{:02}.{:03}s", secs, millis)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_progress_bar() {
        assert_eq!(progress_bar(50.0, 100.0, 10), "[█████░░░░░]");
        assert_eq!(progress_bar(75.0, 100.0, 10), "[███████░░░]");
        assert_eq!(progress_bar(100.0, 100.0, 10), "[██████████]");
        assert_eq!(progress_bar(0.0, 100.0, 10), "[░░░░░░░░░░]");
    }

    #[test]
    fn test_format_bytes() {
        assert_eq!(format_bytes(100), "100 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(1048576), "1.0 MB");
    }

    #[test]
    fn test_format_number() {
        assert_eq!(format_number(1234), "1,234");
        assert_eq!(format_number(1234567), "1,234,567");
        assert_eq!(format_number(100), "100");
    }

    #[test]
    fn test_padding() {
        assert_eq!(pad_right("test", 10), "test      ");
        assert_eq!(pad_left("123", 5), "  123");
        assert_eq!(truncate_or_pad("verylongtext", 8), "veryl...");
        assert_eq!(truncate_or_pad("short", 10), "short     ");
    }

    #[test]
    fn test_fixed_width_progress_bar() {
        assert_eq!(fixed_width_progress_bar(50.0, 100.0, 12), "[█████░░░░░]");
        assert_eq!(fixed_width_progress_bar(100.0, 100.0, 12).chars().count(), 12);
        assert_eq!(fixed_width_progress_bar(0.0, 100.0, 12).chars().count(), 12);
    }
}
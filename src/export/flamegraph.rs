//! Flamegraph generation from the region tree.
//!
//! Converts the `RegionNode` call tree into folded-stack format
//! (`root;child;grandchild weight\n`) which can be consumed by:
//! - `inferno` crate (when the `flamegraph` feature is enabled) → SVG
//! - External tools like `flamegraph.pl`, `speedscope`, `d3-flame-graph`
//!
//! Supports multiple metrics (cycles, instructions, wall time, etc.)
//! and IPC-based coloring (red = low IPC/stalled, green = high IPC).
//!
//! Feature-gated: folded-stack text output requires `profiling`,
//! SVG generation requires `flamegraph` (which implies `profiling`).

#[cfg(feature = "profiling")]
use crate::regions::RegionNode;

/// Which metric to use as the flame weight.
#[derive(Clone, Copy, Debug)]
pub enum FlamegraphMetric {
    Cycles,
    Instructions,
    WallTimeNs,
    L1dMisses,
    LlcMisses,
    AllocBytes,
}

/// Generate folded-stack text from a region tree.
///
/// Output format: `root;child;grandchild weight\n`
/// where weight is the **self-time** of the chosen metric (not inclusive time).
#[cfg(feature = "profiling")]
pub fn generate_folded_stacks(tree: &RegionNode, metric: FlamegraphMetric) -> String {
    let mut output = String::new();
    let mut stack = Vec::new();
    fold_recursive(tree, &mut stack, &mut output, metric);
    output
}

#[cfg(feature = "profiling")]
fn fold_recursive(node: &RegionNode, stack: &mut Vec<String>, output: &mut String, metric: FlamegraphMetric) {
    // Push this node onto the stack (skip root sentinel)
    let is_root = node.name.starts_with('<');
    if !is_root {
        stack.push(node.name.clone());
    }

    // Compute self-time for this node
    let self_value = self_metric(node, metric);

    if self_value > 0 && !is_root {
        // Emit folded stack line
        output.push_str(&stack.join(";"));
        output.push(' ');
        output.push_str(&self_value.to_string());
        output.push('\n');
    }

    // Recurse into children
    for child in &node.children {
        fold_recursive(child, stack, output, metric);
    }

    if !is_root {
        stack.pop();
    }
}

/// Extract self-time for a given metric.
#[cfg(feature = "profiling")]
fn self_metric(node: &RegionNode, metric: FlamegraphMetric) -> u64 {
    let children_sum = |f: fn(&RegionNode) -> u64| -> u64 {
        node.children.iter().map(f).sum()
    };

    match metric {
        FlamegraphMetric::Cycles => node.counters.cycles.saturating_sub(children_sum(|c| c.counters.cycles)),
        FlamegraphMetric::Instructions => node.counters.instructions.saturating_sub(children_sum(|c| c.counters.instructions)),
        FlamegraphMetric::WallTimeNs => node.counters.wall_time_ns.saturating_sub(children_sum(|c| c.counters.wall_time_ns)),
        FlamegraphMetric::L1dMisses => node.counters.l1d_misses.saturating_sub(children_sum(|c| c.counters.l1d_misses)),
        FlamegraphMetric::LlcMisses => node.counters.llc_misses.saturating_sub(children_sum(|c| c.counters.llc_misses)),
        FlamegraphMetric::AllocBytes => node.counters.alloc_bytes.saturating_sub(children_sum(|c| c.counters.alloc_bytes)),
    }
}

/// Generate an SVG flamegraph from a region tree.
///
/// Requires the `flamegraph` feature (inferno crate).
/// Uses IPC-based coloring: red = low IPC (memory-stalled), green = high IPC.
#[cfg(feature = "flamegraph")]
pub fn generate_svg(tree: &RegionNode, metric: FlamegraphMetric) -> Result<Vec<u8>, String> {
    let folded = generate_folded_stacks(tree, metric);

    let mut opts = inferno::flamegraph::Options::default();
    opts.title = format!("symbiotic flamegraph ({:?})", metric);
    opts.count_name = match metric {
        FlamegraphMetric::Cycles => "cycles".to_string(),
        FlamegraphMetric::Instructions => "instructions".to_string(),
        FlamegraphMetric::WallTimeNs => "ns".to_string(),
        FlamegraphMetric::L1dMisses => "L1D misses".to_string(),
        FlamegraphMetric::LlcMisses => "LLC misses".to_string(),
        FlamegraphMetric::AllocBytes => "bytes".to_string(),
    };
    opts.min_width = 0.1;

    // Build IPC color map for each region
    let mut color_map = build_ipc_color_map(tree);
    opts.palette_map = Some(&mut color_map);

    let mut svg_bytes = Vec::new();
    inferno::flamegraph::from_reader(
        &mut opts,
        folded.as_bytes(),
        &mut svg_bytes,
    ).map_err(|e| format!("Flamegraph generation failed: {}", e))?;

    Ok(svg_bytes)
}

/// Build a palette map: region name → RGB color based on IPC.
///
/// IPC < 1.0: red (memory-stalled)
/// IPC 1.0-2.0: yellow (moderate)
/// IPC > 2.0: green (compute-efficient)
#[cfg(feature = "flamegraph")]
fn build_ipc_color_map(tree: &RegionNode) -> inferno::flamegraph::color::PaletteMap {
    let mut map = inferno::flamegraph::color::PaletteMap::default();
    collect_ipc_colors(tree, &mut map);
    map
}

#[cfg(feature = "flamegraph")]
fn collect_ipc_colors(node: &RegionNode, map: &mut inferno::flamegraph::color::PaletteMap) {
    if !node.name.starts_with('<') && node.counters.cycles > 0 {
        let ipc = node.counters.ipc();
        let color = ipc_to_color(ipc);
        map.insert(node.name.clone(), color);
    }
    for child in &node.children {
        collect_ipc_colors(child, map);
    }
}

/// Map IPC value to an RGB color.
///
/// 0.0-0.5: dark red (severely stalled)
/// 0.5-1.0: red → orange
/// 1.0-2.0: orange → yellow
/// 2.0-3.0: yellow → green
/// 3.0+: bright green
#[cfg(feature = "flamegraph")]
fn ipc_to_color(ipc: f64) -> inferno::flamegraph::color::Color {
    let t = (ipc / 3.0).clamp(0.0, 1.0);

    // Linear interpolation: red(200,50,50) → green(50,200,50)
    let r = (200.0 - 150.0 * t) as u8;
    let g = (50.0 + 150.0 * t) as u8;
    let b = 50u8;

    inferno::flamegraph::color::Color { r, g, b }
}

/// Generate a differential flamegraph comparing baseline vs current.
///
/// Red = regression (more cycles in current), blue = improvement.
/// Requires the `flamegraph` feature.
#[cfg(feature = "flamegraph")]
pub fn generate_diff_svg(
    baseline_tree: &RegionNode,
    current_tree: &RegionNode,
    metric: FlamegraphMetric,
) -> Result<Vec<u8>, String> {
    let baseline_folded = generate_folded_stacks(baseline_tree, metric);
    let current_folded = generate_folded_stacks(current_tree, metric);

    let mut opts = inferno::flamegraph::Options::default();
    opts.title = "symbiotic differential flamegraph".to_string();
    opts.count_name = "cycles".to_string();
    opts.min_width = 0.1;

    let mut svg_bytes = Vec::new();
    inferno::flamegraph::from_readers(
        &mut opts,
        vec![baseline_folded.as_bytes(), current_folded.as_bytes()],
        &mut svg_bytes,
    ).map_err(|e| format!("Diff flamegraph failed: {}", e))?;

    Ok(svg_bytes)
}

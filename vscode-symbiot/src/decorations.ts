import * as vscode from "vscode";
import type { FileLineData, LineMetrics, SamplePeriods } from "./trace";

// ── Heat color tiers (dark theme optimized) ──────────────────────────

interface HeatTier {
  minPct: number;
  color: string;
}

const HEAT_TIERS: HeatTier[] = [
  { minPct: 15, color: "#ff4444" },
  { minPct: 5, color: "#ff8c00" },
  { minPct: 2, color: "#cccc00" },
  { minPct: 0.5, color: "#6699cc" },
  { minPct: 0, color: "#666666" },
];

function heatColor(cyclePct: number): string {
  for (const tier of HEAT_TIERS) {
    if (cyclePct >= tier.minPct) return tier.color;
  }
  return HEAT_TIERS[HEAT_TIERS.length - 1].color;
}

// ── Decoration type (singleton) ──────────────────────────────────────

let decorationType: vscode.TextEditorDecorationType | undefined;

export function getDecorationType(): vscode.TextEditorDecorationType {
  if (!decorationType) {
    decorationType = vscode.window.createTextEditorDecorationType({
      // Transparent base — all styling via per-line renderOptions
      after: { margin: "0 0 0 2em" },
    });
  }
  return decorationType;
}

export function disposeDecorationType(): void {
  decorationType?.dispose();
  decorationType = undefined;
}

// ── Format inline text ───────────────────────────────────────────────

function formatLabel(
  m: LineMetrics,
  periods: SamplePeriods,
  showEstimated: boolean,
): string {
  const cyPct = m.cyclePct.toFixed(1);
  const parts: string[] = [`◆ ${cyPct}% cy`];

  // Show cache/branch only when non-zero
  const c = m.counts;
  if (c.l1d_misses > 0) {
    const val = showEstimated ? c.l1d_misses * periods.l1d_miss : c.l1d_misses;
    parts.push(`L1D:${formatNum(val)}`);
  }
  if (c.llc_misses > 0) {
    const val = showEstimated ? c.llc_misses * periods.llc_miss : c.llc_misses;
    parts.push(`LLC:${formatNum(val)}`);
  }
  if (c.branch_misses > 0) {
    const val = showEstimated
      ? c.branch_misses * periods.branch_miss
      : c.branch_misses;
    parts.push(`br:${formatNum(val)}`);
  }

  return parts.length > 1 ? parts[0] + " │ " + parts.slice(1).join(" ") : parts[0];
}

function formatNum(n: number): string {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1) + "M";
  if (n >= 1_000) return (n / 1_000).toFixed(1) + "K";
  return n.toString();
}

// ── Build decorations for one editor ─────────────────────────────────

export function buildDecorations(
  fileData: FileLineData,
  totalCycles: number,
  periods: SamplePeriods,
  minCyclePct: number,
  showEstimated: boolean,
): vscode.DecorationOptions[] {
  const options: vscode.DecorationOptions[] = [];

  for (const [lineNo, metrics] of fileData.lines) {
    if (metrics.cyclePct < minCyclePct) continue;

    const line = lineNo - 1; // VS Code is 0-based
    if (line < 0) continue;

    const color = heatColor(metrics.cyclePct);
    const label = formatLabel(metrics, periods, showEstimated);

    options.push({
      range: new vscode.Range(line, 0, line, Number.MAX_SAFE_INTEGER),
      renderOptions: {
        after: {
          contentText: label,
          color,
          fontStyle: "normal",
          fontWeight: "normal",
        },
      },
    });
  }

  return options;
}

// ── Apply / clear on editor ──────────────────────────────────────────

export function applyDecorations(
  editor: vscode.TextEditor,
  options: vscode.DecorationOptions[],
): void {
  editor.setDecorations(getDecorationType(), options);
}

export function clearDecorations(editor: vscode.TextEditor): void {
  editor.setDecorations(getDecorationType(), []);
}

export function clearAllDecorations(): void {
  for (const editor of vscode.window.visibleTextEditors) {
    clearDecorations(editor);
  }
}

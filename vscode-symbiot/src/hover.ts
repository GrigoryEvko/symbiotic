import * as vscode from "vscode";
import type {
  FileLineData,
  LineMetrics,
  SamplePeriods,
  SymbiotTrace,
} from "./trace";
import { findFunctionForLine } from "./trace";

/** Build a Markdown hover card for a profiled line. */
function buildHoverContent(
  lineNo: number,
  m: LineMetrics,
  fileData: FileLineData,
  trace: SymbiotTrace,
): vscode.MarkdownString {
  const md = new vscode.MarkdownString();
  md.isTrusted = true;

  const fn = findFunctionForLine(fileData.functions, lineNo) ?? "??";
  const p = trace.sample_config;
  const c = m.counts;

  md.appendMarkdown(`**Symbiot** — \`${fn}\`\n\n`);
  md.appendMarkdown(`| Event | Samples | Est. Count | % of Total |\n`);
  md.appendMarkdown(`|-------|--------:|----------:|----------:|\n`);

  const totalCy = trace.total_samples.cycles || 1;
  const rows: [string, number, number, number][] = [
    ["Cycles", c.cycles, c.cycles * p.cycles, (c.cycles / totalCy) * 100],
    [
      "L1D miss",
      c.l1d_misses,
      c.l1d_misses * p.l1d_miss,
      (c.l1d_misses / (trace.total_samples.l1d_misses || 1)) * 100,
    ],
    [
      "LLC miss",
      c.llc_misses,
      c.llc_misses * p.llc_miss,
      (c.llc_misses / (trace.total_samples.llc_misses || 1)) * 100,
    ],
    [
      "Branch miss",
      c.branch_misses,
      c.branch_misses * p.branch_miss,
      (c.branch_misses / (trace.total_samples.branch_misses || 1)) * 100,
    ],
    [
      "DTLB miss",
      c.dtlb_misses,
      c.dtlb_misses * p.dtlb_miss,
      (c.dtlb_misses / (trace.total_samples.dtlb_misses || 1)) * 100,
    ],
  ];

  for (const [name, samples, est, pct] of rows) {
    if (samples === 0) continue;
    md.appendMarkdown(
      `| ${name} | ${samples.toLocaleString()} | ~${fmtCount(est)} | ${pct.toFixed(1)}% |\n`,
    );
  }

  md.appendMarkdown(
    `\n*Profile: ${trace.name} · ${trace.duration_secs.toFixed(1)}s · ${trace.system.cpu_model}*`,
  );

  return md;
}

function fmtCount(n: number): string {
  if (n >= 1e9) return (n / 1e9).toFixed(1) + "B";
  if (n >= 1e6) return (n / 1e6).toFixed(1) + "M";
  if (n >= 1e3) return (n / 1e3).toFixed(1) + "K";
  return n.toString();
}

// ── HoverProvider ────────────────────────────────────────────────────

export function createHoverProvider(
  getFileData: (uri: vscode.Uri) => FileLineData | undefined,
  getTrace: () => SymbiotTrace | undefined,
): vscode.HoverProvider {
  return {
    provideHover(doc, pos) {
      const trace = getTrace();
      if (!trace) return;
      const fileData = getFileData(doc.uri);
      if (!fileData) return;

      const lineNo = pos.line + 1; // 1-based
      const metrics = fileData.lines.get(lineNo);
      if (!metrics) return;

      return new vscode.Hover(
        buildHoverContent(lineNo, metrics, fileData, trace),
        new vscode.Range(pos.line, 0, pos.line, Number.MAX_SAFE_INTEGER),
      );
    },
  };
}

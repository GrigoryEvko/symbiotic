import * as fs from "fs";
import { decompress } from "fzstd";

// ── Types (mirror Rust structs in symbiot.rs) ────────────────────────

export interface EventCounts {
  cycles: number;
  l1d_misses: number;
  llc_misses: number;
  branch_misses: number;
  dtlb_misses: number;
}

export interface SamplePeriods {
  cycles: number;
  l1d_miss: number;
  llc_miss: number;
  branch_miss: number;
  dtlb_miss: number;
}

export interface HotLine {
  file: string;
  line: number;
  function: string;
  metrics: EventCounts;
  cycle_pct: number;
}

export interface FunctionSummary {
  name: string;
  start_line: number;
  metrics: EventCounts;
}

export interface FileTrace {
  path: string;
  totals: EventCounts;
  functions: FunctionSummary[];
  /** Sparse map: line number (as string key) → event counts */
  lines: Record<string, EventCounts>;
}

export interface SymbiotTrace {
  version: number;
  tool: string;
  timestamp: string;
  name: string;
  duration_secs: number;
  system: { cpu_model: string; cores: number; kernel: string };
  sample_config: SamplePeriods;
  total_samples: EventCounts;
  unresolved_samples: number;
  files: FileTrace[];
  hottest_lines: HotLine[];
}

// ── Per-file line data for decoration ────────────────────────────────

export interface LineMetrics {
  counts: EventCounts;
  cyclePct: number;
}

export interface FileLineData {
  path: string;
  totals: EventCounts;
  /** line number (1-based) → metrics */
  lines: Map<number, LineMetrics>;
  functions: FunctionSummary[];
}

// ── Loaded trace with path index ─────────────────────────────────────

export interface LoadedTrace {
  raw: SymbiotTrace;
  /** absolute path → per-file data */
  index: Map<string, FileLineData>;
  filePath: string;
}

// ── zstd magic bytes ─────────────────────────────────────────────────

const ZSTD_MAGIC = new Uint8Array([0x28, 0xb5, 0x2f, 0xfd]);

function isZstd(buf: Uint8Array): boolean {
  if (buf.length < 4) return false;
  return (
    buf[0] === ZSTD_MAGIC[0] &&
    buf[1] === ZSTD_MAGIC[1] &&
    buf[2] === ZSTD_MAGIC[2] &&
    buf[3] === ZSTD_MAGIC[3]
  );
}

// ── Load and parse ───────────────────────────────────────────────────

export function loadTrace(filePath: string): LoadedTrace {
  const raw = fs.readFileSync(filePath);
  const bytes = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);

  let json: Uint8Array;
  if (isZstd(bytes)) {
    json = decompress(bytes);
  } else {
    json = bytes;
  }

  const text = new TextDecoder().decode(json);
  const trace: SymbiotTrace = JSON.parse(text);

  const totalCycles = trace.total_samples.cycles || 1;
  const index = new Map<string, FileLineData>();

  for (const ft of trace.files) {
    const lineMap = new Map<number, LineMetrics>();
    for (const [lineStr, counts] of Object.entries(ft.lines)) {
      const lineNo = parseInt(lineStr, 10);
      if (isNaN(lineNo)) continue;
      lineMap.set(lineNo, {
        counts,
        cyclePct: (counts.cycles / totalCycles) * 100,
      });
    }
    index.set(ft.path, {
      path: ft.path,
      totals: ft.totals,
      lines: lineMap,
      functions: ft.functions,
    });
  }

  return { raw: trace, index, filePath };
}

// ── Path matching ────────────────────────────────────────────────────

/**
 * Find file data for an editor path. Tries:
 * 1. Exact match on absolute path
 * 2. Suffix match (last N components) for relocated projects
 */
export function findFileData(
  index: Map<string, FileLineData>,
  editorPath: string,
): FileLineData | undefined {
  // Normalize to forward slashes
  const normalized = editorPath.replace(/\\/g, "/");

  // 1. Exact match
  if (index.has(normalized)) return index.get(normalized);

  // 2. Suffix match — compare last 3 path components
  const editorParts = normalized.split("/");
  const editorSuffix =
    editorParts.length >= 3
      ? editorParts.slice(-3).join("/")
      : editorParts.join("/");

  for (const [tracePath, data] of index) {
    const traceParts = tracePath.split("/");
    const traceSuffix =
      traceParts.length >= 3
        ? traceParts.slice(-3).join("/")
        : traceParts.join("/");
    if (traceSuffix === editorSuffix) return data;
  }

  return undefined;
}

/**
 * Find which function a line belongs to (closest start_line ≤ lineNo).
 */
export function findFunctionForLine(
  functions: FunctionSummary[],
  lineNo: number,
): string | undefined {
  let best: FunctionSummary | undefined;
  for (const fn of functions) {
    if (fn.start_line <= lineNo) {
      if (!best || fn.start_line > best.start_line) {
        best = fn;
      }
    }
  }
  return best?.name;
}

//! Monokai Pro theme + VS Code grid layout.
//!
//! All CSS is a single `const` string, embedded inline in the HTML `<head>`.
//! No external stylesheets, no CDN — fully self-contained.

/// Complete CSS for the VS Code-like dashboard.
///
/// Layout (CSS Grid):
/// ```text
/// ┌──────────┬───────────┬──────────────────────────────────┐
/// │ activity │ sidebar   │ editor tabs + gutter + code       │
/// │ bar      │ file tree │                                   │
/// │ (48px)   │ (260px)   │ (flex)                            │
/// │          │           ├──────────────────────────────────│
/// │          │           │ panel tabs + content              │
/// └──────────┴───────────┴──────────────────────────────────┘
/// ```
pub const CSS: &str = r#"
/* ─── Reset ─────────────────────────────────────────────── */
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
html, body { height: 100%; overflow: hidden; }
body {
  font-family: 'Menlo', 'Monaco', 'Cascadia Code', 'Consolas', 'Fira Code', monospace;
  font-size: 13px;
  line-height: 1.5;
  color: #fcfcfa;
  background: #2d2a2e;
  -webkit-font-smoothing: antialiased;
}

/* ─── Monokai Pro Palette ───────────────────────────────── */
:root {
  --bg:        #2d2a2e;
  --bg-darker: #221f22;
  --bg-dark:   #221f22;  /* alias for inline styles in components.rs */
  --bg-panel:  #221f22;  /* alias for timeline tooltip background */
  --bg-hover:  #363437;
  --fg:        #fcfcfa;
  --fg-dim:    #939293;
  --comment:   #727072;
  --gutter:    #5b595c;
  --border:    #19181a;
  --selection: #403e41;
  --line-hl:   #363437;
  --accent:    #ffd866;
  /* syntax */
  --kw:        #ff6188;
  --str:       #a9dc76;
  --num:       #ab9df2;
  --fn:        #78dce8;
  --ty:        #ffd866;
  --mac:       #78dce8;
  --lt:        #fc9867;
  --attr:      #939293;
  --op:        #ff6188;
  /* severity */
  --critical:  #ff6188;
  --warning:   #fc9867;
  --info:      #78dce8;
  --good:      #a9dc76;
  /* heat map -- 6 intensity levels for profiling line backgrounds.
     Level 1 boosted from 0.04 to 0.08 for visibility on dark backgrounds. */
  --heat-0:    transparent;
  --heat-1:    rgba(255, 97, 136, 0.08);
  --heat-2:    rgba(255, 97, 136, 0.14);
  --heat-3:    rgba(255, 97, 136, 0.22);
  --heat-4:    rgba(255, 97, 136, 0.32);
  --heat-5:    rgba(255, 97, 136, 0.45);
}

/* ─── Main Grid ─────────────────────────────────────────── */
#app {
  display: grid;
  grid-template-columns: 48px 260px 1fr;
  grid-template-rows: 1fr;
  height: 100vh;
  overflow: hidden;
}

/* ─── Activity Bar (leftmost icon strip) ────────────────── */
#activity-bar {
  background: var(--bg-darker);
  border-right: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  align-items: center;
  padding-top: 8px;
  gap: 2px;
}
.ab-btn {
  width: 40px; height: 40px;
  display: flex; align-items: center; justify-content: center;
  border: none; background: transparent;
  color: var(--gutter); cursor: pointer;
  border-radius: 4px; font-size: 18px;
  border-left: 2px solid transparent;
  transition: color 0.12s ease, background 0.12s ease;
}
.ab-btn:hover { color: var(--fg); background: var(--bg-hover); }
.ab-btn.active { color: var(--fg); border-left-color: var(--accent); }
.ab-icon { width: 22px; height: 22px; }

/* ─── Sidebar ───────────────────────────────────────────── */
#sidebar {
  background: var(--bg-darker);
  border-right: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  overflow: hidden;
  position: relative;
}
#sidebar.hidden { display: none; }
.sidebar-header {
  padding: 10px 16px 8px;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 1px;
  color: var(--fg-dim);
  user-select: none;
}

/* File tree */
.file-tree {
  flex: 1; overflow-y: auto; padding-bottom: 8px;
  scrollbar-width: thin;
  scrollbar-color: var(--selection) transparent;
}
.file-tree::-webkit-scrollbar { width: 6px; }
.file-tree::-webkit-scrollbar-track { background: transparent; }
.file-tree::-webkit-scrollbar-thumb { background: var(--selection); border-radius: 3px; }
.file-tree::-webkit-scrollbar-thumb:hover { background: var(--gutter); }
.ft-item {
  display: flex; align-items: center; gap: 6px;
  padding: 2px 16px 2px 20px;
  cursor: pointer; user-select: none;
  color: var(--fg-dim);
  font-size: 13px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.ft-item:hover { background: var(--bg-hover); color: var(--fg); }
.ft-item.active { background: var(--selection); color: var(--fg); }
.ft-item .ft-icon { flex-shrink: 0; width: 16px; text-align: center; font-size: 14px; }
.ft-item .ft-name { flex: 1; overflow: hidden; text-overflow: ellipsis; }
.ft-item .ft-heat {
  flex-shrink: 0;
  font-size: 11px;
  font-variant-numeric: tabular-nums;
  color: var(--comment);
}
.ft-dir { font-weight: 600; color: var(--fg); }
.ft-dir .ft-arrow { font-size: 10px; transition: transform 0.15s; }
.ft-dir.collapsed .ft-arrow { transform: rotate(-90deg); }
.ft-children { padding-left: 12px; }
.ft-children.hidden { display: none; }

/* Heat badges in sidebar */
.heat-badge {
  display: inline-block;
  padding: 0 4px;
  border-radius: 3px;
  font-size: 10px;
  font-weight: 600;
}
.heat-badge.h5 { background: var(--critical); color: #fff; }
.heat-badge.h4 { background: rgba(255,97,136,0.6); color: #fff; }
.heat-badge.h3 { background: rgba(252,152,103,0.5); color: var(--fg); }
.heat-badge.h2 { background: rgba(252,152,103,0.25); color: var(--fg-dim); }
.heat-badge.h1 { background: transparent; color: var(--comment); }

/* ─── Editor Area ───────────────────────────────────────── */
#editor-area {
  display: flex;
  flex-direction: column;
  overflow: hidden;
  min-width: 0;
}

/* Editor tab bar */
#editor-tabs {
  display: flex;
  align-items: stretch;
  background: var(--bg-darker);
  border-bottom: 1px solid var(--border);
  min-height: 36px;
  overflow-x: auto;
  overflow-y: hidden;
  scrollbar-width: none;
}
#editor-tabs::-webkit-scrollbar { height: 0; }
.ed-tab {
  display: flex; align-items: center; gap: 6px;
  padding: 0 14px;
  background: var(--bg-darker);
  color: var(--fg-dim);
  border: none;
  border-right: 1px solid var(--border);
  cursor: pointer;
  font-family: inherit; font-size: 13px;
  white-space: nowrap;
  min-width: 0;
  transition: background 0.12s ease, color 0.12s ease;
}
.ed-tab:hover { background: var(--bg-hover); }
.ed-tab.active {
  background: var(--bg);
  color: var(--fg);
  border-top: 2px solid var(--accent);
  border-bottom: 1px solid var(--bg);
  margin-bottom: -1px;
}
.ed-tab .ed-close {
  opacity: 0; font-size: 14px; line-height: 1;
  border: none; background: none; color: var(--fg-dim);
  cursor: pointer; padding: 2px; border-radius: 3px;
}
.ed-tab:hover .ed-close, .ed-tab.active .ed-close { opacity: 0.6; }
.ed-tab .ed-close:hover { opacity: 1; background: var(--selection); }

/* Editor content (code view) -- takes ~60% of editor-area */
#editor-content {
  flex: 6 1 0%;
  overflow: auto;
  position: relative;
  min-height: 200px;
  scrollbar-width: thin;
  scrollbar-color: var(--selection) var(--bg);
}
#editor-content::-webkit-scrollbar { width: 10px; height: 10px; }
#editor-content::-webkit-scrollbar-track { background: var(--bg); }
#editor-content::-webkit-scrollbar-thumb {
  background: var(--selection);
  border-radius: 5px;
  border: 2px solid var(--bg);
}
#editor-content::-webkit-scrollbar-thumb:hover { background: var(--gutter); }
#editor-content::-webkit-scrollbar-corner { background: var(--bg); }

/* Welcome screen when no file is open */
.editor-welcome {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  height: 100%;
  color: var(--comment);
  gap: 12px;
  user-select: none;
}
.editor-welcome h2 { font-size: 20px; font-weight: 400; color: var(--fg-dim); }
.editor-welcome p { font-size: 13px; }
.editor-welcome kbd {
  display: inline-block;
  padding: 2px 6px;
  background: var(--selection);
  border-radius: 3px;
  font-size: 12px;
  color: var(--fg);
}

/* Code table (one row per line) */
.code-table {
  width: max-content;
  min-width: 100%;
  border-collapse: collapse;
  font-size: 13px;
  line-height: 20px;
}
.code-table td { padding: 0; vertical-align: top; white-space: pre; line-height: 20px; height: 20px; }

/* Line number gutter -- sticky so it stays visible during horizontal scroll */
.code-table .ln {
  width: 56px;
  min-width: 56px;
  text-align: right;
  padding-right: 12px;
  color: var(--gutter);
  user-select: none;
  position: sticky;
  left: 0;
  z-index: 2;
  background: var(--bg);
  cursor: pointer;
}
.code-table .ln:hover { color: var(--fg); }

/* Profiling annotation column -- also sticky, pinned after gutter */
.code-table .prof {
  width: 90px;
  min-width: 90px;
  text-align: right;
  padding-right: 10px;
  font-size: 11px;
  font-variant-numeric: tabular-nums;
  color: var(--comment);
  user-select: none;
  border-right: 1px solid var(--border);
  position: sticky;
  left: 56px;
  z-index: 1;
  background: var(--bg);
}
.code-table .prof.hot { color: var(--critical); font-weight: 600; }
.code-table .prof.warm { color: var(--warning); }

/* Heat bar in profiling column */
.heat-bar {
  display: inline-block;
  height: 12px;
  min-width: 2px;
  border-radius: 1px;
  vertical-align: middle;
  margin-right: 4px;
}

/* Event badges (colored dots for non-cycle PMU events).
   Rendered as bullet characters in span.ev-badge with inline color.
   Must be visible (10px), vertically centered, and spaced for legibility. */
.ev-badge {
  display: inline-block;
  font-size: 10px;
  line-height: 1;
  vertical-align: middle;
  margin-left: 2px;
  cursor: default;
}

/* Code column -- no overflow:hidden so long lines scroll via #editor-content */
.code-table .code {
  padding-left: 16px;
  padding-right: 24px;
}

/* Line highlight (hovered / navigated / pinned) */
.code-table tr.highlight td { background: var(--line-hl) !important; }
.code-table tr.pinned td { background: var(--selection) !important; }
.code-table tr.pinned td.ln { color: var(--accent); font-weight: 600; }
.code-table tr:hover td { background: rgba(54, 52, 55, 0.5); }
.code-table tr.hot-line td { transition: background 0.2s ease; }
.code-table tr.hot-line .heat-bar { animation: heat-pulse 2.5s ease-in-out infinite; }
@keyframes heat-pulse {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.55; }
}

/* Syntax highlighting classes */
.s-kw  { color: var(--kw); }   /* keywords: fn, let, if, match, pub, struct, impl... */
.s-str { color: var(--str); }  /* strings */
.s-num { color: var(--num); }  /* numbers */
.s-fn  { color: var(--fn); }   /* function calls */
.s-ty  { color: var(--ty); }   /* types (capitalized idents) */
.s-mac { color: var(--mac); }  /* macros (ident!) */
.s-lt  { color: var(--lt); }   /* lifetimes ('a) */
.s-cmt { color: var(--comment); font-style: italic; }  /* comments */
.s-attr { color: var(--attr); } /* attributes (#[...]) */
.s-op  { color: var(--op); }   /* operators */

/* ─── Bottom Panel (profiling tabs) -- takes ~40% of editor-area ── */
#panel {
  border-top: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  flex: 4 1 0%;
  min-height: 80px;
  max-height: 70vh;
}
/* Resize handle */
#panel-resize {
  height: 4px;
  background: var(--border);
  cursor: ns-resize;
  flex-shrink: 0;
}
#panel-resize:hover { background: var(--accent); }

/* Panel tab bar */
#panel-tabs {
  display: flex;
  align-items: stretch;
  background: var(--bg-darker);
  border-bottom: 1px solid var(--border);
  min-height: 32px;
  flex-shrink: 0;
  gap: 0;
  overflow-x: auto;
  scrollbar-width: none;
}
#panel-tabs::-webkit-scrollbar { height: 0; }
.pt-btn {
  padding: 0 14px;
  border: none;
  background: transparent;
  color: var(--fg-dim);
  font-family: inherit;
  font-size: 12px;
  cursor: pointer;
  border-bottom: 2px solid transparent;
  text-transform: uppercase;
  letter-spacing: 0.5px;
  font-weight: 500;
  white-space: nowrap;
  transition: color 0.15s ease, background 0.15s ease, border-bottom-color 0.2s ease;
}
.pt-btn:hover { color: var(--fg); background: var(--bg-hover); }
.pt-btn.active { color: var(--fg); border-bottom-color: var(--accent); }
.pt-btn:disabled, .pt-btn.disabled {
  color: var(--gutter);
  cursor: default;
  opacity: 0.5;
}
.pt-btn:disabled:hover, .pt-btn.disabled:hover {
  background: transparent;
  color: var(--gutter);
}
#panel-tabs .pt-spacer { flex: 1; }
#panel-tabs .pt-toggle {
  width: 32px; height: 32px;
  border: none; background: transparent;
  color: var(--fg-dim); cursor: pointer;
  font-size: 14px; display: flex; align-items: center; justify-content: center;
}

/* Panel content area */
#panel-content {
  flex: 1;
  overflow-y: auto;
  padding: 12px 20px;
  background: var(--bg);
  min-height: 0;
  scrollbar-width: thin;
  scrollbar-color: var(--selection) var(--bg);
}
#panel-content::-webkit-scrollbar { width: 8px; }
#panel-content::-webkit-scrollbar-track { background: var(--bg); }
#panel-content::-webkit-scrollbar-thumb {
  background: var(--selection);
  border-radius: 4px;
  border: 2px solid var(--bg);
}
#panel-content::-webkit-scrollbar-thumb:hover { background: var(--gutter); }

.tab-pane { display: none; }
.tab-pane.active { display: block; }

/* ─── Panel Content Styles ──────────────────────────────── */

/* Metric card grid */
.metric-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
  gap: 10px;
  margin-bottom: 16px;
}
.metric-card {
  background: var(--bg-darker);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 12px 14px;
  transition: transform 0.15s ease, border-color 0.15s ease, box-shadow 0.15s ease;
}
.metric-card:hover {
  transform: scale(1.02);
  border-color: var(--selection);
  box-shadow: 0 0 8px rgba(255, 216, 102, 0.08);
}
.metric-card .mc-label {
  font-size: 11px;
  color: var(--fg-dim);
  text-transform: uppercase;
  letter-spacing: 0.5px;
  margin-bottom: 4px;
}
.metric-card .mc-value {
  font-size: 18px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
.mc-value.good { color: var(--good); }
.mc-value.warn { color: var(--warning); }
.mc-value.bad  { color: var(--critical); }
.mc-value.info { color: var(--info); }

/* Section headers in panels */
.section-hdr {
  font-size: 12px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.8px;
  color: var(--fg-dim);
  padding: 12px 0 6px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 8px;
}

/* Data tables */
.data-tbl {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
  margin-bottom: 12px;
}
.data-tbl th {
  text-align: left;
  padding: 4px 10px 4px 0;
  color: var(--fg-dim);
  font-weight: 600;
  border-bottom: 1px solid var(--border);
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.5px;
  position: sticky;
  top: 0;
  background: var(--bg);
  z-index: 1;
}
.data-tbl th.r { text-align: right; }
.data-tbl td {
  padding: 3px 10px 3px 0;
  border-bottom: 1px solid rgba(25,24,26,0.5);
  font-variant-numeric: tabular-nums;
}
.data-tbl td.r { text-align: right; }
.data-tbl td.mono { font-family: inherit; }
.data-tbl tbody tr:nth-child(even) td { background: rgba(54, 52, 55, 0.25); }
.data-tbl tr:hover td { background: var(--bg-hover); }

/* Bar chart inline */
.pct-bar {
  display: inline-block;
  height: 10px;
  border-radius: 2px;
  vertical-align: middle;
  min-width: 2px;
}

/* Insight cards */
.insight-card {
  background: var(--bg-darker);
  border-left: 3px solid var(--info);
  border-radius: 0 4px 4px 0;
  padding: 8px 12px;
  margin-bottom: 8px;
}
.insight-card.critical { border-left-color: var(--critical); }
.insight-card.warning  { border-left-color: var(--warning); }
.insight-card .ic-msg { color: var(--fg); font-size: 13px; margin-bottom: 4px; }
.insight-card .ic-sug { color: var(--fg-dim); font-size: 12px; }
.insight-card .ic-sev {
  display: inline-block;
  font-size: 10px; font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.5px;
  padding: 1px 5px;
  border-radius: 3px;
  margin-right: 6px;
}
.ic-sev.critical { background: var(--critical); color: #fff; }
.ic-sev.warning  { background: var(--warning); color: #000; }
.ic-sev.info     { background: rgba(120,220,232,0.2); color: var(--info); }

/* Region tree */
.region-tree { font-size: 12px; }
.region-node { margin-left: 16px; }
.region-hdr {
  display: flex; align-items: center; gap: 6px;
  padding: 3px 0; cursor: pointer; user-select: none;
}
.region-hdr:hover { background: var(--bg-hover); }
.region-arrow { font-size: 10px; width: 12px; text-align: center; transition: transform 0.15s; }
.region-hdr.collapsed .region-arrow { transform: rotate(-90deg); }
.region-name { font-weight: 600; }
.region-ipc { font-size: 11px; }
.region-detail {
  font-size: 11px; color: var(--fg-dim);
  display: flex; gap: 12px; flex-wrap: wrap;
}
.region-children { border-left: 1px solid var(--border); margin-left: 6px; }
.region-children.hidden { display: none; }

/* Line tooltip (on hover in editor) */
.line-tooltip {
  position: fixed;
  background: var(--bg-darker);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 8px 12px;
  font-size: 12px;
  z-index: 1000;
  pointer-events: none;
  box-shadow: 0 4px 12px rgba(0,0,0,0.4);
  max-width: 320px;
}
.line-tooltip.sticky {
  pointer-events: auto;
  border-color: var(--accent);
  box-shadow: 0 4px 16px rgba(0,0,0,0.5);
}
.line-tooltip .tt-hdr { color: var(--fg); font-weight: 600; margin-bottom: 4px; }
.line-tooltip .tt-row { display: flex; justify-content: space-between; gap: 16px; }
.line-tooltip .tt-lbl { color: var(--fg-dim); }
.line-tooltip .tt-val { color: var(--fg); font-variant-numeric: tabular-nums; }

/* ─── Splitter (between editor and panel) ───────────────── */
#splitter {
  grid-column: 3;
  height: 4px;
  background: var(--border);
  cursor: ns-resize;
  flex-shrink: 0;
  z-index: 10;
}
#splitter:hover, #splitter.dragging { background: var(--accent); }

/* ─── Live mode badge ───────────────────────────────────── */
.live-badge {
  display: inline-flex; align-items: center; gap: 4px;
  font-size: 11px; font-weight: 600;
  color: var(--good);
  padding: 2px 8px;
  border-radius: 3px;
  background: rgba(169, 220, 118, 0.12);
}
.live-dot {
  width: 6px; height: 6px;
  border-radius: 50%;
  background: var(--good);
  animation: pulse 2s infinite;
}
@keyframes pulse {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.3; }
}

/* ─── Responsive: hide sidebar on narrow screens ────────── */
@media (max-width: 800px) {
  #app { grid-template-columns: 48px 1fr; }
  #sidebar { display: none; }
}

/* ─── No-file placeholder lines ─────────────────────────── */
.no-source {
  padding: 20px;
  color: var(--comment);
  text-align: center;
}
.no-source code {
  display: block;
  margin-top: 8px;
  color: var(--fg-dim);
  font-size: 12px;
}

/* Clickable hot-line links in panel */
.hot-link {
  color: var(--fn);
  cursor: pointer;
  text-decoration: none;
}
.hot-link:hover { text-decoration: underline; }

/* ─── Selection Highlight (Monokai Pro) ────────────────── */
::selection {
  background: rgba(146, 131, 116, 0.35);
  color: var(--fg);
}

/* ─── Focus States (Accessibility) ─────────────────────── */
:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: -1px;
  border-radius: 2px;
}
.ab-btn:focus-visible,
.ed-tab:focus-visible,
.pt-btn:focus-visible,
.tl-btn:focus-visible,
.ml-toggle:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: -2px;
}
.ft-item:focus-visible {
  outline: 1px solid var(--accent);
  outline-offset: -1px;
  background: var(--bg-hover);
}

/* ─── Sidebar Resize Handle ────────────────────────────── */
#sidebar::after {
  content: '';
  position: absolute;
  top: 0;
  right: -2px;
  width: 4px;
  height: 100%;
  cursor: ew-resize;
  z-index: 20;
  transition: background 0.15s ease;
}
#sidebar:hover::after {
  background: var(--accent);
}

/* ─── Empty State (no-data placeholders) ─────────────── */
.empty-state {
  display: flex; flex-direction: column; align-items: center; justify-content: center;
  padding: 32px 16px; text-align: center; color: var(--comment);
}
.es-icon {
  font-size: 32px; margin-bottom: 8px; opacity: 0.6;
  filter: grayscale(60%);
}
.es-title {
  font-size: 14px; font-weight: 600; color: var(--fg-dim);
  margin-bottom: 6px;
}
.es-detail {
  font-size: 12px; color: var(--comment); max-width: 400px; line-height: 1.6;
}
.es-detail code {
  background: var(--bg-darker); padding: 1px 4px; border-radius: 3px;
  font-size: 11px; color: var(--fg-dim);
}

/* Clickable hot-line links in CPU tab */
.hot-line-link {
  color: var(--fn);
  cursor: pointer;
  text-decoration: none;
}
.hot-line-link:hover { text-decoration: underline; color: var(--accent); }

/* ─── Search Bar (Ctrl+F) ──────────────────────────────── */
.search-bar {
  display: none;
  align-items: center;
  gap: 6px;
  padding: 4px 12px;
  background: var(--bg-darker);
  border-bottom: 1px solid var(--border);
  flex-shrink: 0;
}
.sb-input {
  flex: 1;
  max-width: 300px;
  padding: 3px 8px;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 3px;
  color: var(--fg);
  font-family: inherit;
  font-size: 13px;
  outline: none;
}
.sb-input:focus { border-color: var(--accent); }
.sb-count {
  font-size: 11px;
  color: var(--fg-dim);
  min-width: 60px;
  text-align: center;
}
.sb-prev, .sb-next, .sb-close {
  width: 24px; height: 24px;
  display: flex; align-items: center; justify-content: center;
  border: none; background: transparent;
  color: var(--fg-dim); cursor: pointer;
  border-radius: 3px; font-size: 12px;
}
.sb-prev:hover, .sb-next:hover, .sb-close:hover {
  background: var(--bg-hover); color: var(--fg);
}

/* Search highlights in code */
.search-hl {
  background: rgba(255, 216, 102, 0.3);
  color: inherit;
  border-radius: 1px;
}
.search-hl.search-hl-active, .search-hl-active {
  background: rgba(255, 216, 102, 0.7);
  color: #000;
  border-radius: 1px;
  outline: 1px solid var(--accent);
}

/* ─── Quick-Open Palette (Ctrl+P) ─────────────────────── */
.quick-open {
  display: none;
  position: fixed;
  top: 80px;
  left: 50%;
  transform: translateX(-50%);
  width: 520px;
  max-width: 90vw;
  background: var(--bg-darker);
  border: 1px solid var(--border);
  border-radius: 6px;
  box-shadow: 0 8px 32px rgba(0,0,0,0.5);
  z-index: 2000;
  overflow: hidden;
}
.qo-input {
  width: 100%;
  padding: 10px 14px;
  background: var(--bg);
  border: none;
  border-bottom: 1px solid var(--border);
  color: var(--fg);
  font-family: inherit;
  font-size: 14px;
  outline: none;
}
.qo-list {
  max-height: 320px;
  overflow-y: auto;
  scrollbar-width: thin;
  scrollbar-color: var(--selection) transparent;
}
.qo-list::-webkit-scrollbar { width: 6px; }
.qo-list::-webkit-scrollbar-thumb { background: var(--selection); border-radius: 3px; }
.qo-item {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 14px;
  cursor: pointer;
  user-select: none;
}
.qo-item:hover, .qo-item.selected { background: var(--bg-hover); }
.qo-item.selected { background: var(--selection); }
.qo-name { color: var(--fg); font-size: 13px; }
.qo-path { color: var(--comment); font-size: 11px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.qo-empty { padding: 16px; text-align: center; color: var(--comment); font-size: 13px; }

/* ─── Function List in Sidebar ─────────────────────────── */
.fn-list {
  border-top: 1px solid var(--border);
  background: var(--bg-darker);
}
.fn-list-hdr {
  padding: 8px 16px 6px;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 1px;
  color: var(--fg-dim);
  user-select: none;
  display: flex;
  align-items: center;
  gap: 4px;
}
.fn-list-hdr .fn-list-arrow {
  font-size: 10px;
  transition: transform 0.15s;
  display: inline-block;
}
.fn-list-hdr.collapsed .fn-list-arrow { transform: rotate(-90deg); }
.fn-list-items {
  max-height: 300px;
  overflow-y: auto;
  padding-bottom: 4px;
  scrollbar-width: thin;
  scrollbar-color: var(--selection) transparent;
}
.fn-list-items::-webkit-scrollbar { width: 6px; }
.fn-list-items::-webkit-scrollbar-thumb { background: var(--selection); border-radius: 3px; }
.fn-list-items.hidden { display: none; }
.fn-list-item {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 2px 16px 2px 24px;
  cursor: pointer;
  user-select: none;
  font-size: 12px;
}
.fn-list-item:hover { background: var(--bg-hover); }
.fn-list-name { color: var(--fn); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 1; }
.fn-list-line { color: var(--comment); font-size: 11px; flex-shrink: 0; }
.fn-list-cycles { color: var(--critical); font-size: 11px; flex-shrink: 0; font-variant-numeric: tabular-nums; }

/* ─── Minimap Heat Indicator ───────────────────────────── */
.minimap {
  position: absolute;
  top: 0;
  right: 0;
  width: 28px;
  height: 100%;
  background: rgba(34, 31, 34, 0.8);
  border-left: 1px solid var(--border);
  z-index: 5;
  cursor: pointer;
}
.minimap-canvas {
  display: block;
  width: 24px;
  margin: 0 auto;
}
.minimap-viewport {
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  background: rgba(255, 255, 255, 0.1);
  border: 1px solid rgba(255, 255, 255, 0.15);
  border-radius: 1px;
  pointer-events: none;
  min-height: 8px;
}

/* ─── Print Styles ─────────────────────────────────────── */
@media print {
  *, *::before, *::after { color-adjust: exact; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  html, body { height: auto; overflow: visible; }
  body { background: #fff; color: #222; font-size: 10px; }
  #app {
    display: block;
    height: auto;
    overflow: visible;
  }
  #activity-bar { display: none; }
  #sidebar { display: none; }
  #editor-area {
    display: block;
    overflow: visible;
  }
  #editor-tabs { display: none; }
  #editor-content {
    flex: none;
    height: auto !important;
    overflow: visible;
    break-inside: avoid;
  }
  #splitter { display: none; }
  #panel {
    flex: none;
    height: auto;
    max-height: none;
    overflow: visible;
    border-top: 2px solid #ccc;
    page-break-before: always;
  }
  #panel-tabs { display: none; }
  #panel-content {
    overflow: visible;
    height: auto;
  }
  .tab-pane { display: block !important; page-break-inside: avoid; margin-bottom: 16px; }
  .tab-pane::before {
    content: attr(id);
    display: block;
    font-size: 14px;
    font-weight: 700;
    text-transform: uppercase;
    border-bottom: 1px solid #ccc;
    padding-bottom: 4px;
    margin-bottom: 8px;
  }
  .metric-card {
    border: 1px solid #ccc;
    box-shadow: none;
    transform: none !important;
  }
  .metric-card:hover { transform: none !important; box-shadow: none; }
  .code-table .ln { position: static; background: transparent; }
  .code-table .prof { position: static; background: transparent; }
  .heat-bar { animation: none !important; }
  .live-badge { display: none; }
  .line-tooltip { display: none !important; }
  .search-bar { display: none !important; }
  .quick-open { display: none !important; }
  .fn-list { display: none; }
  .minimap { display: none; }
  /* Darken syntax colors for print legibility */
  .s-kw  { color: #c7254e; }
  .s-str { color: #2e7d32; }
  .s-num { color: #6a1b9a; }
  .s-fn  { color: #0277bd; }
  .s-ty  { color: #f57f17; }
  .s-cmt { color: #757575; }
  /* Hide interactive controls that have no meaning in print */
  .tl-btn, .ml-toggle { display: none; }
  .tl-controls, .ml-controls { display: none !important; }
  .tl-legend { flex-wrap: wrap; }
  /* Timeline: show canvas at fixed height, hide tooltip */
  .timeline-container { height: auto !important; min-height: 0 !important; }
  #tl-canvas { height: 200px !important; }
  #tl-tooltip { display: none !important; }
  #tl-overview { display: none; }
  /* Multi-level: stack panes vertically in print */
  #ml-panes {
    display: block !important;
    height: auto !important;
  }
  .ml-pane {
    display: block !important;
    height: auto !important;
    max-height: 400px;
    overflow: visible;
    page-break-inside: avoid;
    margin-bottom: 12px;
    border: 1px solid #ccc !important;
  }
  .ml-pane-body { overflow: visible !important; height: auto !important; }
  .ml-pane-hdr { background: #f5f5f5 !important; color: #333 !important; }
}

/* ─── Timeline Controls ───────────────────────────────── */
.tl-btn {
  padding: 2px 10px;
  background: var(--bg-darker);
  color: var(--fg-dim);
  border: 1px solid var(--border);
  border-radius: 3px;
  cursor: pointer;
  font-family: inherit;
  font-size: 12px;
  line-height: 1.4;
  user-select: none;
  transition: background 0.12s ease, color 0.12s ease;
}
.tl-btn:hover { background: var(--bg-hover); color: var(--fg); }
.tl-btn.active { background: var(--selection); color: var(--fg); }

/* ─── Timeline Container ────────────────────────────────── */
.timeline-container {
  position: relative;
  height: 100%;
  min-height: 400px;
}
.tl-controls {
  display: flex;
  gap: 8px;
  padding: 4px 0;
  align-items: center;
  font-size: 12px;
}
.tl-legend {
  display: flex;
  gap: 16px;
  padding: 8px 0;
  font-size: 11px;
  color: var(--comment);
}

/* ─── Multi-Level Code View ─────────────────────────────── */

/* Pane container */
.ml-pane {
  display: flex;
  flex-direction: column;
  overflow: hidden;
  border: 1px solid var(--border);
  background: var(--bg);
}

/* Pane header (Source, MIR, IR, ASM labels) */
.ml-pane-hdr {
  padding: 4px 8px;
  background: var(--bg-darker);
  font-size: 11px;
  color: var(--comment);
  border-bottom: 1px solid var(--border);
  flex-shrink: 0;
  user-select: none;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.5px;
}

/* Pane body (scrollable code area) */
.ml-pane-body {
  flex: 1;
  overflow: auto;
  font-size: 12px;
  line-height: 18px;
  font-family: 'JetBrains Mono', 'Consolas', monospace;
  padding: 0;
  scrollbar-width: thin;
  scrollbar-color: var(--selection) transparent;
}
.ml-pane-body::-webkit-scrollbar { width: 6px; height: 6px; }
.ml-pane-body::-webkit-scrollbar-thumb { background: var(--selection); border-radius: 3px; }
.ml-pane-body::-webkit-scrollbar-thumb:hover { background: var(--gutter); }
.ml-pane-body::-webkit-scrollbar-track { background: transparent; }

/* Controls bar (function selector + toggle buttons) */
.ml-controls {
  display: flex;
  gap: 8px;
  padding: 4px 0;
  align-items: center;
  font-size: 12px;
}

/* Pane toggle button (reuses tl-btn base, adds toggle behavior) */
.ml-toggle {
  padding: 2px 10px;
  background: var(--bg-darker);
  color: var(--fg-dim);
  border: 1px solid var(--border);
  border-radius: 3px;
  cursor: pointer;
  font-family: inherit;
  font-size: 12px;
  line-height: 1.4;
  user-select: none;
  transition: background 0.12s ease, color 0.12s ease;
}
.ml-toggle:hover { background: var(--bg-hover); color: var(--fg); }
.ml-toggle.active { background: var(--selection); color: var(--fg); border-color: var(--accent); }

/* Cross-level highlight (yellow outline on linked rows) */
.ml-highlight {
  outline: 1px solid var(--accent) !important;
  background: rgba(255, 216, 102, 0.12) !important;
}

/* Source pane rows */
.ml-src-line {
  cursor: pointer;
  transition: background 0.1s ease;
}
.ml-src-line:hover { background: var(--line-hl) !important; }

/* ASM pane rows */
.ml-asm-insn {
  cursor: pointer;
  transition: background 0.1s ease;
}
.ml-asm-insn:hover { background: var(--line-hl) !important; }

/* IR pane rows */
.ml-ir-insn {
  cursor: pointer;
  transition: background 0.1s ease;
}
.ml-ir-insn:hover { background: var(--line-hl) !important; }

/* MIR pane rows */
.ml-mir-stmt {
  cursor: pointer;
  transition: background 0.1s ease;
}
.ml-mir-stmt:hover { background: var(--line-hl) !important; }

/* Shared table inside multi-level panes */
.ml-code-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
  line-height: 18px;
}
.ml-code-table td {
  padding: 0;
  vertical-align: top;
  white-space: pre;
}
.ml-code-table tr:hover { background: var(--line-hl) !important; }

/* ─── Responsive: 4-pane code view stacks on narrow screens ── */
@media (max-width: 1200px) {
  #ml-panes {
    grid-template-columns: repeat(2, 1fr) !important;
    grid-template-rows: 1fr 1fr;
  }
}
@media (max-width: 700px) {
  #ml-panes {
    grid-template-columns: 1fr !important;
    grid-template-rows: repeat(4, 1fr);
  }
}
"#;

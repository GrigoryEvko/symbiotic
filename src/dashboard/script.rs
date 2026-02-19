//! Client-side JavaScript for the VS Code-like dashboard.
//!
//! Two constants:
//! - `JS_BASE`: Core interactivity (file nav, code rendering, syntax highlighting, tabs)
//! - `JS_LIVE`: Auto-refresh polling (only embedded in online/live mode)

/// Core dashboard JavaScript — embedded in both offline and online modes.
///
/// Responsibilities:
/// 1. Parse embedded JSON data (`#profiling-data`)
/// 2. Render code editor with syntax highlighting + line profiling annotations
/// 3. File tree navigation (sidebar click → open file in editor)
/// 4. Editor tab management (open, switch, close)
/// 5. Panel tab switching (profiling tabs)
/// 6. Line hover tooltips with detailed metrics
/// 7. Hot-line click navigation (panel → editor)
/// 8. Splitter drag to resize editor/panel ratio
pub const JS_BASE: &str = r#"
(function() {
  'use strict';

  // ─── State ──────────────────────────────────────────────
  const data = JSON.parse(document.getElementById('profiling-data').textContent);
  const files = data.files || [];
  const sampleConfig = data.sample_config || {cycles:1000000,l1d_miss:10000,llc_miss:1000,branch_miss:100000,dtlb_miss:10000};
  let openTabs = [];      // [{idx, scrollTop}]
  let activeFileIdx = -1;
  let tooltip = null;

  // ─── Elements ───────────────────────────────────────────
  const editorTabs = document.getElementById('editor-tabs');
  const editorContent = document.getElementById('editor-content');
  const panelContent = document.getElementById('panel-content');

  // ─── Syntax Highlighting ────────────────────────────────
  // Simple tokenizer for Rust — good enough for Monokai Pro appearance.
  // Not a real parser; handles the most visible constructs.
  const KW = new Set([
    'as','async','await','break','const','continue','crate','dyn','else',
    'enum','extern','false','fn','for','if','impl','in','let','loop',
    'match','mod','move','mut','pub','ref','return','self','Self',
    'static','struct','super','trait','true','type','unsafe','use',
    'where','while','yield','macro_rules',
  ]);
  const BUILTIN_TY = new Set([
    'bool','char','f32','f64','i8','i16','i32','i64','i128','isize',
    'str','u8','u16','u32','u64','u128','usize','String','Vec','Box',
    'Option','Result','Arc','Rc','Mutex','HashMap','BTreeMap','Some',
    'None','Ok','Err','PhantomData','Pin','Cell','RefCell',
  ]);

  function highlightLine(text) {
    let out = '';
    let i = 0;
    const len = text.length;

    while (i < len) {
      // Line comment
      if (text[i] === '/' && text[i+1] === '/') {
        out += '<span class="s-cmt">' + esc(text.slice(i)) + '</span>';
        break;
      }
      // Block comment start (simplified — no nesting)
      if (text[i] === '/' && text[i+1] === '*') {
        let end = text.indexOf('*/', i + 2);
        if (end === -1) end = len - 2;
        out += '<span class="s-cmt">' + esc(text.slice(i, end + 2)) + '</span>';
        i = end + 2;
        continue;
      }
      // String literal
      if (text[i] === '"') {
        let j = i + 1;
        while (j < len && text[j] !== '"') { if (text[j] === '\\') j++; j++; }
        out += '<span class="s-str">' + esc(text.slice(i, j + 1)) + '</span>';
        i = j + 1;
        continue;
      }
      // Char literal
      if (text[i] === "'" && i + 2 < len && /[a-z]/.test(text[i+1]) && (text[i+2] === "'" || /[a-z_]/.test(text[i+1]))) {
        // Lifetime 'a or char 'x'
        if (text[i+2] === "'") {
          out += '<span class="s-str">' + esc(text.slice(i, i+3)) + '</span>';
          i += 3;
          continue;
        }
        // Lifetime
        let j = i + 1;
        while (j < len && /[a-zA-Z0-9_]/.test(text[j])) j++;
        out += '<span class="s-lt">' + esc(text.slice(i, j)) + '</span>';
        i = j;
        continue;
      }
      // Attribute #[...]
      if (text[i] === '#' && text[i+1] === '[') {
        let depth = 1, j = i + 2;
        while (j < len && depth > 0) {
          if (text[j] === '[') depth++;
          else if (text[j] === ']') depth--;
          j++;
        }
        out += '<span class="s-attr">' + esc(text.slice(i, j)) + '</span>';
        i = j;
        continue;
      }
      // Number
      if (/[0-9]/.test(text[i]) && (i === 0 || !/[a-zA-Z_]/.test(text[i-1]))) {
        let j = i;
        if (text[j] === '0' && (text[j+1] === 'x' || text[j+1] === 'b' || text[j+1] === 'o')) j += 2;
        while (j < len && /[0-9a-fA-F_.]/.test(text[j])) j++;
        // Type suffix
        while (j < len && /[a-z]/.test(text[j])) j++;
        out += '<span class="s-num">' + esc(text.slice(i, j)) + '</span>';
        i = j;
        continue;
      }
      // Identifier / keyword / type / macro
      if (/[a-zA-Z_]/.test(text[i])) {
        let j = i;
        while (j < len && /[a-zA-Z0-9_]/.test(text[j])) j++;
        const word = text.slice(i, j);
        if (text[j] === '!') {
          out += '<span class="s-mac">' + esc(word + '!') + '</span>';
          i = j + 1;
          continue;
        }
        if (KW.has(word)) {
          out += '<span class="s-kw">' + esc(word) + '</span>';
        } else if (BUILTIN_TY.has(word) || (word[0] >= 'A' && word[0] <= 'Z' && word.length > 1)) {
          out += '<span class="s-ty">' + esc(word) + '</span>';
        } else if (text[j] === '(') {
          out += '<span class="s-fn">' + esc(word) + '</span>';
        } else {
          out += esc(word);
        }
        i = j;
        continue;
      }
      // Operators
      if ('=!<>&|+-*/%^~?'.includes(text[i])) {
        out += '<span class="s-op">' + esc(text[i]) + '</span>';
        i++;
        continue;
      }
      // Default
      out += esc(text[i]);
      i++;
    }
    return out;
  }

  function esc(s) {
    return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }

  // ─── Number Formatting ─────────────────────────────────
  function fmtNum(n) {
    if (n >= 1e9) return (n / 1e9).toFixed(1) + 'G';
    if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
    if (n >= 1e3) return (n / 1e3).toFixed(1) + 'K';
    return String(n);
  }

  function fmtPct(n) { return n.toFixed(1) + '%'; }

  // ─── Heat Level (0-5) ──────────────────────────────────
  function heatLevel(cycleSamples, maxCycles) {
    if (!cycleSamples || !maxCycles) return 0;
    const ratio = cycleSamples / maxCycles;
    if (ratio > 0.50) return 5;
    if (ratio > 0.25) return 4;
    if (ratio > 0.10) return 3;
    if (ratio > 0.03) return 2;
    if (ratio > 0.005) return 1;
    return 0;
  }

  const heatColors = [
    'transparent',
    'rgba(255,97,136,0.04)',
    'rgba(255,97,136,0.10)',
    'rgba(255,97,136,0.18)',
    'rgba(255,97,136,0.28)',
    'rgba(255,97,136,0.42)',
  ];

  // ─── File Tree Click ───────────────────────────────────
  document.querySelectorAll('.ft-item[data-file]').forEach(el => {
    el.addEventListener('click', () => {
      const idx = parseInt(el.dataset.file, 10);
      openFile(idx);
    });
  });

  // Directory toggle
  document.querySelectorAll('.ft-dir').forEach(el => {
    el.addEventListener('click', () => {
      el.classList.toggle('collapsed');
      const children = el.nextElementSibling;
      if (children && children.classList.contains('ft-children')) {
        children.classList.toggle('hidden');
      }
    });
  });

  // ─── Open File in Editor ───────────────────────────────
  function openFile(idx) {
    if (idx < 0 || idx >= files.length) return;
    // Check if tab already open
    let tab = openTabs.find(t => t.idx === idx);
    if (!tab) {
      tab = { idx, scrollTop: 0 };
      openTabs.push(tab);
      renderEditorTabs();
    }
    switchToFile(idx);
  }

  function switchToFile(idx) {
    // Save scroll position of current file
    if (activeFileIdx >= 0) {
      const cur = openTabs.find(t => t.idx === activeFileIdx);
      if (cur) cur.scrollTop = editorContent.scrollTop;
    }
    activeFileIdx = idx;
    renderEditorTabs();
    renderCode(idx);
    // Restore scroll
    const tab = openTabs.find(t => t.idx === idx);
    if (tab) editorContent.scrollTop = tab.scrollTop;
    // Highlight in sidebar
    document.querySelectorAll('.ft-item').forEach(el => el.classList.remove('active'));
    const sidebarItem = document.querySelector('.ft-item[data-file="' + idx + '"]');
    if (sidebarItem) sidebarItem.classList.add('active');
  }

  function closeFile(idx) {
    openTabs = openTabs.filter(t => t.idx !== idx);
    if (activeFileIdx === idx) {
      if (openTabs.length > 0) {
        switchToFile(openTabs[openTabs.length - 1].idx);
      } else {
        activeFileIdx = -1;
        renderEditorTabs();
        showWelcome();
      }
    } else {
      renderEditorTabs();
    }
  }

  // ─── Editor Tab Bar ────────────────────────────────────
  function renderEditorTabs() {
    let html = '';
    for (const tab of openTabs) {
      const f = files[tab.idx];
      const name = f.path.split('/').pop();
      const cls = tab.idx === activeFileIdx ? 'ed-tab active' : 'ed-tab';
      html += '<button class="' + cls + '" data-idx="' + tab.idx + '">'
        + '<span>' + esc(name) + '</span>'
        + '<span class="ed-close" data-close="' + tab.idx + '">&times;</span>'
        + '</button>';
    }
    editorTabs.innerHTML = html;
    // Bind clicks
    editorTabs.querySelectorAll('.ed-tab').forEach(btn => {
      btn.addEventListener('click', (e) => {
        if (e.target.classList.contains('ed-close')) {
          closeFile(parseInt(e.target.dataset.close, 10));
        } else {
          switchToFile(parseInt(btn.dataset.idx, 10));
        }
      });
    });
  }

  // ─── Render Code with Annotations ──────────────────────
  function renderCode(idx) {
    const f = files[idx];
    if (!f.content) {
      editorContent.innerHTML = '<div class="no-source">'
        + '<p>Source not available</p>'
        + '<code>' + esc(f.path) + '</code>'
        + '</div>';
      return;
    }
    const lines = f.content.split('\n');
    const metrics = f.lines || {};
    // Find max cycles for heat scaling
    let maxCycles = 0;
    for (const k in metrics) {
      if (metrics[k].cycles > maxCycles) maxCycles = metrics[k].cycles;
    }
    // Total cycles for percentage
    const totalCycles = f.total_cycles || 0;

    let html = '<table class="code-table"><tbody>';
    for (let i = 0; i < lines.length; i++) {
      const lineNum = i + 1;
      const m = metrics[lineNum];
      const heat = m ? heatLevel(m.cycles, maxCycles) : 0;
      const bgStyle = heat > 0 ? ' style="background:' + heatColors[heat] + '"' : '';

      // Line number
      html += '<tr class="' + (heat >= 4 ? 'hot-line' : '') + '"' + bgStyle + '>';
      html += '<td class="ln">' + lineNum + '</td>';

      // Profiling annotation
      if (m && m.cycles > 0) {
        const estCycles = m.cycles * sampleConfig.cycles;
        const pct = totalCycles > 0 ? (m.cycles / totalCycles * 100) : 0;
        const cls = heat >= 4 ? 'prof hot' : heat >= 2 ? 'prof warm' : 'prof';
        const barW = Math.max(2, Math.min(40, (m.cycles / maxCycles) * 40));
        html += '<td class="' + cls + '" data-line="' + lineNum + '" data-fidx="' + idx + '">'
          + '<span class="heat-bar" style="width:' + barW + 'px;background:' + heatColors[Math.min(heat+1,5)] + '"></span>'
          + fmtNum(estCycles)
          + '</td>';
      } else {
        html += '<td class="prof"></td>';
      }

      // Code with syntax highlighting
      html += '<td class="code">' + highlightLine(lines[i]) + '</td>';
      html += '</tr>';
    }
    html += '</tbody></table>';
    editorContent.innerHTML = html;

    // Bind hover tooltips
    editorContent.querySelectorAll('td.prof[data-line]').forEach(td => {
      td.addEventListener('mouseenter', showTooltip);
      td.addEventListener('mouseleave', hideTooltip);
    });
  }

  // ─── Welcome Screen ───────────────────────────────────
  function showWelcome() {
    const fileCount = files.length;
    editorContent.innerHTML = '<div class="editor-welcome">'
      + '<h2>Symbiot Profiling Dashboard</h2>'
      + '<p>' + fileCount + ' profiled source files</p>'
      + '<p>Click a file in the sidebar to inspect per-line performance</p>'
      + '</div>';
  }

  // ─── Tooltips ──────────────────────────────────────────
  function showTooltip(e) {
    const td = e.currentTarget;
    const lineNum = parseInt(td.dataset.line, 10);
    const fIdx = parseInt(td.dataset.fidx, 10);
    const f = files[fIdx];
    const m = f.lines[lineNum];
    if (!m) return;

    if (!tooltip) {
      tooltip = document.createElement('div');
      tooltip.className = 'line-tooltip';
      document.body.appendChild(tooltip);
    }

    const sc = sampleConfig;
    let html = '<div class="tt-hdr">Line ' + lineNum + '</div>';
    html += row('Cycles (est)', fmtNum(m.cycles * sc.cycles));
    html += row('Cycle samples', String(m.cycles));
    if (m.l1d_misses) html += row('L1D misses (est)', fmtNum(m.l1d_misses * sc.l1d_miss));
    if (m.llc_misses) html += row('LLC misses (est)', fmtNum(m.llc_misses * sc.llc_miss));
    if (m.branch_misses) html += row('Branch misses (est)', fmtNum(m.branch_misses * sc.branch_miss));
    if (m.dtlb_misses) html += row('DTLB misses (est)', fmtNum(m.dtlb_misses * sc.dtlb_miss));
    const total = f.total_cycles || 1;
    html += row('File share', fmtPct(m.cycles / total * 100));

    tooltip.innerHTML = html;
    tooltip.style.display = 'block';
    positionTooltip(e);
  }

  function row(label, val) {
    return '<div class="tt-row"><span class="tt-lbl">' + label + '</span><span class="tt-val">' + val + '</span></div>';
  }

  function positionTooltip(e) {
    if (!tooltip) return;
    const x = e.clientX + 12;
    const y = e.clientY - 8;
    tooltip.style.left = Math.min(x, window.innerWidth - 340) + 'px';
    tooltip.style.top = Math.min(y, window.innerHeight - 200) + 'px';
  }

  function hideTooltip() {
    if (tooltip) tooltip.style.display = 'none';
  }

  document.addEventListener('mousemove', (e) => {
    if (tooltip && tooltip.style.display === 'block') positionTooltip(e);
  });

  // ─── Panel Tab Switching ───────────────────────────────
  document.querySelectorAll('.pt-btn[data-tab]').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.pt-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
      const pane = document.getElementById('tab-' + btn.dataset.tab);
      if (pane) pane.classList.add('active');
    });
  });

  // ─── Hot-Line Click Navigation ─────────────────────────
  document.addEventListener('click', (e) => {
    const link = e.target.closest('.hot-link');
    if (!link) return;
    e.preventDefault();
    const fIdx = parseInt(link.dataset.fidx, 10);
    const line = parseInt(link.dataset.line, 10);
    if (isNaN(fIdx) || isNaN(line)) return;
    openFile(fIdx);
    // Scroll to line after rendering
    requestAnimationFrame(() => {
      const row = editorContent.querySelector('tr:nth-child(' + line + ')');
      if (row) {
        row.scrollIntoView({ behavior: 'smooth', block: 'center' });
        row.classList.add('highlight');
        setTimeout(() => row.classList.remove('highlight'), 2000);
      }
    });
  });

  // ─── Splitter Drag ─────────────────────────────────────
  const splitter = document.getElementById('splitter');
  const editorArea = document.getElementById('editor-area');
  if (splitter && editorArea) {
    let dragging = false;
    let startY = 0;
    let startEditorH = 0;
    const container = editorArea;
    const codeWrap = editorContent.parentElement || editorContent;

    splitter.addEventListener('mousedown', (e) => {
      dragging = true;
      startY = e.clientY;
      startEditorH = editorContent.offsetHeight;
      splitter.classList.add('dragging');
      e.preventDefault();
    });

    document.addEventListener('mousemove', (e) => {
      if (!dragging) return;
      const dy = e.clientY - startY;
      const newH = Math.max(100, startEditorH + dy);
      editorContent.style.height = newH + 'px';
      editorContent.style.flex = 'none';
    });

    document.addEventListener('mouseup', () => {
      if (dragging) {
        dragging = false;
        splitter.classList.remove('dragging');
      }
    });
  }

  // ─── Activity Bar Toggle ───────────────────────────────
  document.querySelectorAll('.ab-btn[data-panel]').forEach(btn => {
    btn.addEventListener('click', () => {
      const sidebar = document.getElementById('sidebar');
      if (btn.classList.contains('active')) {
        btn.classList.remove('active');
        sidebar.classList.add('hidden');
      } else {
        document.querySelectorAll('.ab-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        sidebar.classList.remove('hidden');
      }
    });
  });

  // ─── Initialize ────────────────────────────────────────
  // Open the hottest file by default if available
  if (files.length > 0) {
    openFile(0);  // files are sorted by cycles desc
  } else {
    showWelcome();
  }
})();
"#;

/// Auto-refresh JavaScript — only embedded in online/live mode.
///
/// Polls `/ui/tab/{activeTab}` every 1s and swaps the active panel content.
/// Also refreshes the currently viewed file's profiling annotations.
pub const JS_LIVE: &str = r#"
(function() {
  'use strict';
  let activePanel = 'overview';
  let refreshTimer = null;

  function startRefresh() {
    refreshTimer = setInterval(async () => {
      try {
        const resp = await fetch('/ui/tab/' + activePanel);
        if (resp.ok) {
          const html = await resp.text();
          const pane = document.getElementById('tab-' + activePanel);
          if (pane) pane.innerHTML = html;
        }
      } catch(e) { /* ignore transient errors */ }
    }, 1000);
  }

  // Track active panel
  document.querySelectorAll('.pt-btn[data-tab]').forEach(btn => {
    btn.addEventListener('click', () => {
      activePanel = btn.dataset.tab;
    });
  });

  // Live badge
  const badge = document.querySelector('.live-badge');
  if (badge) badge.style.display = 'inline-flex';

  startRefresh();
})();
"#;

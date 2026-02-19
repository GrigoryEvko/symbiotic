//! Client-side JavaScript for the VS Code-like dashboard.
//!
//! Two constants:
//! - `JS_BASE`: Core interactivity (file nav, code rendering, syntax highlighting, tabs,
//!   keyboard shortcuts, search, minimap, function list, region tree toggle)
//! - `JS_LIVE`: Auto-refresh polling (only embedded in online/live mode)

/// Core dashboard JavaScript -- embedded in both offline and online modes.
///
/// Responsibilities:
///  1. Parse embedded JSON data (`#profiling-data`)
///  2. Render code editor with syntax highlighting + line profiling annotations
///  3. File tree navigation (sidebar click -> open file in editor)
///  4. Editor tab management (open, switch, close)
///  5. Panel tab switching (profiling tabs) with unified `activePanel` tracking
///  6. Line hover tooltips with detailed metrics
///  7. Sticky tooltip on line-number click (persists until click-away)
///  8. Hot-line click navigation (panel -> editor)
///  9. Splitter drag to resize editor/panel ratio (flex-basis approach)
/// 10. Keyboard shortcuts (Ctrl+P, Ctrl+F, Escape, 1-8, j/k)
/// 11. Quick-open palette (Ctrl+P -- filter sidebar files)
/// 12. Search in file (Ctrl+F -- highlight matches, Enter/Shift+Enter cycle)
/// 13. Function list in sidebar (collapsible, click to jump)
/// 14. Region tree expand/collapse
/// 15. Minimap heat indicator
pub const JS_BASE: &str = r#"
(function() {
  'use strict';

  // ─── State ──────────────────────────────────────────────
  var data = JSON.parse(document.getElementById('profiling-data').textContent);
  var files = data.files || [];
  var sampleConfig = data.sample_config || {cycles:1000000,l1d_miss:10000,llc_miss:1000,branch_miss:100000,dtlb_miss:10000};
  var openTabs = [];      // [{idx, scrollTop}]
  var activeFileIdx = -1;
  var tooltip = null;
  var stickyTooltipLine = -1;  // line number with pinned tooltip, -1 = none
  var activePanel = 'overview'; // unified panel tab tracking (shared with JS_LIVE)

  // ─── Elements ───────────────────────────────────────────
  var editorTabs = document.getElementById('editor-tabs');
  var editorContent = document.getElementById('editor-content');
  var panelContent = document.getElementById('panel-content');
  var panel = document.getElementById('panel');

  // Expose activePanel globally so JS_LIVE can read it
  window.__symbiotActivePanel = function() { return activePanel; };
  window.__symbiotSetActivePanel = function(p) { activePanel = p; };

  // ─── Syntax Highlighting ────────────────────────────────
  // Simple tokenizer for Rust -- good enough for Monokai Pro appearance.
  var KW = new Set([
    'as','async','await','break','const','continue','crate','dyn','else',
    'enum','extern','false','fn','for','if','impl','in','let','loop',
    'match','mod','move','mut','pub','ref','return','self','Self',
    'static','struct','super','trait','true','type','unsafe','use',
    'where','while','yield','macro_rules',
  ]);
  var BUILTIN_TY = new Set([
    'bool','char','f32','f64','i8','i16','i32','i64','i128','isize',
    'str','u8','u16','u32','u64','u128','usize','String','Vec','Box',
    'Option','Result','Arc','Rc','Mutex','HashMap','BTreeMap','Some',
    'None','Ok','Err','PhantomData','Pin','Cell','RefCell',
  ]);

  function highlightLine(text) {
    var out = '';
    var i = 0;
    var len = text.length;

    while (i < len) {
      // Line comment
      if (text[i] === '/' && text[i+1] === '/') {
        out += '<span class="s-cmt">' + esc(text.slice(i)) + '</span>';
        break;
      }
      // Block comment start (simplified -- no nesting)
      if (text[i] === '/' && text[i+1] === '*') {
        var end = text.indexOf('*/', i + 2);
        if (end === -1) end = len - 2;
        out += '<span class="s-cmt">' + esc(text.slice(i, end + 2)) + '</span>';
        i = end + 2;
        continue;
      }
      // String literal
      if (text[i] === '"') {
        var j = i + 1;
        while (j < len && text[j] !== '"') { if (text[j] === '\\') j++; j++; }
        out += '<span class="s-str">' + esc(text.slice(i, j + 1)) + '</span>';
        i = j + 1;
        continue;
      }
      // Char literal / Lifetime
      if (text[i] === "'" && i + 2 < len && /[a-z]/.test(text[i+1])) {
        if (text[i+2] === "'") {
          // char literal 'x'
          out += '<span class="s-str">' + esc(text.slice(i, i+3)) + '</span>';
          i += 3;
          continue;
        }
        // Lifetime 'a, 'static, etc.
        var j = i + 1;
        while (j < len && /[a-zA-Z0-9_]/.test(text[j])) j++;
        out += '<span class="s-lt">' + esc(text.slice(i, j)) + '</span>';
        i = j;
        continue;
      }
      // Attribute #[...]
      if (text[i] === '#' && text[i+1] === '[') {
        var depth = 1, j = i + 2;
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
        var j = i;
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
        var j = i;
        while (j < len && /[a-zA-Z0-9_]/.test(text[j])) j++;
        var word = text.slice(i, j);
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
    var ratio = cycleSamples / maxCycles;
    if (ratio > 0.50) return 5;
    if (ratio > 0.25) return 4;
    if (ratio > 0.10) return 3;
    if (ratio > 0.03) return 2;
    if (ratio > 0.005) return 1;
    return 0;
  }

  var heatColors = [
    'transparent',
    'rgba(255,97,136,0.04)',
    'rgba(255,97,136,0.10)',
    'rgba(255,97,136,0.18)',
    'rgba(255,97,136,0.28)',
    'rgba(255,97,136,0.42)',
  ];

  // ─── File Tree Click ───────────────────────────────────
  document.querySelectorAll('.ft-item[data-file]').forEach(function(el) {
    el.addEventListener('click', function() {
      var idx = parseInt(el.dataset.file, 10);
      openFile(idx);
    });
  });

  // Directory toggle
  document.querySelectorAll('.ft-dir').forEach(function(el) {
    el.addEventListener('click', function() {
      el.classList.toggle('collapsed');
      var children = el.nextElementSibling;
      if (children && children.classList.contains('ft-children')) {
        children.classList.toggle('hidden');
      }
    });
  });

  // ─── Open File in Editor ───────────────────────────────
  function openFile(idx) {
    if (idx < 0 || idx >= files.length) return;
    var tab = null;
    for (var i = 0; i < openTabs.length; i++) {
      if (openTabs[i].idx === idx) { tab = openTabs[i]; break; }
    }
    if (!tab) {
      tab = { idx: idx, scrollTop: 0 };
      openTabs.push(tab);
      renderEditorTabs();
    }
    switchToFile(idx);
  }

  function switchToFile(idx) {
    // Save scroll position of current file
    if (activeFileIdx >= 0) {
      for (var i = 0; i < openTabs.length; i++) {
        if (openTabs[i].idx === activeFileIdx) {
          openTabs[i].scrollTop = editorContent.scrollTop;
          break;
        }
      }
    }
    activeFileIdx = idx;
    renderEditorTabs();
    renderCode(idx);
    renderMinimap(idx);
    renderFunctionList(idx);
    // Restore scroll
    for (var i = 0; i < openTabs.length; i++) {
      if (openTabs[i].idx === idx) {
        editorContent.scrollTop = openTabs[i].scrollTop;
        break;
      }
    }
    // Highlight in sidebar
    document.querySelectorAll('.ft-item').forEach(function(el) { el.classList.remove('active'); });
    var sidebarItem = document.querySelector('.ft-item[data-file="' + idx + '"]');
    if (sidebarItem) sidebarItem.classList.add('active');
  }

  function closeFile(idx) {
    openTabs = openTabs.filter(function(t) { return t.idx !== idx; });
    if (activeFileIdx === idx) {
      if (openTabs.length > 0) {
        switchToFile(openTabs[openTabs.length - 1].idx);
      } else {
        activeFileIdx = -1;
        renderEditorTabs();
        showWelcome();
        removeMinimap();
        removeFunctionList();
      }
    } else {
      renderEditorTabs();
    }
  }

  // ─── Editor Tab Bar ────────────────────────────────────
  function renderEditorTabs() {
    var html = '';
    for (var ti = 0; ti < openTabs.length; ti++) {
      var tab = openTabs[ti];
      var f = files[tab.idx];
      var name = f.path.split('/').pop();
      var cls = tab.idx === activeFileIdx ? 'ed-tab active' : 'ed-tab';
      html += '<button class="' + cls + '" data-idx="' + tab.idx + '">'
        + '<span>' + esc(name) + '</span>'
        + '<span class="ed-close" data-close="' + tab.idx + '">&times;</span>'
        + '</button>';
    }
    editorTabs.innerHTML = html;
    editorTabs.querySelectorAll('.ed-tab').forEach(function(btn) {
      btn.addEventListener('click', function(e) {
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
    var f = files[idx];
    if (!f.content) {
      editorContent.innerHTML = '<div class="no-source">'
        + '<p>Source not available</p>'
        + '<code>' + esc(f.path) + '</code>'
        + '</div>';
      return;
    }
    var lines = f.content.split('\n');
    var metrics = f.lines || {};
    // Find max cycles for heat scaling
    var maxCycles = 0;
    for (var k in metrics) {
      if (metrics[k].cycles > maxCycles) maxCycles = metrics[k].cycles;
    }
    var totalCycles = f.total_cycles || 0;

    var html = '<table class="code-table"><tbody>';
    for (var i = 0; i < lines.length; i++) {
      var lineNum = i + 1;
      var m = metrics[lineNum];
      var heat = m ? heatLevel(m.cycles, maxCycles) : 0;
      var bgStyle = heat > 0 ? ' style="background:' + heatColors[heat] + '"' : '';

      html += '<tr data-ln="' + lineNum + '" class="' + (heat >= 4 ? 'hot-line' : '') + '"' + bgStyle + '>';
      // Line number gutter -- clickable for sticky tooltip
      html += '<td class="ln" data-line="' + lineNum + '" data-fidx="' + idx + '">' + lineNum + '</td>';

      // Profiling annotation
      if (m && m.cycles > 0) {
        var estCycles = m.cycles * sampleConfig.cycles;
        var cls = heat >= 4 ? 'prof hot' : heat >= 2 ? 'prof warm' : 'prof';
        var barW = Math.max(2, Math.min(40, (m.cycles / maxCycles) * 40));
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

    // Bind hover tooltips on profiling annotation cells
    editorContent.querySelectorAll('td.prof[data-line]').forEach(function(td) {
      td.addEventListener('mouseenter', showTooltip);
      td.addEventListener('mouseleave', hideTooltip);
    });

    // Bind line-number click for sticky tooltip
    editorContent.querySelectorAll('td.ln[data-line]').forEach(function(td) {
      td.addEventListener('click', handleLineClick);
    });
  }

  // ─── Welcome Screen ───────────────────────────────────
  function showWelcome() {
    editorContent.innerHTML = '<div class="editor-welcome">'
      + '<h2>Symbiot Profiling Dashboard</h2>'
      + '<p>' + files.length + ' profiled source files</p>'
      + '<p>Click a file in the sidebar to inspect per-line performance</p>'
      + '<p style="margin-top:12px;color:var(--fg-dim);font-size:12px">'
      + '<kbd>Ctrl+P</kbd> Quick open &nbsp; <kbd>Ctrl+F</kbd> Search &nbsp; <kbd>1-8</kbd> Panel tabs &nbsp; <kbd>j/k</kbd> Scroll'
      + '</p>'
      + '</div>';
  }

  // ─── Tooltips ──────────────────────────────────────────
  function buildTooltipHtml(lineNum, fIdx) {
    var f = files[fIdx];
    var m = (f.lines || {})[lineNum];
    if (!m || !m.cycles) return null;

    var sc = sampleConfig;
    var html = '<div class="tt-hdr">Line ' + lineNum + '</div>';
    html += ttRow('Cycles (est)', fmtNum(m.cycles * sc.cycles));
    html += ttRow('Cycle samples', String(m.cycles));
    if (m.l1d_misses) html += ttRow('L1D misses (est)', fmtNum(m.l1d_misses * sc.l1d_miss));
    if (m.llc_misses) html += ttRow('LLC misses (est)', fmtNum(m.llc_misses * sc.llc_miss));
    if (m.branch_misses) html += ttRow('Branch misses (est)', fmtNum(m.branch_misses * sc.branch_miss));
    if (m.dtlb_misses) html += ttRow('DTLB misses (est)', fmtNum(m.dtlb_misses * sc.dtlb_miss));
    var total = f.total_cycles || 1;
    html += ttRow('File share', fmtPct(m.cycles / total * 100));
    return html;
  }

  function showTooltip(e) {
    // Do not override a sticky (pinned) tooltip
    if (stickyTooltipLine >= 0) return;
    var td = e.currentTarget;
    var lineNum = parseInt(td.dataset.line, 10);
    var fIdx = parseInt(td.dataset.fidx, 10);
    var html = buildTooltipHtml(lineNum, fIdx);
    if (!html) return;

    ensureTooltip();
    tooltip.innerHTML = html;
    tooltip.style.display = 'block';
    tooltip.classList.remove('sticky');
    positionTooltip(e);
  }

  function ttRow(label, val) {
    return '<div class="tt-row"><span class="tt-lbl">' + label + '</span><span class="tt-val">' + val + '</span></div>';
  }

  function ensureTooltip() {
    if (!tooltip) {
      tooltip = document.createElement('div');
      tooltip.className = 'line-tooltip';
      document.body.appendChild(tooltip);
    }
  }

  function positionTooltip(e) {
    if (!tooltip) return;
    var x = e.clientX + 12;
    var y = e.clientY - 8;
    tooltip.style.left = Math.min(x, window.innerWidth - 340) + 'px';
    tooltip.style.top = Math.min(y, window.innerHeight - 200) + 'px';
  }

  function hideTooltip() {
    if (stickyTooltipLine >= 0) return; // sticky tooltip overrides hover hide
    if (tooltip) tooltip.style.display = 'none';
  }

  function dismissStickyTooltip() {
    stickyTooltipLine = -1;
    if (tooltip) {
      tooltip.style.display = 'none';
      tooltip.classList.remove('sticky');
    }
    // Remove highlight from pinned line
    editorContent.querySelectorAll('tr.pinned').forEach(function(tr) {
      tr.classList.remove('pinned');
    });
  }

  document.addEventListener('mousemove', function(e) {
    if (tooltip && tooltip.style.display === 'block' && stickyTooltipLine < 0) {
      positionTooltip(e);
    }
  });

  // ─── Line Click -> Sticky Tooltip ─────────────────────
  function handleLineClick(e) {
    var td = e.currentTarget;
    var lineNum = parseInt(td.dataset.line, 10);
    var fIdx = parseInt(td.dataset.fidx, 10);

    // If clicking the same pinned line, dismiss
    if (stickyTooltipLine === lineNum) {
      dismissStickyTooltip();
      return;
    }

    // Dismiss previous
    dismissStickyTooltip();

    var html = buildTooltipHtml(lineNum, fIdx);
    if (!html) {
      // No profiling data -- just highlight the line
      var tr = editorContent.querySelector('tr[data-ln="' + lineNum + '"]');
      if (tr) {
        tr.classList.add('pinned');
        stickyTooltipLine = lineNum;
      }
      return;
    }

    stickyTooltipLine = lineNum;
    ensureTooltip();
    tooltip.innerHTML = html;
    tooltip.style.display = 'block';
    tooltip.classList.add('sticky');

    // Position near the clicked line number
    var rect = td.getBoundingClientRect();
    tooltip.style.left = Math.min(rect.right + 8, window.innerWidth - 340) + 'px';
    tooltip.style.top = Math.min(rect.top, window.innerHeight - 200) + 'px';

    // Highlight the row
    var tr = editorContent.querySelector('tr[data-ln="' + lineNum + '"]');
    if (tr) tr.classList.add('pinned');
  }

  // Click away to dismiss sticky tooltip
  document.addEventListener('click', function(e) {
    if (stickyTooltipLine < 0) return;
    // If clicking inside the tooltip itself, do nothing
    if (tooltip && tooltip.contains(e.target)) return;
    // If clicking a line number, handleLineClick takes care of it
    if (e.target.closest('td.ln[data-line]')) return;
    dismissStickyTooltip();
  });

  // ─── Panel Tab Switching (unified tracking) ────────────
  document.querySelectorAll('.pt-btn[data-tab]').forEach(function(btn) {
    btn.addEventListener('click', function() {
      document.querySelectorAll('.pt-btn').forEach(function(b) { b.classList.remove('active'); });
      btn.classList.add('active');
      document.querySelectorAll('.tab-pane').forEach(function(p) { p.classList.remove('active'); });
      var pane = document.getElementById('tab-' + btn.dataset.tab);
      if (pane) pane.classList.add('active');
      // Unified active panel tracking -- shared state with JS_LIVE
      activePanel = btn.dataset.tab;
      if (window.__symbiotSetActivePanel) window.__symbiotSetActivePanel(activePanel);
      // Re-bind region tree toggles when switching to regions tab
      if (btn.dataset.tab === 'regions') {
        requestAnimationFrame(bindRegionTreeToggles);
      }
    });
  });

  // ─── Hot-Line Click Navigation ─────────────────────────
  document.addEventListener('click', function(e) {
    var link = e.target.closest('.hot-link');
    if (!link) return;
    e.preventDefault();
    var fIdx = parseInt(link.dataset.fidx, 10);
    var line = parseInt(link.dataset.line, 10);
    if (isNaN(fIdx) || isNaN(line)) return;
    openFile(fIdx);
    scrollToLine(line);
  });

  function scrollToLine(line) {
    requestAnimationFrame(function() {
      var row = editorContent.querySelector('tr[data-ln="' + line + '"]');
      if (row) {
        row.scrollIntoView({ behavior: 'smooth', block: 'center' });
        row.classList.add('highlight');
        setTimeout(function() { row.classList.remove('highlight'); }, 2000);
      }
    });
  }

  // ─── Splitter Drag (flex-basis approach) ───────────────
  // Layout: #editor-area is flex-direction:column containing:
  //   #editor-tabs (flex-shrink:0)
  //   #editor-content (flex:1)
  //   #splitter (flex-shrink:0, 4px)
  //   #panel (flex: see below)
  // We resize by adjusting flex proportions of editor-content and panel.
  var splitter = document.getElementById('splitter');
  var editorArea = document.getElementById('editor-area');
  if (splitter && editorArea && panel) {
    var dragging = false;
    var startY = 0;
    var startEditorFlex = 0;
    var startPanelFlex = 0;

    splitter.addEventListener('mousedown', function(e) {
      dragging = true;
      startY = e.clientY;
      startEditorFlex = editorContent.offsetHeight;
      startPanelFlex = panel.offsetHeight;
      // Prevent text selection during drag
      document.body.style.userSelect = 'none';
      document.body.style.cursor = 'ns-resize';
      splitter.classList.add('dragging');
      e.preventDefault();
    });

    document.addEventListener('mousemove', function(e) {
      if (!dragging) return;
      var dy = e.clientY - startY;
      var newEditorH = startEditorFlex + dy;
      var newPanelH = startPanelFlex - dy;
      // Enforce minimums: editor at least 80px, panel at least 60px
      if (newEditorH < 80) { newEditorH = 80; newPanelH = startEditorFlex + startPanelFlex - 80; }
      if (newPanelH < 60) { newPanelH = 60; newEditorH = startEditorFlex + startPanelFlex - 60; }
      // Use flex-grow ratios to maintain proportional sizing
      editorContent.style.flex = newEditorH + ' 0 0px';
      panel.style.flex = newPanelH + ' 0 0px';
    });

    document.addEventListener('mouseup', function() {
      if (dragging) {
        dragging = false;
        document.body.style.userSelect = '';
        document.body.style.cursor = '';
        splitter.classList.remove('dragging');
      }
    });
  }

  // ─── Activity Bar Toggle ───────────────────────────────
  document.querySelectorAll('.ab-btn[data-panel]').forEach(function(btn) {
    btn.addEventListener('click', function() {
      var sidebar = document.getElementById('sidebar');
      if (btn.classList.contains('active')) {
        btn.classList.remove('active');
        sidebar.classList.add('hidden');
      } else {
        document.querySelectorAll('.ab-btn').forEach(function(b) { b.classList.remove('active'); });
        btn.classList.add('active');
        sidebar.classList.remove('hidden');
      }
    });
  });

  // ─── Region Tree Expand/Collapse ───────────────────────
  function bindRegionTreeToggles() {
    document.querySelectorAll('.region-hdr').forEach(function(hdr) {
      // Avoid double-binding
      if (hdr.dataset.bound) return;
      hdr.dataset.bound = '1';
      hdr.addEventListener('click', function() {
        hdr.classList.toggle('collapsed');
        // Find the .region-children inside the same .region-node parent
        var node = hdr.parentElement;
        if (!node) return;
        var children = node.querySelector('.region-children');
        if (children) {
          children.classList.toggle('hidden');
        }
      });
    });
  }
  // Bind on initial load (regions tab might already be rendered)
  bindRegionTreeToggles();

  // ─── Function List in Sidebar ──────────────────────────
  var fnListContainer = null;

  function renderFunctionList(idx) {
    removeFunctionList();
    var f = files[idx];
    if (!f || !f.functions || f.functions.length === 0) return;

    fnListContainer = document.createElement('div');
    fnListContainer.className = 'fn-list';
    fnListContainer.id = 'fn-list';

    var hdr = document.createElement('div');
    hdr.className = 'fn-list-hdr';
    hdr.innerHTML = '<span class="fn-list-arrow">&#9660;</span> FUNCTIONS (' + f.functions.length + ')';
    hdr.style.cursor = 'pointer';
    var listDiv = document.createElement('div');
    listDiv.className = 'fn-list-items';

    // Sort functions by cycles (hottest first)
    var sorted = f.functions.slice().sort(function(a, b) {
      return (b.cycles || 0) - (a.cycles || 0);
    });

    for (var i = 0; i < sorted.length; i++) {
      var fn = sorted[i];
      var item = document.createElement('div');
      item.className = 'fn-list-item';
      item.dataset.line = fn.start_line;
      var nameSpan = '<span class="fn-list-name">' + esc(fn.name) + '</span>';
      var lineSpan = '<span class="fn-list-line">:' + fn.start_line + '</span>';
      var cycleSpan = fn.cycles > 0 ? '<span class="fn-list-cycles">' + fmtNum(fn.cycles * sampleConfig.cycles) + '</span>' : '';
      item.innerHTML = nameSpan + lineSpan + cycleSpan;
      listDiv.appendChild(item);
    }

    // Toggle collapse
    hdr.addEventListener('click', function() {
      hdr.classList.toggle('collapsed');
      listDiv.classList.toggle('hidden');
    });

    // Click function to jump to line
    listDiv.addEventListener('click', function(e) {
      var item = e.target.closest('.fn-list-item');
      if (!item) return;
      var line = parseInt(item.dataset.line, 10);
      if (!isNaN(line)) scrollToLine(line);
    });

    fnListContainer.appendChild(hdr);
    fnListContainer.appendChild(listDiv);

    // Insert into sidebar after file-tree
    var fileTree = document.querySelector('.file-tree');
    if (fileTree) {
      fileTree.parentNode.insertBefore(fnListContainer, fileTree.nextSibling);
    }
  }

  function removeFunctionList() {
    if (fnListContainer && fnListContainer.parentNode) {
      fnListContainer.parentNode.removeChild(fnListContainer);
    }
    fnListContainer = null;
  }

  // ─── Minimap Heat Indicator ────────────────────────────
  var minimapEl = null;
  var minimapScrollHandler = null;

  function renderMinimap(idx) {
    removeMinimap();
    var f = files[idx];
    if (!f || !f.content) return;
    var lines = f.content.split('\n');
    var metrics = f.lines || {};
    var maxCycles = 0;
    for (var k in metrics) {
      if (metrics[k].cycles > maxCycles) maxCycles = metrics[k].cycles;
    }
    if (maxCycles === 0) return; // no profiling data, skip minimap

    minimapEl = document.createElement('div');
    minimapEl.className = 'minimap';
    minimapEl.id = 'minimap';

    // Canvas for heat marks
    var canvas = document.createElement('canvas');
    canvas.width = 24;
    var canvasH = Math.max(100, Math.min(editorContent.offsetHeight || 400, 800));
    canvas.height = canvasH;
    canvas.className = 'minimap-canvas';
    var ctx = canvas.getContext('2d');
    var totalLines = lines.length;

    // Draw heat marks
    for (var k in metrics) {
      var ln = parseInt(k, 10);
      var m = metrics[k];
      if (!m.cycles) continue;
      var ratio = m.cycles / maxCycles;
      var y = ((ln - 1) / totalLines) * canvasH;
      var h = Math.max(1, canvasH / totalLines);
      var alpha = 0.15 + ratio * 0.85;
      ctx.fillStyle = 'rgba(255,97,136,' + alpha.toFixed(2) + ')';
      ctx.fillRect(0, Math.floor(y), canvas.width, Math.ceil(h));
    }

    // Viewport indicator (shows current scroll position)
    var viewport = document.createElement('div');
    viewport.className = 'minimap-viewport';
    minimapEl.appendChild(canvas);
    minimapEl.appendChild(viewport);

    // Insert after editor-content (sibling in the flex layout)
    editorContent.parentNode.insertBefore(minimapEl, editorContent.nextSibling);

    // Update viewport indicator on scroll
    function updateViewport() {
      if (!editorContent.scrollHeight || !minimapEl) return;
      var scrollRatio = editorContent.scrollTop / editorContent.scrollHeight;
      var visibleRatio = editorContent.clientHeight / editorContent.scrollHeight;
      viewport.style.top = (scrollRatio * canvasH) + 'px';
      viewport.style.height = Math.max(8, visibleRatio * canvasH) + 'px';
    }
    minimapScrollHandler = updateViewport;
    editorContent.addEventListener('scroll', updateViewport);
    updateViewport();

    // Click on minimap to scroll to that position
    minimapEl.addEventListener('click', function(e) {
      var rect = canvas.getBoundingClientRect();
      var clickRatio = (e.clientY - rect.top) / rect.height;
      editorContent.scrollTop = clickRatio * editorContent.scrollHeight;
    });
  }

  function removeMinimap() {
    if (minimapScrollHandler) {
      editorContent.removeEventListener('scroll', minimapScrollHandler);
      minimapScrollHandler = null;
    }
    if (minimapEl && minimapEl.parentNode) {
      minimapEl.parentNode.removeChild(minimapEl);
    }
    minimapEl = null;
  }

  // ─── Quick-Open Palette (Ctrl+P) ──────────────────────
  var paletteEl = null;
  var paletteInput = null;
  var paletteList = null;
  var paletteVisible = false;

  function showPalette() {
    if (paletteVisible) { hidePalette(); return; }
    if (!paletteEl) {
      paletteEl = document.createElement('div');
      paletteEl.className = 'quick-open';
      paletteEl.innerHTML = '<input class="qo-input" type="text" placeholder="Search files..." autocomplete="off">'
        + '<div class="qo-list"></div>';
      document.body.appendChild(paletteEl);
      paletteInput = paletteEl.querySelector('.qo-input');
      paletteList = paletteEl.querySelector('.qo-list');

      paletteInput.addEventListener('input', filterPalette);
      paletteInput.addEventListener('keydown', function(e) {
        if (e.key === 'Enter') {
          var sel = paletteList.querySelector('.qo-item.selected') || paletteList.querySelector('.qo-item');
          if (sel) {
            openFile(parseInt(sel.dataset.file, 10));
            hidePalette();
          }
        } else if (e.key === 'ArrowDown') {
          movePaletteSelection(1);
          e.preventDefault();
        } else if (e.key === 'ArrowUp') {
          movePaletteSelection(-1);
          e.preventDefault();
        } else if (e.key === 'Escape') {
          hidePalette();
        }
      });
      paletteList.addEventListener('click', function(e) {
        var item = e.target.closest('.qo-item');
        if (item) {
          openFile(parseInt(item.dataset.file, 10));
          hidePalette();
        }
      });
    }

    paletteEl.style.display = 'block';
    paletteVisible = true;
    paletteInput.value = '';
    filterPalette();
    paletteInput.focus();
  }

  function hidePalette() {
    if (paletteEl) paletteEl.style.display = 'none';
    paletteVisible = false;
  }

  function filterPalette() {
    var query = paletteInput.value.toLowerCase();
    var html = '';
    var count = 0;
    for (var i = 0; i < files.length && count < 20; i++) {
      var f = files[i];
      var name = f.path.split('/').pop();
      var path = f.path;
      if (query && name.toLowerCase().indexOf(query) === -1 && path.toLowerCase().indexOf(query) === -1) continue;
      var sel = count === 0 ? ' selected' : '';
      html += '<div class="qo-item' + sel + '" data-file="' + i + '">'
        + '<span class="qo-name">' + esc(name) + '</span>'
        + '<span class="qo-path">' + esc(path) + '</span>'
        + '</div>';
      count++;
    }
    if (count === 0) {
      html = '<div class="qo-empty">No matching files</div>';
    }
    paletteList.innerHTML = html;
  }

  function movePaletteSelection(dir) {
    if (!paletteList) return;
    var items = paletteList.querySelectorAll('.qo-item');
    if (items.length === 0) return;
    var current = -1;
    for (var i = 0; i < items.length; i++) {
      if (items[i].classList.contains('selected')) { current = i; break; }
    }
    if (current >= 0) items[current].classList.remove('selected');
    var next = current + dir;
    if (next < 0) next = items.length - 1;
    if (next >= items.length) next = 0;
    items[next].classList.add('selected');
    items[next].scrollIntoView({ block: 'nearest' });
  }

  // ─── Search in File (Ctrl+F) ──────────────────────────
  var searchBarEl = null;
  var searchInput = null;
  var searchVisible = false;
  var searchCurrent = -1;

  function showSearchBar() {
    if (activeFileIdx < 0) return;
    if (!searchBarEl) {
      searchBarEl = document.createElement('div');
      searchBarEl.className = 'search-bar';
      searchBarEl.innerHTML = '<input class="sb-input" type="text" placeholder="Find in file..." autocomplete="off">'
        + '<span class="sb-count"></span>'
        + '<button class="sb-prev" title="Previous (Shift+Enter)">&#9650;</button>'
        + '<button class="sb-next" title="Next (Enter)">&#9660;</button>'
        + '<button class="sb-close" title="Close (Escape)">&times;</button>';
      // Insert before editor-content
      editorContent.parentNode.insertBefore(searchBarEl, editorContent);
      searchInput = searchBarEl.querySelector('.sb-input');

      searchInput.addEventListener('input', doSearch);
      searchInput.addEventListener('keydown', function(e) {
        if (e.key === 'Enter' && e.shiftKey) {
          navigateSearch(-1);
          e.preventDefault();
        } else if (e.key === 'Enter') {
          navigateSearch(1);
          e.preventDefault();
        } else if (e.key === 'Escape') {
          hideSearchBar();
        }
      });
      searchBarEl.querySelector('.sb-prev').addEventListener('click', function() { navigateSearch(-1); });
      searchBarEl.querySelector('.sb-next').addEventListener('click', function() { navigateSearch(1); });
      searchBarEl.querySelector('.sb-close').addEventListener('click', hideSearchBar);
    }

    searchBarEl.style.display = 'flex';
    searchVisible = true;
    searchInput.focus();
    searchInput.select();
  }

  function hideSearchBar() {
    if (searchBarEl) searchBarEl.style.display = 'none';
    searchVisible = false;
    clearSearchHighlights();
  }

  function clearSearchHighlights() {
    editorContent.querySelectorAll('.search-hl, .search-hl-active').forEach(function(el) {
      var parent = el.parentNode;
      if (parent) {
        parent.replaceChild(document.createTextNode(el.textContent), el);
        parent.normalize();
      }
    });
    searchCurrent = -1;
  }

  function doSearch() {
    clearSearchHighlights();
    var query = searchInput.value;
    var countEl = searchBarEl.querySelector('.sb-count');
    if (!query) {
      countEl.textContent = '';
      return;
    }

    // Walk all code cells and highlight matches
    var codeTds = editorContent.querySelectorAll('td.code');
    var queryLower = query.toLowerCase();

    codeTds.forEach(function(td) {
      highlightTextInNode(td, query, queryLower);
    });

    // Collect all marks
    var allMarks = editorContent.querySelectorAll('.search-hl');
    var matchCount = allMarks.length;
    searchCurrent = matchCount > 0 ? 0 : -1;
    if (searchCurrent >= 0) {
      allMarks[0].classList.add('search-hl-active');
      allMarks[0].scrollIntoView({ behavior: 'smooth', block: 'center' });
    }

    countEl.textContent = matchCount > 0 ? (searchCurrent + 1) + '/' + matchCount : 'No results';
  }

  function highlightTextInNode(node, query, queryLower) {
    // Walk text nodes and wrap matches with <mark class="search-hl">
    var walker = document.createTreeWalker(node, NodeFilter.SHOW_TEXT, null, false);
    var textNodes = [];
    while (walker.nextNode()) textNodes.push(walker.currentNode);

    for (var i = 0; i < textNodes.length; i++) {
      var tn = textNodes[i];
      var text = tn.textContent;
      var textLower = text.toLowerCase();
      var idx = textLower.indexOf(queryLower);
      if (idx === -1) continue;

      // Split and wrap
      var frag = document.createDocumentFragment();
      var lastIdx = 0;
      while (idx !== -1) {
        if (idx > lastIdx) {
          frag.appendChild(document.createTextNode(text.substring(lastIdx, idx)));
        }
        var mark = document.createElement('mark');
        mark.className = 'search-hl';
        mark.textContent = text.substring(idx, idx + query.length);
        frag.appendChild(mark);
        lastIdx = idx + query.length;
        idx = textLower.indexOf(queryLower, lastIdx);
      }
      if (lastIdx < text.length) {
        frag.appendChild(document.createTextNode(text.substring(lastIdx)));
      }
      tn.parentNode.replaceChild(frag, tn);
    }
  }

  function navigateSearch(dir) {
    var allMarks = editorContent.querySelectorAll('.search-hl');
    if (allMarks.length === 0) return;

    // Remove active class from all
    allMarks.forEach(function(m) { m.classList.remove('search-hl-active'); });

    searchCurrent += dir;
    if (searchCurrent >= allMarks.length) searchCurrent = 0;
    if (searchCurrent < 0) searchCurrent = allMarks.length - 1;

    allMarks[searchCurrent].classList.add('search-hl-active');
    allMarks[searchCurrent].scrollIntoView({ behavior: 'smooth', block: 'center' });

    var countEl = searchBarEl.querySelector('.sb-count');
    countEl.textContent = (searchCurrent + 1) + '/' + allMarks.length;
  }

  // ─── Keyboard Shortcuts ────────────────────────────────
  document.addEventListener('keydown', function(e) {
    // Ctrl+P -> Quick open palette
    if ((e.ctrlKey || e.metaKey) && e.key === 'p') {
      e.preventDefault();
      showPalette();
      return;
    }

    // Ctrl+F -> Search in file
    if ((e.ctrlKey || e.metaKey) && e.key === 'f') {
      e.preventDefault();
      showSearchBar();
      return;
    }

    // Escape -> close overlays
    if (e.key === 'Escape') {
      if (searchVisible) { hideSearchBar(); return; }
      if (paletteVisible) { hidePalette(); return; }
      dismissStickyTooltip();
      return;
    }

    // Do not intercept if user is typing in an input
    if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA') return;

    // 1-8 -> Switch panel tabs
    var tabNum = parseInt(e.key, 10);
    if (tabNum >= 1 && tabNum <= 8 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      var panelBtns = document.querySelectorAll('.pt-btn[data-tab]');
      if (tabNum <= panelBtns.length) {
        panelBtns[tabNum - 1].click();
        return;
      }
    }

    // j/k -> Scroll editor
    if (e.key === 'j') {
      editorContent.scrollTop += 60;
      return;
    }
    if (e.key === 'k') {
      editorContent.scrollTop -= 60;
      return;
    }
    // g -> scroll to top, G -> scroll to bottom
    if (e.key === 'g' && !e.shiftKey) {
      editorContent.scrollTop = 0;
      return;
    }
    if (e.key === 'G') {
      editorContent.scrollTop = editorContent.scrollHeight;
      return;
    }
  });

  // ─── Initialize ────────────────────────────────────────
  if (files.length > 0) {
    openFile(0);  // files are sorted by cycles desc
  } else {
    showWelcome();
  }
})();
"#;

/// Auto-refresh JavaScript -- only embedded in online/live mode.
///
/// Polls `/ui/tab/{activeTab}` every 1s and swaps the active panel content.
/// Uses the unified `activePanel` state from JS_BASE via window globals,
/// eliminating the duplicate tracking that previously existed.
pub const JS_LIVE: &str = r#"
(function() {
  'use strict';

  function getActivePanel() {
    // Read from the unified state exposed by JS_BASE
    if (window.__symbiotActivePanel) return window.__symbiotActivePanel();
    return 'overview';
  }

  function startRefresh() {
    setInterval(function() {
      var panel = getActivePanel();
      fetch('/ui/tab/' + panel).then(function(resp) {
        if (resp.ok) return resp.text();
        return null;
      }).then(function(html) {
        if (!html) return;
        var pane = document.getElementById('tab-' + getActivePanel());
        if (pane) pane.innerHTML = html;
      }).catch(function() { /* ignore transient errors */ });
    }, 1000);
  }

  // Live badge
  var badge = document.querySelector('.live-badge');
  if (badge) badge.style.display = 'inline-flex';

  startRefresh();
})();
"#;

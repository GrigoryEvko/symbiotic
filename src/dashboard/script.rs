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
        var badges = '';
        if (m.llc_misses)       badges += '<span class="ev-badge" style="color:#ff6188" title="LLC:'+m.llc_misses+'">●</span>';
        if (m.branch_misses)    badges += '<span class="ev-badge" style="color:#fc9867" title="br:'+m.branch_misses+'">●</span>';
        if (m.dtlb_misses)      badges += '<span class="ev-badge" style="color:#78dce8" title="DTLB:'+m.dtlb_misses+'">●</span>';
        if (m.ibs_op)           badges += '<span class="ev-badge" style="color:#a9dc76" title="IBS-Op:'+m.ibs_op+'">●</span>';
        if (m.ibs_fetch)        badges += '<span class="ev-badge" style="color:#c0e880" title="IBS-Fetch:'+m.ibs_fetch+'">●</span>';
        if (m.page_fault_maj)   badges += '<span class="ev-badge" style="color:#ffd866" title="pgf:'+m.page_fault_maj+'">●</span>';
        if (m.cpu_migration)    badges += '<span class="ev-badge" style="color:#ab9df2" title="mig:'+m.cpu_migration+'">●</span>';
        if (m.alignment_fault)  badges += '<span class="ev-badge" style="color:#f8f8f2" title="aln:'+m.alignment_fault+'">●</span>';
        html += '<td class="' + cls + '" data-line="' + lineNum + '" data-fidx="' + idx + '">'
          + '<span class="heat-bar" style="width:' + barW + 'px;background:' + heatColors[Math.min(heat+1,5)] + '"></span>'
          + fmtNum(estCycles)
          + badges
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
    if (m.ibs_op) html += ttRow('IBS-Op samples', fmtNum(m.ibs_op) + ' (precise)');
    if (m.ibs_fetch) html += ttRow('IBS-Fetch samples', fmtNum(m.ibs_fetch) + ' (precise)');
    if (m.page_fault_maj) html += ttRow('Major page faults', fmtNum(m.page_fault_maj));
    if (m.cpu_migration) html += ttRow('CPU migrations', fmtNum(m.cpu_migration));
    if (m.alignment_fault) html += ttRow('Alignment faults', fmtNum(m.alignment_fault));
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
    if (tabNum >= 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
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

  // Expose parsed data for timeline + assembly scripts
  window.__symbiotData = data;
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

/// Canvas-based nsys-style timeline swimlane renderer.
///
/// Reads `window.__symbiotData.timeline` and renders:
/// - Per-thread swimlane rows with colored event blocks
/// - Mouse wheel zoom, drag pan, hover tooltips
/// - Overview minimap with viewport indicator
/// - Zoom/Fit control buttons
pub const JS_TIMELINE: &str = r#"
(function() {
  'use strict';
  var data = window.__symbiotData;
  if (!data) return;
  var tl = data.timeline;

  var canvas = document.getElementById('tl-canvas');
  var overview = document.getElementById('tl-overview');
  var ttip = document.getElementById('tl-tooltip');
  var info = document.getElementById('tl-info');
  var empty = document.getElementById('tl-empty');

  if (!canvas || !tl || !tl.events || tl.events.length === 0) {
    if (canvas) canvas.style.display = 'none';
    if (overview) overview.style.display = 'none';
    if (empty) empty.style.display = 'flex';
    return;
  }

  var events = tl.events;
  var tids = tl.tids || [];
  var T0 = tl.start_ns;
  var T1 = tl.end_ns;
  var totalDur = T1 - T0 || 1;

  // View state (ns range being displayed)
  var vStart = T0, vEnd = T1;

  // Layout
  var ROW_H = 22;
  var LABEL_W = 72;
  var HDR_H = 18;

  // Colors by serde tag
  var COL = {
    Region:    '#78dce8',
    OffCpu:    '#7a7a7a',
    Syscall:   '#ffd866',
    Lock:      '#ff6188',
    PmuSample: '#ab9df2'
  };

  // Per-event-type colors and names for PMU sample differentiation
  var PMU_COL = {0:'#ab9df2',1:'#fc9867',2:'#ff6188',3:'#fc9867',4:'#78dce8',
                 5:'#a9dc76',6:'#c0e880',7:'#ffd866',8:'#ab9df2',9:'#f8f8f2'};
  var PMU_NAME = {0:'cycles',1:'L1D-miss',2:'LLC-miss',3:'branch-miss',4:'DTLB-miss',
                  5:'IBS-Op',6:'IBS-Fetch',7:'pgfault',8:'cpu-migrate',9:'align-fault'};

  var ctx = canvas.getContext('2d');
  var ovCtx = overview.getContext('2d');

  // TID → row index
  var tidIdx = {};
  tids.forEach(function(t, i) { tidIdx[t] = i; });
  var numRows = tids.length;

  // ── Helpers ──────────────────────────────────────────────
  function fmtNs(ns) {
    if (ns < 0) ns = 0;
    if (ns < 1000) return ns.toFixed(0) + 'ns';
    if (ns < 1e6) return (ns / 1e3).toFixed(1) + '\u00B5s';
    if (ns < 1e9) return (ns / 1e6).toFixed(2) + 'ms';
    return (ns / 1e9).toFixed(3) + 's';
  }

  function esc(s) {
    return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }

  // ── Canvas sizing (DPR-aware) ────────────────────────────
  function sizeCanvas(c, cx) {
    var r = c.getBoundingClientRect();
    var dpr = window.devicePixelRatio || 1;
    c.width = r.width * dpr;
    c.height = r.height * dpr;
    cx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function resize() {
    sizeCanvas(canvas, ctx);
    sizeCanvas(overview, ovCtx);
  }

  // ── Coordinate transforms ────────────────────────────────
  function dataW() { return canvas.getBoundingClientRect().width - LABEL_W; }
  function nsToX(ns) { return LABEL_W + (ns - vStart) / (vEnd - vStart) * dataW(); }
  function xToNs(x) { return vStart + (x - LABEL_W) / dataW() * (vEnd - vStart); }

  // Binary search: first event index with ts_ns >= ns
  function lowerBound(ns) {
    var lo = 0, hi = events.length;
    while (lo < hi) {
      var mid = (lo + hi) >>> 1;
      if (events[mid].ts_ns < ns) lo = mid + 1; else hi = mid;
    }
    return lo;
  }

  // ── Main render ──────────────────────────────────────────
  function render() {
    var r = canvas.getBoundingClientRect();
    var w = r.width, h = r.height;
    ctx.clearRect(0, 0, w, h);

    // Header background
    ctx.fillStyle = '#221f22';
    ctx.fillRect(LABEL_W, 0, w - LABEL_W, HDR_H);

    // Row backgrounds + TID labels
    for (var i = 0; i < numRows; i++) {
      var ry = HDR_H + i * ROW_H;
      if (i % 2 === 0) {
        ctx.fillStyle = 'rgba(255,255,255,0.02)';
        ctx.fillRect(0, ry, w, ROW_H);
      }
      ctx.fillStyle = '#727072';
      ctx.font = '10px monospace';
      ctx.textBaseline = 'middle';
      ctx.fillText('T' + tids[i], 4, ry + ROW_H / 2);
    }

    // Label separator
    ctx.strokeStyle = '#19181a';
    ctx.beginPath();
    ctx.moveTo(LABEL_W, 0);
    ctx.lineTo(LABEL_W, h);
    ctx.stroke();

    // Time ticks in header
    var viewDur = vEnd - vStart;
    var nTicks = Math.max(2, Math.floor((w - LABEL_W) / 120));
    ctx.fillStyle = '#727072';
    ctx.font = '10px monospace';
    ctx.textBaseline = 'top';
    for (var t = 0; t <= nTicks; t++) {
      var ns = vStart + viewDur * t / nTicks;
      var tx = nsToX(ns);
      ctx.fillText(fmtNs(ns - T0), tx + 2, 3);
      ctx.strokeStyle = 'rgba(114,112,114,0.15)';
      ctx.beginPath();
      ctx.moveTo(tx, HDR_H);
      ctx.lineTo(tx, h);
      ctx.stroke();
    }

    // Render visible events (use binary search to skip off-screen)
    var startIdx = Math.max(0, lowerBound(vStart) - 100);
    var dw = w - LABEL_W;

    for (var ei = startIdx; ei < events.length; ei++) {
      var ev = events[ei];
      if (ev.ts_ns > vEnd) break;
      if (ev.end_ns < vStart) continue;

      var row = tidIdx[ev.tid];
      if (row === undefined) continue;

      var x1 = nsToX(Math.max(ev.ts_ns, vStart));
      var x2 = nsToX(Math.min(ev.end_ns, vEnd));
      var ey = HDR_H + row * ROW_H + 2;
      var eH = ROW_H - 4;
      var typ = ev.kind.type;

      if (typ === 'PmuSample') {
        var et = ev.kind.event_type || 0;
        ctx.fillStyle = PMU_COL[et] || '#ab9df2';
        ctx.globalAlpha = 0.7;
        ctx.fillRect(x1 - 1, ey + eH / 2 - 1, 3, 3);
        ctx.globalAlpha = 1;
      } else {
        ctx.fillStyle = COL[typ] || '#fff';
        var rw = Math.max(1, x2 - x1);
        ctx.globalAlpha = 0.8;
        ctx.fillRect(x1, ey, rw, eH);
        ctx.globalAlpha = 1;
        if (rw > 50) {
          var lbl = typ === 'Region' ? (ev.kind.name || '') :
                    typ === 'Syscall' ? (ev.kind.name || '') : '';
          if (lbl) {
            ctx.fillStyle = '#000';
            ctx.font = '9px monospace';
            ctx.textBaseline = 'middle';
            ctx.save();
            ctx.beginPath();
            ctx.rect(x1, ey, rw, eH);
            ctx.clip();
            ctx.fillText(lbl, x1 + 3, ey + eH / 2);
            ctx.restore();
          }
        }
      }
    }

    // Info
    if (info) {
      info.textContent = events.length + ' events \u2502 ' +
        fmtNs(viewDur) + ' visible \u2502 ' + numRows + ' threads';
    }

    renderOverview();
  }

  // ── Overview minimap ─────────────────────────────────────
  function renderOverview() {
    var r = overview.getBoundingClientRect();
    var w = r.width, h = r.height;
    ovCtx.clearRect(0, 0, w, h);

    // Density pass: draw all events as tiny marks
    for (var i = 0; i < events.length; i++) {
      var ev = events[i];
      var x = (ev.ts_ns - T0) / totalDur * w;
      var x2 = Math.max(x + 0.5, (ev.end_ns - T0) / totalDur * w);
      if (ev.kind.type === 'PmuSample') {
        ovCtx.fillStyle = PMU_COL[ev.kind.event_type || 0] || '#ab9df2';
      } else {
        ovCtx.fillStyle = COL[ev.kind.type] || '#fff';
      }
      ovCtx.globalAlpha = 0.4;
      ovCtx.fillRect(x, 0, Math.max(0.5, x2 - x), h);
    }
    ovCtx.globalAlpha = 1;

    // Viewport indicator
    var vx1 = (vStart - T0) / totalDur * w;
    var vx2 = (vEnd - T0) / totalDur * w;
    ovCtx.strokeStyle = '#ffd866';
    ovCtx.lineWidth = 1;
    ovCtx.strokeRect(vx1 + 0.5, 0.5, vx2 - vx1 - 1, h - 1);
    ovCtx.fillStyle = 'rgba(255,216,102,0.08)';
    ovCtx.fillRect(vx1, 0, vx2 - vx1, h);
  }

  // ── Zoom + Pan ───────────────────────────────────────────
  function clamp() {
    var dur = vEnd - vStart;
    if (vStart < T0) { vStart = T0; vEnd = T0 + dur; }
    if (vEnd > T1) { vEnd = T1; vStart = T1 - dur; }
    if (vStart < T0) vStart = T0;
  }

  canvas.addEventListener('wheel', function(e) {
    e.preventDefault();
    var mx = e.clientX - canvas.getBoundingClientRect().left;
    var ns = xToNs(mx);
    var dur = vEnd - vStart;
    var factor = e.deltaY > 0 ? 1.3 : 1 / 1.3;
    var newDur = Math.max(100, Math.min(totalDur, dur * factor));
    var ratio = (ns - vStart) / dur;
    vStart = ns - ratio * newDur;
    vEnd = vStart + newDur;
    clamp();
    render();
  }, {passive: false});

  var drag = false, dragX0 = 0, dragV0 = 0;
  canvas.addEventListener('mousedown', function(e) {
    drag = true; dragX0 = e.clientX; dragV0 = vStart;
    canvas.style.cursor = 'grabbing';
  });
  window.addEventListener('mousemove', function(e) {
    if (!drag) return;
    var dx = e.clientX - dragX0;
    var dur = vEnd - vStart;
    var nsPerPx = dur / dataW();
    vStart = dragV0 - dx * nsPerPx;
    vEnd = vStart + dur;
    clamp();
    render();
  });
  window.addEventListener('mouseup', function() {
    if (drag) { drag = false; canvas.style.cursor = 'crosshair'; }
  });

  // ── Tooltip ──────────────────────────────────────────────
  canvas.addEventListener('mousemove', function(e) {
    if (drag || !ttip) return;
    var r = canvas.getBoundingClientRect();
    var mx = e.clientX - r.left;
    var my = e.clientY - r.top;
    if (mx < LABEL_W || my < HDR_H) { ttip.style.display = 'none'; return; }

    var ns = xToNs(mx);
    var row = Math.floor((my - HDR_H) / ROW_H);
    if (row < 0 || row >= numRows) { ttip.style.display = 'none'; return; }
    var tid = tids[row];

    // Find hit
    var hit = null;
    var idx = lowerBound(ns);
    // Scan backward (events overlapping cursor)
    for (var i = Math.min(idx, events.length - 1); i >= Math.max(0, idx - 500); i--) {
      var ev = events[i];
      if (ev.ts_ns > ns) continue;
      if (ev.end_ns < ns) continue;
      if (ev.tid === tid) { hit = ev; break; }
    }
    // Also check forward
    if (!hit) {
      for (var i = idx; i < Math.min(events.length, idx + 100); i++) {
        var ev = events[i];
        if (ev.ts_ns > ns + (vEnd - vStart) * 0.01) break;
        if (ev.ts_ns <= ns && ev.end_ns >= ns && ev.tid === tid) { hit = ev; break; }
      }
    }

    if (!hit) { ttip.style.display = 'none'; return; }

    var typ = hit.kind.type;
    var h = '<b style="color:' + (COL[typ]||'#fff') + '">' + esc(typ) + '</b>';
    h += '<br>Thread: ' + hit.tid;
    h += '<br>Start: +' + fmtNs(hit.ts_ns - T0);
    if (hit.end_ns !== hit.ts_ns) h += '<br>Duration: ' + fmtNs(hit.end_ns - hit.ts_ns);
    if (typ === 'Region')  h += '<br>Name: ' + esc(hit.kind.name || '?');
    if (typ === 'Syscall') h += '<br>Syscall: ' + esc(hit.kind.name || '#' + hit.kind.nr);
    if (typ === 'Lock')    h += '<br>Wait: ' + fmtNs(hit.kind.wait_ns || 0);
    if (typ === 'OffCpu')  h += '<br>Off-CPU: ' + fmtNs(hit.kind.off_cpu_ns || 0);
    if (typ === 'PmuSample') {
      var et = hit.kind.event_type || 0;
      h += '<br>Event: ' + (PMU_NAME[et] || 'pmu-' + et);
      h += '<br>IP: 0x' + (hit.kind.ip || 0).toString(16);
    }

    ttip.innerHTML = h;
    ttip.style.display = 'block';
    ttip.style.left = Math.min(mx + 12, r.width - 220) + 'px';
    ttip.style.top = (my + 12) + 'px';
  });

  canvas.addEventListener('mouseleave', function() {
    if (ttip) ttip.style.display = 'none';
  });

  // ── Buttons ──────────────────────────────────────────────
  var btnIn = document.getElementById('tl-zoom-in');
  var btnOut = document.getElementById('tl-zoom-out');
  var btnFit = document.getElementById('tl-fit');
  if (btnIn) btnIn.onclick = function() {
    var c = (vStart + vEnd) / 2, d = (vEnd - vStart) / 1.5;
    vStart = c - d/2; vEnd = c + d/2; clamp(); render();
  };
  if (btnOut) btnOut.onclick = function() {
    var c = (vStart + vEnd) / 2, d = (vEnd - vStart) * 1.5;
    vStart = c - d/2; vEnd = c + d/2; clamp(); render();
  };
  if (btnFit) btnFit.onclick = function() {
    vStart = T0; vEnd = T1; render();
  };

  // Overview click → center viewport
  overview.addEventListener('click', function(e) {
    var r = overview.getBoundingClientRect();
    var ns = T0 + (e.clientX - r.left) / r.width * totalDur;
    var dur = vEnd - vStart;
    vStart = ns - dur / 2; vEnd = vStart + dur;
    clamp(); render();
  });

  // ── Tab visibility → first render ────────────────────────
  var rendered = false;
  function tryRender() {
    if (rendered) return;
    var tab = document.getElementById('tab-timeline');
    if (tab && tab.classList.contains('active') && tab.offsetWidth > 0) {
      rendered = true;
      resize();
      render();
    }
  }
  var obs = new MutationObserver(function() { setTimeout(tryRender, 60); });
  var tab = document.getElementById('tab-timeline');
  if (tab) obs.observe(tab, { attributes: true, attributeFilter: ['class'] });
  tryRender();

  // Resize handler
  var resizeT;
  window.addEventListener('resize', function() {
    clearTimeout(resizeT);
    resizeT = setTimeout(function() { resize(); render(); }, 80);
  });
})();
"#;

/// Multi-level code view — 4-pane Source|MIR|IR|ASM viewer.
///
/// Consumes two data sources from `window.__symbiotData`:
/// - `multi_level`: Full `MultiLevelBundle` with cross-level links (preferred)
/// - `assembly`: Runtime disasm `FunctionAsm[]` (fallback when no build artifacts)
///
/// Features:
/// - 4-pane synchronized view: Source, MIR, LLVM IR, x86 ASM
/// - Per-instruction PMU sample heatmap across all levels
/// - Bidirectional click-to-highlight using cross-level link maps
/// - IR opcode syntax coloring and inline stack tooltips
/// - MIR scope annotation display with source line references
/// - Function dropdown sorted by cycle count
/// - Pane toggle buttons
pub const JS_ASSEMBLY: &str = r#"
(function() {
  'use strict';
  var data = window.__symbiotData;
  if (!data) return;

  var ml = data.multi_level;
  var asm = data.assembly;
  var funcSel = document.getElementById('ml-func-select');
  var emptyEl = document.getElementById('ml-empty');
  var panes = document.getElementById('ml-panes');

  if (!funcSel) return;

  // Determine data source: prefer multi_level bundle, fall back to raw assembly
  var funcs = null;
  var useBundle = false;

  if (ml && ml.functions && ml.functions.length > 0) {
    funcs = ml.functions;
    useBundle = true;
  } else if (asm && asm.length > 0) {
    funcs = asm;
  }

  if (!funcs || funcs.length === 0) {
    if (panes) panes.style.display = 'none';
    if (emptyEl) emptyEl.style.display = 'flex';
    funcSel.innerHTML = '<option value="">No data</option>';
    return;
  }

  // ── Helpers ──────────────────────────────────────────────
  function fmtK(n) {
    if (n >= 1e9) return (n/1e9).toFixed(1) + 'G';
    if (n >= 1e6) return (n/1e6).toFixed(1) + 'M';
    if (n >= 1e3) return (n/1e3).toFixed(1) + 'K';
    return '' + n;
  }
  function esc(s) {
    return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }
  // Escape for use inside HTML attribute values (also escapes quotes)
  function escAttr(s) {
    return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }
  function heatBg(heat) {
    if (heat <= 0) return 'transparent';
    var r = Math.round(255 * Math.min(1, heat * 1.8));
    var g = Math.round(40 * (1 - heat));
    var b = Math.round(60 * (1 - heat));
    var a = 0.12 + heat * 0.38;
    return 'rgba(' + r + ',' + g + ',' + b + ',' + a.toFixed(2) + ')';
  }
  function getCycles(s) { return s ? (s.cycles || 0) : 0; }
  function sumCycles(obj) {
    if (!obj) return 0;
    var t = 0;
    for (var k in obj) { t += getCycles(obj[k]); }
    return t;
  }

  // ── Precompute per-function cycle counts ─────────────────
  var funcCycles = funcs.map(function(fn) {
    if (useBundle) return sumCycles(fn.line_samples);
    return getCycles(fn.total_samples);
  });

  // ── Populate function dropdown (sorted by cycles desc) ──
  // Build index array and sort by descending cycle count
  var sortedIdxs = funcs.map(function(_, i) { return i; });
  sortedIdxs.sort(function(a, b) { return funcCycles[b] - funcCycles[a]; });

  funcSel.innerHTML = '';
  sortedIdxs.forEach(function(i) {
    var fn = funcs[i];
    var opt = document.createElement('option');
    opt.value = i;
    var name = fn.name || '';
    var cyc = funcCycles[i];
    opt.textContent = name + (cyc > 0 ? ' (' + fmtK(cyc) + ' cy)' : '');
    funcSel.appendChild(opt);
  });

  // ── State ────────────────────────────────────────────────
  var curFn = -1;
  var curLinks = null;

  function loadFunction(idx) {
    if (idx < 0 || idx >= funcs.length) return;
    curFn = idx;
    var fn = funcs[idx];
    curLinks = useBundle ? (fn.links || null) : null;

    if (useBundle) {
      renderSrcBundle(fn);
      renderAsmBundle(fn);
      renderIrBundle(fn);
      renderMirBundle(fn);
      setupScrollSync();
    } else {
      renderSrcLegacy(fn);
      renderAsmLegacy(fn);
      renderIrPlaceholder();
      renderMirPlaceholder();
    }
  }

  // ═══════════════════════════════════════════════════════════
  // BUNDLE MODE: full multi-level rendering
  // ═══════════════════════════════════════════════════════════

  // ── Source pane (bundle) ────────────────────────────────
  function renderSrcBundle(fn) {
    var body = document.getElementById('ml-body-src');
    if (!body) return;

    var srcLvl = fn.source;
    var lineSamples = fn.line_samples || {};
    // Pre-computed heat map from SourceLevel (0.0-1.0 per line, relative to hottest)
    var preHeat = (srcLvl && srcLvl.heat) ? srcLvl.heat : null;

    // Compute max cycles for heat fallback (when preHeat unavailable)
    var maxCy = 0;
    for (var k in lineSamples) {
      var c = getCycles(lineSamples[k]);
      if (c > maxCy) maxCy = c;
    }

    // Find source content from dashboard files or bundle
    var src = null;
    var srcFile = srcLvl ? srcLvl.file : '';
    if (srcLvl && srcLvl.lines) {
      // Source is in the bundle itself
      src = srcLvl;
    }
    if (!src) {
      // Fall back to dashboard files
      var dashFiles = data.files || [];
      var srcName = srcFile.split('/').pop();
      for (var i = 0; i < dashFiles.length; i++) {
        if (dashFiles[i].content && dashFiles[i].path &&
            dashFiles[i].path.endsWith(srcName)) {
          src = { _content: dashFiles[i].content };
          break;
        }
      }
    }

    if (!src && Object.keys(lineSamples).length === 0) {
      body.innerHTML = '<div style="padding:16px;color:var(--comment)">No source mapping available</div>';
      return;
    }

    // Helper: get heat for a line, preferring pre-computed heat map from bundle
    function lineHeat(ln) {
      if (preHeat && preHeat[ln] !== undefined) return +preHeat[ln];
      var cy = getCycles(lineSamples[ln]);
      return maxCy > 0 ? cy / maxCy : 0;
    }

    var html = '<table style="border-collapse:collapse;width:100%">';

    if (src && src.lines) {
      // Bundle source: lines are a BTreeMap<u32, String>
      var lineKeys = Object.keys(src.lines).map(Number).sort(function(a,b){return a-b;});
      lineKeys.forEach(function(ln) {
        var txt = src.lines[ln] || '';
        var cy = getCycles(lineSamples[ln]);
        var heat = lineHeat(ln);
        html += '<tr class="ml-src-line" data-line="' + ln + '" style="background:' + heatBg(heat) + '">';
        html += '<td style="width:42px;text-align:right;padding:0 6px 0 2px;color:#5b595c;user-select:none;font-size:11px">' + ln + '</td>';
        html += '<td style="width:52px;text-align:right;padding:0 6px;font-size:10px;color:' + (cy > 0 ? '#ff6188' : 'transparent') + '">' + (cy > 0 ? fmtK(cy) : '') + '</td>';
        html += '<td style="padding:0 4px;white-space:pre">' + esc(txt) + '</td></tr>';
      });
    } else if (src && src._content) {
      // Dashboard file content
      var lines = src._content.split('\n');
      var startLine = (srcLvl && srcLvl.start_line) || 1;
      var endLine = (srcLvl && srcLvl.end_line) || lines.length;
      var minL = Math.max(1, startLine - 3);
      var maxL = Math.min(lines.length, endLine + 10);

      for (var ln = minL; ln <= maxL; ln++) {
        var txt = lines[ln - 1] || '';
        var cy = getCycles(lineSamples[ln]);
        var heat = lineHeat(ln);
        html += '<tr class="ml-src-line" data-line="' + ln + '" style="background:' + heatBg(heat) + '">';
        html += '<td style="width:42px;text-align:right;padding:0 6px 0 2px;color:#5b595c;user-select:none;font-size:11px">' + ln + '</td>';
        html += '<td style="width:52px;text-align:right;padding:0 6px;font-size:10px;color:' + (cy > 0 ? '#ff6188' : 'transparent') + '">' + (cy > 0 ? fmtK(cy) : '') + '</td>';
        html += '<td style="padding:0 4px;white-space:pre">' + esc(txt) + '</td></tr>';
      }
    } else {
      // No source content, show line numbers with samples
      var sampleKeys = Object.keys(lineSamples).map(Number).sort(function(a,b){return a-b;});
      sampleKeys.forEach(function(ln) {
        var cy = getCycles(lineSamples[ln]);
        var heat = lineHeat(ln);
        html += '<tr class="ml-src-line" data-line="' + ln + '" style="background:' + heatBg(heat) + '">';
        html += '<td style="width:42px;text-align:right;padding:0 6px;color:#5b595c;font-size:11px">' + ln + '</td>';
        html += '<td style="width:52px;text-align:right;padding:0 6px;font-size:10px;color:#ff6188">' + fmtK(cy) + '</td>';
        html += '<td style="padding:0 4px;color:var(--comment)">line ' + ln + '</td></tr>';
      });
    }

    html += '</table>';
    body.innerHTML = html;

    // Click handler for cross-pane highlighting
    body.querySelectorAll('.ml-src-line').forEach(function(row) {
      row.style.cursor = 'pointer';
      row.addEventListener('click', function() {
        var ln = parseInt(this.getAttribute('data-line'));
        highlightFromSource(ln);
      });
    });
  }

  // ── ASM pane (bundle) ──────────────────────────────────
  function renderAsmBundle(fn) {
    var body = document.getElementById('ml-body-asm');
    if (!body) return;

    var asmLvl = fn.asm;
    if (!asmLvl || !asmLvl.instructions || asmLvl.instructions.length === 0) {
      body.innerHTML = '<div style="padding:16px;color:var(--comment)">No disassembly available</div>';
      return;
    }

    var insns = asmLvl.instructions;
    var maxCy = 0;
    insns.forEach(function(insn) {
      var c = getCycles(insn.samples);
      if (c > maxCy) maxCy = c;
    });

    var html = '<table style="border-collapse:collapse;width:100%">';
    insns.forEach(function(insn, idx) {
      var cy = getCycles(insn.samples);
      var heat = maxCy > 0 ? cy / maxCy : 0;
      var srcLn = insn.source_line || 0;

      html += '<tr class="ml-asm-insn" data-idx="' + idx + '" data-srcline="' + srcLn + '" style="background:' + heatBg(heat) + '">';

      // Address
      var addr = insn.addr;
      var addrStr = addr ? addr.toString(16) : '';
      if (addrStr.length > 4) addrStr = '\u2026' + addrStr.slice(-4);
      html += '<td style="width:42px;text-align:right;padding:0 4px;color:#5b595c;font-size:10px">' + addrStr + '</td>';

      // Samples
      html += '<td style="width:44px;text-align:right;padding:0 4px;font-size:10px;color:' + (cy > 0 ? '#ff6188' : 'transparent') + '">' + (cy > 0 ? fmtK(cy) : '') + '</td>';

      // Instruction
      html += '<td style="padding:0 4px;white-space:pre">';
      html += '<span style="color:#ff6188">' + esc(insn.mnemonic || '') + '</span>';
      if (insn.operands) html += ' <span style="color:#fcfcfa">' + esc(insn.operands) + '</span>';
      html += '</td></tr>';
    });
    html += '</table>';
    body.innerHTML = html;

    // Click handler
    body.querySelectorAll('.ml-asm-insn').forEach(function(row) {
      row.style.cursor = 'pointer';
      row.addEventListener('click', function() {
        var idx = parseInt(this.getAttribute('data-idx'));
        highlightFromAsm(idx);
      });
    });
  }

  // ── IR pane (bundle) ───────────────────────────────────
  function renderIrBundle(fn) {
    var body = document.getElementById('ml-body-ir');
    if (!body) return;

    var irLvl = fn.ir;
    if (!irLvl || !irLvl.instructions || irLvl.instructions.length === 0) {
      body.innerHTML = '<div style="padding:16px;color:var(--comment)">No LLVM IR available.<br>Build with <code>RUSTFLAGS="--emit=llvm-ir"</code><br>Nightly: add <code>-Z debug-info-for-profiling</code> for discriminator-aware correlation</div>';
      return;
    }

    var insns = irLvl.instructions;
    var maxCy = 0;
    insns.forEach(function(insn) {
      var c = getCycles(insn.attributed_samples);
      if (c > maxCy) maxCy = c;
    });

    // LLVM IR opcode color classes
    var termOps = ['ret','br','switch','invoke','resume','unreachable','indirectbr','callbr'];
    var memOps = ['load','store','alloca','getelementptr','fence','cmpxchg','atomicrmw'];
    var callOps = ['call','invoke'];

    function opcodeColor(op) {
      if (termOps.indexOf(op) >= 0) return '#ff6188';      // pink - terminators
      if (callOps.indexOf(op) >= 0) return '#a9dc76';      // green - calls
      if (memOps.indexOf(op) >= 0) return '#78dce8';       // cyan - memory
      if (op === 'phi') return '#ffd866';                   // yellow - phi
      return '#ab9df2';                                      // purple - arithmetic/other
    }

    var html = '<table style="border-collapse:collapse;width:100%">';
    insns.forEach(function(insn, idx) {
      var cy = getCycles(insn.attributed_samples);
      var heat = maxCy > 0 ? cy / maxCy : 0;
      var srcLn = insn.source_line || 0;

      html += '<tr class="ml-ir-insn" data-idx="' + idx + '" data-srcline="' + srcLn + '" style="background:' + heatBg(heat) + '">';

      // Source line ref
      var lnStr = srcLn > 0 ? '' + srcLn : '';
      html += '<td style="width:32px;text-align:right;padding:0 4px;color:#5b595c;font-size:10px">' + lnStr + '</td>';

      // Samples
      html += '<td style="width:44px;text-align:right;padding:0 4px;font-size:10px;color:' + (cy > 0 ? '#ff6188' : 'transparent') + '">' + (cy > 0 ? fmtK(cy) : '') + '</td>';

      // IR text with opcode coloring
      var text = insn.text || '';
      var op = insn.opcode || '';
      var colored = esc(text);
      if (op) {
        // Color the opcode within the instruction text
        var opEsc = esc(op);
        var opIdx = colored.indexOf(opEsc);
        if (opIdx >= 0) {
          colored = colored.substring(0, opIdx) +
            '<span style="color:' + opcodeColor(op) + ';font-weight:bold">' + opEsc + '</span>' +
            colored.substring(opIdx + opEsc.length);
        }
      }

      // Inline stack indicator
      var inlineTag = '';
      if (insn.inline_stack && insn.inline_stack.length > 0) {
        var depth = insn.inline_stack.length;
        var tip = insn.inline_stack.map(function(f) {
          return f.function + ' at ' + f.file + ':' + f.line;
        }).join(' \u2190 ');
        inlineTag = ' <span style="color:#ffd866;font-size:9px" title="' + escAttr(tip) + '">[inline x' + depth + ']</span>';
      }

      html += '<td style="padding:0 4px;white-space:pre;overflow:hidden;text-overflow:ellipsis">' + colored + inlineTag + '</td></tr>';
    });
    html += '</table>';
    body.innerHTML = html;

    // Click handler
    body.querySelectorAll('.ml-ir-insn').forEach(function(row) {
      row.style.cursor = 'pointer';
      row.addEventListener('click', function() {
        var idx = parseInt(this.getAttribute('data-idx'));
        highlightFromIr(idx);
      });
    });
  }

  // ── MIR pane (bundle) ──────────────────────────────────
  function renderMirBundle(fn) {
    var body = document.getElementById('ml-body-mir');
    if (!body) return;

    var mirLvl = fn.mir;
    if (!mirLvl || !mirLvl.statements || mirLvl.statements.length === 0) {
      body.innerHTML = '<div style="padding:16px;color:var(--comment)">No MIR available.<br>Build with nightly <code>-Z dump-mir=all</code></div>';
      return;
    }

    var stmts = mirLvl.statements;

    // MIR syntax coloring: terminators in pink, StorageLive/Dead in gray
    var termKw = ['return','goto','switchInt','drop','call','assert','unreachable','resume','abort','unwind'];

    function mirColor(text) {
      for (var i = 0; i < termKw.length; i++) {
        if (text.indexOf(termKw[i]) === 0 || text.indexOf(' = ' + termKw[i]) >= 0) {
          return '#ff6188';  // pink for terminators
        }
      }
      if (text.indexOf('StorageLive') >= 0 || text.indexOf('StorageDead') >= 0) return '#5b595c';
      if (text.indexOf(' = ') >= 0) return '#ab9df2';  // purple for assignments
      return '#fcfcfa';
    }

    var html = '<table style="border-collapse:collapse;width:100%">';
    stmts.forEach(function(stmt, idx) {
      var srcLn = stmt.source_line || 0;
      var srcCol = stmt.source_col || 0;

      html += '<tr class="ml-mir-stmt" data-idx="' + idx + '" data-srcline="' + srcLn + '">';

      // Source line ref
      var lnStr = srcLn > 0 ? '' + srcLn : '';
      if (srcCol > 0 && srcLn > 0) lnStr += ':' + srcCol;
      html += '<td style="width:42px;text-align:right;padding:0 4px;color:#5b595c;font-size:10px">' + lnStr + '</td>';

      // MIR text with coloring
      var text = stmt.text || '';
      var col = mirColor(text);
      html += '<td style="padding:0 4px;white-space:pre;color:' + col + '">' + esc(text) + '</td></tr>';
    });
    html += '</table>';
    body.innerHTML = html;

    // Click handler
    body.querySelectorAll('.ml-mir-stmt').forEach(function(row) {
      row.style.cursor = 'pointer';
      row.addEventListener('click', function() {
        var idx = parseInt(this.getAttribute('data-idx'));
        highlightFromMir(idx);
      });
    });
  }

  // ═══════════════════════════════════════════════════════════
  // CROSS-PANE HIGHLIGHTING (bundle mode)
  // Uses the `links` structure from MultiLevelFunction
  // ═══════════════════════════════════════════════════════════

  function clearAllHighlights() {
    ['ml-src-line','ml-asm-insn','ml-ir-insn','ml-mir-stmt'].forEach(function(cls) {
      document.querySelectorAll('.' + cls).forEach(function(r) {
        r.classList.remove('ml-highlight');
      });
    });
  }

  // Highlight a set of elements by class and data attribute, scroll to first match
  function hlSet(bodyId, cls, attr, values) {
    var body = document.getElementById(bodyId);
    if (!body) return;
    var first = null;
    body.querySelectorAll('.' + cls).forEach(function(r) {
      r.classList.remove('ml-highlight');
      var val = parseInt(r.getAttribute(attr));
      if (values.indexOf(val) >= 0) {
        r.classList.add('ml-highlight');
        if (!first) first = r;
      }
    });
    if (first) first.scrollIntoView({ block: 'center', behavior: 'smooth' });
  }

  // Source line click: highlight linked MIR, IR, ASM via links
  function highlightFromSource(ln) {
    clearAllHighlights();

    // Highlight the clicked source line
    hlSet('ml-body-src', 'ml-src-line', 'data-line', [ln]);

    if (!curLinks) {
      // Fallback: just highlight ASM by source_line
      hlSet('ml-body-asm', 'ml-asm-insn', 'data-srcline', [ln]);
      return;
    }

    // MIR: source_to_mir
    var mirIdxs = (curLinks.source_to_mir && curLinks.source_to_mir[ln]) || [];
    hlSet('ml-body-mir', 'ml-mir-stmt', 'data-idx', mirIdxs);

    // IR: source_to_ir
    var irIdxs = (curLinks.source_to_ir && curLinks.source_to_ir[ln]) || [];
    hlSet('ml-body-ir', 'ml-ir-insn', 'data-idx', irIdxs);

    // ASM: source_to_asm
    var asmIdxs = (curLinks.source_to_asm && curLinks.source_to_asm[ln]) || [];
    hlSet('ml-body-asm', 'ml-asm-insn', 'data-idx', asmIdxs);
  }

  // ASM instruction click: highlight linked source, IR via links
  function highlightFromAsm(asmIdx) {
    clearAllHighlights();

    // Highlight clicked ASM instruction
    hlSet('ml-body-asm', 'ml-asm-insn', 'data-idx', [asmIdx]);

    // Get source line from the ASM instruction
    var asmRow = document.querySelector('.ml-asm-insn[data-idx="' + asmIdx + '"]');
    var srcLn = asmRow ? parseInt(asmRow.getAttribute('data-srcline')) : 0;
    if (srcLn > 0) {
      hlSet('ml-body-src', 'ml-src-line', 'data-line', [srcLn]);
    }

    if (!curLinks) return;

    // IR: asm_to_ir
    var irIdxs = (curLinks.asm_to_ir && curLinks.asm_to_ir[asmIdx]) || [];
    hlSet('ml-body-ir', 'ml-ir-insn', 'data-idx', irIdxs);

    // MIR: find MIR stmts that map to the same source line
    if (srcLn > 0) {
      var mirIdxs = (curLinks.source_to_mir && curLinks.source_to_mir[srcLn]) || [];
      hlSet('ml-body-mir', 'ml-mir-stmt', 'data-idx', mirIdxs);
    }
  }

  // IR instruction click: highlight linked source, ASM, MIR
  function highlightFromIr(irIdx) {
    clearAllHighlights();

    // Highlight clicked IR instruction
    hlSet('ml-body-ir', 'ml-ir-insn', 'data-idx', [irIdx]);

    // Get source line from the IR instruction
    var irRow = document.querySelector('.ml-ir-insn[data-idx="' + irIdx + '"]');
    var srcLn = irRow ? parseInt(irRow.getAttribute('data-srcline')) : 0;
    if (srcLn > 0) {
      hlSet('ml-body-src', 'ml-src-line', 'data-line', [srcLn]);
    }

    if (!curLinks) return;

    // ASM: ir_to_asm
    var asmIdxs = (curLinks.ir_to_asm && curLinks.ir_to_asm[irIdx]) || [];
    hlSet('ml-body-asm', 'ml-asm-insn', 'data-idx', asmIdxs);

    // MIR: find via source line
    if (srcLn > 0) {
      var mirIdxs = (curLinks.source_to_mir && curLinks.source_to_mir[srcLn]) || [];
      hlSet('ml-body-mir', 'ml-mir-stmt', 'data-idx', mirIdxs);
    }
  }

  // MIR statement click: highlight linked source, IR, ASM
  function highlightFromMir(mirIdx) {
    clearAllHighlights();

    // Highlight clicked MIR statement
    hlSet('ml-body-mir', 'ml-mir-stmt', 'data-idx', [mirIdx]);

    // Get source line from the MIR statement
    var mirRow = document.querySelector('.ml-mir-stmt[data-idx="' + mirIdx + '"]');
    var srcLn = mirRow ? parseInt(mirRow.getAttribute('data-srcline')) : 0;
    if (srcLn > 0) {
      hlSet('ml-body-src', 'ml-src-line', 'data-line', [srcLn]);
    }

    if (!curLinks) return;

    // IR: mir_to_ir
    var irIdxs = (curLinks.mir_to_ir && curLinks.mir_to_ir[mirIdx]) || [];
    hlSet('ml-body-ir', 'ml-ir-insn', 'data-idx', irIdxs);

    // ASM: follow IR -> ASM links
    var asmIdxs = [];
    irIdxs.forEach(function(iIdx) {
      var linked = (curLinks.ir_to_asm && curLinks.ir_to_asm[iIdx]) || [];
      linked.forEach(function(a) {
        if (asmIdxs.indexOf(a) < 0) asmIdxs.push(a);
      });
    });
    // Also add ASM via source line
    if (srcLn > 0) {
      var srcAsm = (curLinks.source_to_asm && curLinks.source_to_asm[srcLn]) || [];
      srcAsm.forEach(function(a) {
        if (asmIdxs.indexOf(a) < 0) asmIdxs.push(a);
      });
    }
    hlSet('ml-body-asm', 'ml-asm-insn', 'data-idx', asmIdxs);
  }

  // ═══════════════════════════════════════════════════════════
  // SCROLL SYNCHRONIZATION (bundle mode)
  // When scrolling the source pane, gently sync related panes.
  // ═══════════════════════════════════════════════════════════

  var syncTimer = null;
  var syncing = false; // prevent recursive sync

  function setupScrollSync() {
    var srcBody = document.getElementById('ml-body-src');
    if (!srcBody) return;

    srcBody.addEventListener('scroll', function() {
      if (syncing || !curLinks) return;
      if (syncTimer) clearTimeout(syncTimer);
      syncTimer = setTimeout(function() {
        syncFromSource(srcBody);
      }, 120);
    });
  }

  function syncFromSource(srcBody) {
    // Find the source line visible near the vertical center of the pane
    var rows = srcBody.querySelectorAll('.ml-src-line');
    if (rows.length === 0) return;
    var center = srcBody.scrollTop + srcBody.clientHeight / 2;
    var closestRow = null;
    var closestDist = Infinity;
    for (var i = 0; i < rows.length; i++) {
      var d = Math.abs(rows[i].offsetTop + rows[i].offsetHeight / 2 - center);
      if (d < closestDist) { closestDist = d; closestRow = rows[i]; }
    }
    if (!closestRow) return;
    var ln = parseInt(closestRow.getAttribute('data-line'));
    if (!ln || ln <= 0) return;

    syncing = true;

    // Scroll IR pane to first instruction with matching source line
    scrollPaneToSrcLine('ml-body-ir', 'ml-ir-insn', ln);
    scrollPaneToSrcLine('ml-body-asm', 'ml-asm-insn', ln);
    scrollPaneToSrcLine('ml-body-mir', 'ml-mir-stmt', ln);

    setTimeout(function() { syncing = false; }, 50);
  }

  function scrollPaneToSrcLine(bodyId, cls, srcLn) {
    var body = document.getElementById(bodyId);
    if (!body) return;
    var rows = body.querySelectorAll('.' + cls);
    for (var i = 0; i < rows.length; i++) {
      var rl = parseInt(rows[i].getAttribute('data-srcline'));
      if (rl === srcLn) {
        // Scroll so this row is roughly centered, without animation to avoid jank
        var rowTop = rows[i].offsetTop;
        body.scrollTop = rowTop - body.clientHeight / 2 + rows[i].offsetHeight / 2;
        return;
      }
    }
  }

  // ═══════════════════════════════════════════════════════════
  // LEGACY MODE: FunctionAsm-only rendering (no bundle)
  // ═══════════════════════════════════════════════════════════

  function renderSrcLegacy(fn) {
    var body = document.getElementById('ml-body-src');
    if (!body) return;

    var lineMap = {};
    var maxCy = 0;
    (fn.instructions || []).forEach(function(insn) {
      var ln = insn.source_line;
      if (!ln) return;
      var cy = getCycles(insn.samples);
      if (!lineMap[ln]) lineMap[ln] = 0;
      lineMap[ln] += cy;
      if (lineMap[ln] > maxCy) maxCy = lineMap[ln];
    });

    var src = null;
    var srcFile = fn.source_file || '';
    var dashFiles = data.files || [];
    var srcName = srcFile.split('/').pop();
    for (var i = 0; i < dashFiles.length; i++) {
      if (dashFiles[i].content && dashFiles[i].path &&
          dashFiles[i].path.endsWith(srcName)) {
        src = dashFiles[i].content;
        break;
      }
    }

    var lineNums = Object.keys(lineMap).map(Number).sort(function(a,b){return a-b;});
    if (!src && lineNums.length === 0) {
      body.innerHTML = '<div style="padding:16px;color:var(--comment)">No source mapping available</div>';
      return;
    }

    var html = '<table style="border-collapse:collapse;width:100%">';

    if (src) {
      var lines = src.split('\n');
      var sL = fn.start_line || 1;
      var minL = Math.max(1, sL - 3);
      var maxL = Math.min(lines.length, sL + 300);
      lineNums.forEach(function(n) {
        if (n < minL) minL = Math.max(1, n - 2);
        if (n > maxL) maxL = Math.min(lines.length, n + 2);
      });

      for (var ln = minL; ln <= maxL; ln++) {
        var txt = lines[ln - 1] || '';
        var cy = lineMap[ln] || 0;
        var heat = maxCy > 0 ? cy / maxCy : 0;
        html += '<tr class="ml-src-line" data-line="' + ln + '" style="background:' + heatBg(heat) + '">';
        html += '<td style="width:42px;text-align:right;padding:0 6px 0 2px;color:#5b595c;user-select:none;font-size:11px">' + ln + '</td>';
        html += '<td style="width:52px;text-align:right;padding:0 6px;font-size:10px;color:' + (cy > 0 ? '#ff6188' : 'transparent') + '">' + (cy > 0 ? fmtK(cy) : '') + '</td>';
        html += '<td style="padding:0 4px;white-space:pre">' + esc(txt) + '</td></tr>';
      }
    } else {
      lineNums.forEach(function(ln) {
        var cy = lineMap[ln];
        var heat = maxCy > 0 ? cy / maxCy : 0;
        html += '<tr class="ml-src-line" data-line="' + ln + '" style="background:' + heatBg(heat) + '">';
        html += '<td style="width:42px;text-align:right;padding:0 6px;color:#5b595c;font-size:11px">' + ln + '</td>';
        html += '<td style="width:52px;text-align:right;padding:0 6px;font-size:10px;color:#ff6188">' + fmtK(cy) + '</td>';
        html += '<td style="padding:0 4px;color:var(--comment)">line ' + ln + '</td></tr>';
      });
    }

    html += '</table>';
    body.innerHTML = html;

    body.querySelectorAll('.ml-src-line').forEach(function(row) {
      row.style.cursor = 'pointer';
      row.addEventListener('click', function() {
        var ln = parseInt(this.getAttribute('data-line'));
        clearAllHighlights();
        hlSet('ml-body-src', 'ml-src-line', 'data-line', [ln]);
        hlSet('ml-body-asm', 'ml-asm-insn', 'data-srcline', [ln]);
      });
    });
  }

  function renderAsmLegacy(fn) {
    var body = document.getElementById('ml-body-asm');
    if (!body) return;

    var insns = fn.instructions || [];
    if (insns.length === 0) {
      body.innerHTML = '<div style="padding:16px;color:var(--comment)">No disassembly</div>';
      return;
    }

    var maxCy = 0;
    insns.forEach(function(insn) {
      var c = getCycles(insn.samples);
      if (c > maxCy) maxCy = c;
    });

    var html = '<table style="border-collapse:collapse;width:100%">';
    insns.forEach(function(insn, idx) {
      var cy = getCycles(insn.samples);
      var heat = maxCy > 0 ? cy / maxCy : 0;
      var srcLn = insn.source_line || 0;

      html += '<tr class="ml-asm-insn" data-idx="' + idx + '" data-srcline="' + srcLn + '" style="background:' + heatBg(heat) + '">';

      var addr = insn.addr;
      var addrStr = addr ? addr.toString(16) : '';
      if (addrStr.length > 4) addrStr = '\u2026' + addrStr.slice(-4);
      html += '<td style="width:42px;text-align:right;padding:0 4px;color:#5b595c;font-size:10px">' + addrStr + '</td>';
      html += '<td style="width:44px;text-align:right;padding:0 4px;font-size:10px;color:' + (cy > 0 ? '#ff6188' : 'transparent') + '">' + (cy > 0 ? fmtK(cy) : '') + '</td>';
      html += '<td style="padding:0 4px;white-space:pre">';
      html += '<span style="color:#ff6188">' + esc(insn.mnemonic || '') + '</span>';
      if (insn.operands) html += ' <span style="color:#fcfcfa">' + esc(insn.operands) + '</span>';
      html += '</td></tr>';
    });
    html += '</table>';
    body.innerHTML = html;

    body.querySelectorAll('.ml-asm-insn').forEach(function(row) {
      row.style.cursor = 'pointer';
      row.addEventListener('click', function() {
        clearAllHighlights();
        var idx = parseInt(this.getAttribute('data-idx'));
        var srcLn = parseInt(this.getAttribute('data-srcline'));
        // Always highlight the clicked instruction
        hlSet('ml-body-asm', 'ml-asm-insn', 'data-idx', [idx]);
        if (srcLn > 0) {
          hlSet('ml-body-src', 'ml-src-line', 'data-line', [srcLn]);
          // Also highlight all ASM instructions from the same source line
          hlSet('ml-body-asm', 'ml-asm-insn', 'data-srcline', [srcLn]);
        }
      });
    });
  }

  function renderIrPlaceholder() {
    var body = document.getElementById('ml-body-ir');
    if (!body) return;
    body.innerHTML = '<div style="padding:16px;color:var(--comment)">Build with <code>RUSTFLAGS="--emit=llvm-ir"</code><br>Nightly: add <code>-Z debug-info-for-profiling</code> for discriminator-aware correlation</div>';
  }

  function renderMirPlaceholder() {
    var body = document.getElementById('ml-body-mir');
    if (!body) return;
    body.innerHTML = '<div style="padding:16px;color:var(--comment)">Build with nightly <code>-Z dump-mir=all</code><br>for MIR view with scope annotations</div>';
  }

  // ═══════════════════════════════════════════════════════════
  // SHARED: Function selector + pane toggles + init
  // ═══════════════════════════════════════════════════════════

  funcSel.addEventListener('change', function() {
    loadFunction(parseInt(this.value));
  });

  document.querySelectorAll('.ml-toggle').forEach(function(btn) {
    btn.addEventListener('click', function() {
      var pane = this.getAttribute('data-pane');
      var el = document.getElementById('ml-pane-' + pane);
      if (!el) return;
      var hidden = el.style.display === 'none';
      el.style.display = hidden ? 'flex' : 'none';
      this.classList.toggle('active', hidden);
      // Count visible panes by checking computed display (not fragile CSS selector)
      var visCount = 0;
      var allPanes = panes ? panes.querySelectorAll('.ml-pane') : [];
      for (var pi = 0; pi < allPanes.length; pi++) {
        if (allPanes[pi].style.display !== 'none') visCount++;
      }
      if (panes) panes.style.gridTemplateColumns = 'repeat(' + Math.max(1, visCount) + ', 1fr)';
    });
  });

  // Tab visibility -> first render (deferred until Assembly tab is active)
  var loaded = false;
  function tryLoad() {
    if (loaded) return;
    var tab = document.getElementById('tab-assembly');
    if (tab && tab.classList.contains('active')) {
      loaded = true;
      // Load the hottest function (first in sorted order)
      var firstIdx = sortedIdxs.length > 0 ? sortedIdxs[0] : 0;
      funcSel.value = '' + firstIdx;
      loadFunction(firstIdx);
    }
  }
  var obs = new MutationObserver(function() { setTimeout(tryLoad, 30); });
  var tab = document.getElementById('tab-assembly');
  if (tab) obs.observe(tab, { attributes: true, attributeFilter: ['class'] });
  tryLoad();
})();
"#;

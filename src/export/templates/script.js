// Region tree expand/collapse
document.querySelectorAll('.region-row[data-children]').forEach(row => {
  row.addEventListener('click', function() {
    const children = document.querySelectorAll('[data-parent="' + this.dataset.id + '"]');
    const expanded = this.dataset.expanded === 'true';
    children.forEach(child => {
      child.style.display = expanded ? 'none' : 'flex';
    });
    this.dataset.expanded = expanded ? 'false' : 'true';
    const arrow = this.querySelector('.arrow');
    if (arrow) arrow.textContent = expanded ? '\u25B6' : '\u25BC';
  });
});

// Table sorting
document.querySelectorAll('th[data-sort]').forEach(th => {
  th.style.cursor = 'pointer';
  th.addEventListener('click', function() {
    const table = this.closest('table');
    const tbody = table.querySelector('tbody');
    const rows = Array.from(tbody.querySelectorAll('tr'));
    const col = this.dataset.sort;
    const isNum = this.dataset.type === 'number';
    const asc = this.dataset.dir !== 'asc';

    rows.sort((a, b) => {
      let va = a.querySelector('[data-col="' + col + '"]').textContent;
      let vb = b.querySelector('[data-col="' + col + '"]').textContent;
      if (isNum) { va = parseFloat(va) || 0; vb = parseFloat(vb) || 0; }
      return asc ? (va > vb ? 1 : -1) : (va < vb ? 1 : -1);
    });

    this.dataset.dir = asc ? 'asc' : 'desc';
    rows.forEach(r => tbody.appendChild(r));
  });
});

// Tooltip on hover
document.querySelectorAll('[data-tooltip]').forEach(el => {
  el.addEventListener('mouseenter', function(e) {
    const tip = document.createElement('div');
    tip.className = 'tooltip';
    tip.textContent = this.dataset.tooltip;
    tip.style.cssText = 'position:fixed;background:#222;color:#eee;padding:6px 10px;border-radius:4px;font-size:11px;z-index:999;pointer-events:none';
    tip.style.left = e.clientX + 10 + 'px';
    tip.style.top = e.clientY + 10 + 'px';
    document.body.appendChild(tip);
    this._tip = tip;
  });
  el.addEventListener('mouseleave', function() {
    if (this._tip) { this._tip.remove(); this._tip = null; }
  });
});

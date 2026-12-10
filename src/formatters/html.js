function escapeHtml(text) {
  return String(text ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Format scan result as a standalone, interactive dark-mode HTML security dashboard.
 * @param {Awaited<ReturnType<import('../core/scanner.js').scanProject>>} result
 * @param {string} [version]
 * @returns {string}
 */
export function formatHtml(result, version = '0.2.0') {
  const c = result.counts;
  const grade = result.grade || 'A';
  const statusText = result.shouldFail ? `FAIL (>= ${result.failOn})` : 'PASS';
  const statusColor = result.shouldFail ? '#ef4444' : '#10b981';

  const rows = result.findings
    .map((f) => {
      const loc = f.line ? `${f.file}:${f.line}${f.column ? `:${f.column}` : ''}` : f.file;
      return `
      <tr class="finding-row" data-severity="${escapeHtml(f.severity)}">
        <td><span class="badge badge-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span></td>
        <td>
          <div class="msg">${escapeHtml(f.message)}</div>
          <div class="meta">${escapeHtml(loc)} · <code>${escapeHtml(f.ruleId)}</code>${f.cwe ? ` · <span>${escapeHtml(f.cwe)}</span>` : ''}</div>
          ${f.snippet ? `<pre class="snippet">${escapeHtml(f.snippet)}</pre>` : ''}
        </td>
        <td>
          <div class="why"><strong>Why:</strong> ${escapeHtml(f.impact)}</div>
          <div class="fix"><strong>Fix:</strong> ${escapeHtml(f.recommendation)}</div>
        </td>
      </tr>`;
    })
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>vibe-audit Security Report — Grade ${escapeHtml(grade)}</title>
  <style>
    :root { color-scheme: dark; --bg: #090d16; --card: #111827; --border: #1e293b; --text: #e2e8f0; --muted: #94a3b8; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 32px 20px; }
    .wrap { max-width: 1120px; margin: 0 auto; }
    .header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; padding: 24px; background: var(--card); border: 1px solid var(--border); border-radius: 14px; margin-bottom: 20px; }
    .title { font-size: 24px; font-weight: 800; margin: 0 0 6px; color: #22d3ee; font-family: ui-monospace, monospace; }
    .sub { color: var(--muted); font-size: 13px; }
    .score-box { display: flex; align-items: center; gap: 16px; }
    .grade { width: 64px; height: 64px; border-radius: 14px; display: grid; place-items: center; font-size: 28px; font-weight: 900; border: 2px solid ${statusColor}; color: ${statusColor}; background: rgba(15,23,42,.8); }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin-bottom: 20px; }
    .stat { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
    .stat-num { font-size: 24px; font-weight: 800; }
    .stat-lbl { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .05em; }
    .toolbar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; align-items: center; }
    .btn { background: var(--card); border: 1px solid var(--border); color: var(--text); padding: 6px 12px; border-radius: 8px; cursor: pointer; font-size: 13px; }
    .btn.active { border-color: #22d3ee; color: #22d3ee; }
    .search { margin-left: auto; background: var(--card); border: 1px solid var(--border); color: var(--text); padding: 7px 12px; border-radius: 8px; min-width: 220px; }
    table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; }
    th, td { text-align: left; padding: 14px 16px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { font-size: 12px; color: var(--muted); text-transform: uppercase; background: #0f172a; }
    .badge { display: inline-block; padding: 3px 8px; border-radius: 6px; font-size: 11px; font-weight: 800; font-family: ui-monospace, monospace; }
    .badge-critical { background: #7f1d1d; color: #fecaca; }
    .badge-high { background: #991b1b; color: #fee2e2; }
    .badge-medium { background: #78350f; color: #fef3c7; }
    .badge-low { background: #164e63; color: #cffafe; }
    .badge-info { background: #1e293b; color: #cbd5e1; }
    .msg { font-weight: 700; margin-bottom: 4px; }
    .meta { font-size: 12px; color: #22d3ee; margin-bottom: 6px; }
    .snippet { background: #020617; padding: 8px 10px; border-radius: 6px; font-size: 12px; overflow-x: auto; margin: 6px 0 0; color: #cbd5e1; }
    .why { font-size: 13px; color: #cbd5e1; margin-bottom: 6px; }
    .fix { font-size: 13px; color: #6ee7b7; }
    .empty { padding: 40px; text-align: center; background: var(--card); border: 1px solid var(--border); border-radius: 12px; color: #34d399; font-weight: 700; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1 class="title">vibe-audit v${escapeHtml(version)}</h1>
        <div class="sub">Target: ${escapeHtml(result.rootDir)} · Files: ${result.filesScanned} · Rules: ${result.rulesRun.length} · ${result.durationMs}ms</div>
      </div>
      <div class="score-box">
        <div>
          <div style="font-size:13px;color:${statusColor};font-weight:800;">${escapeHtml(statusText)}</div>
          <div style="font-size:20px;font-weight:800;">${result.score}/100</div>
        </div>
        <div class="grade">${escapeHtml(grade)}</div>
      </div>
    </div>

    <div class="stats">
      <div class="stat"><div class="stat-num" style="color:#f87171">${c.critical}</div><div class="stat-lbl">Critical</div></div>
      <div class="stat"><div class="stat-num" style="color:#fb923c">${c.high}</div><div class="stat-lbl">High</div></div>
      <div class="stat"><div class="stat-num" style="color:#fbbf24">${c.medium}</div><div class="stat-lbl">Medium</div></div>
      <div class="stat"><div class="stat-num" style="color:#22d3ee">${c.low}</div><div class="stat-lbl">Low</div></div>
      <div class="stat"><div class="stat-num">${c.total}</div><div class="stat-lbl">Total Findings</div></div>
    </div>

    ${
      result.findings.length === 0
        ? '<div class="empty">No security issues found! Grade A+ (100/100)</div>'
        : `<div class="toolbar">
            <button class="btn active" onclick="filterSev('all', this)">All (${c.total})</button>
            <button class="btn" onclick="filterSev('critical', this)">Critical (${c.critical})</button>
            <button class="btn" onclick="filterSev('high', this)">High (${c.high})</button>
            <button class="btn" onclick="filterSev('medium', this)">Medium (${c.medium})</button>
            <button class="btn" onclick="filterSev('low', this)">Low (${c.low})</button>
            <input class="search" type="search" placeholder="Search file, rule, CWE..." oninput="filterText(this.value)" />
          </div>
          <table>
            <thead><tr><th>Severity</th><th>Finding</th><th>Impact &amp; Fix</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>`
    }
  </div>
  <script>
    let activeSev = 'all';
    let query = '';
    function applyFilters() {
      document.querySelectorAll('.finding-row').forEach((row) => {
        const sevOk = activeSev === 'all' || row.dataset.severity === activeSev;
        const textOk = !query || row.textContent.toLowerCase().includes(query);
        row.style.display = sevOk && textOk ? '' : 'none';
      });
    }
    function filterSev(sev, btn) {
      activeSev = sev;
      document.querySelectorAll('.toolbar .btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      applyFilters();
    }
    function filterText(val) {
      query = String(val || '').toLowerCase().trim();
      applyFilters();
    }
  </script>
</body>
</html>`;
}

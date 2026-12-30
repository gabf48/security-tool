// AdminDashboard.js
import { getAllUsers, getAllScans, getSupportReports, resolveSupportReport, getAllFixHistory } from '../lib/supabase.js';
import { formatDate, formatDuration } from '../lib/utils.js';
import { invoke } from '@tauri-apps/api/core';

export function createAdminDashboard(onLogout) {
  const container = document.createElement('div');
  container.id = 'admin-dashboard';
  container.innerHTML = `
    <div class="admin-header">
      <h2>Admin Dashboard</h2>
      <button class="btn btn-secondary" id="btn-logout">Logout</button>
    </div>

    <div class="admin-tabs">
      <button class="admin-tab-btn active" data-tab="users">Users (${0})</button>
      <button class="admin-tab-btn" data-tab="scans">All Scans (${0})</button>
      <button class="admin-tab-btn" data-tab="support">📥 Support Reports (${0})</button>
      <button class="admin-tab-btn" data-tab="fixes">🔧 Fix History (${0})</button>
    </div>

    <div class="admin-tab-content active" id="tab-users">
      <div class="table-container">
        <table class="admin-table" id="users-table">
          <thead>
            <tr>
              <th>Email</th>
              <th>Score</th>
              <th>Last Scan</th>
              <th>Last Sign In</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </div>
      <div class="loading" id="users-loading">Loading users...</div>
      <div class="empty-state" id="users-empty" style="display: none;">No users found</div>
    </div>

    <div class="admin-tab-content" id="tab-scans">
      <div class="table-container">
        <table class="admin-table" id="scans-table">
          <thead>
            <tr>
              <th class="sortable" data-sort="user">User</th>
              <th class="sortable" data-sort="computer">Computer</th>
              <th class="sortable" data-sort="version">Version</th>
              <th class="sortable" data-sort="duration">Duration</th>
              <th class="sortable" data-sort="passed">Passed</th>
              <th class="sortable" data-sort="failed">Failed</th>
              <th class="sortable" data-sort="warnings">Warnings</th>
              <th class="sortable" data-sort="critical">Critical</th>
              <th class="sortable" data-sort="score">Score</th>
              <th class="sortable" data-sort="date">Date</th>
              <th>Report</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </div>
      <div class="loading" id="scans-loading">Loading scans...</div>
      <div class="empty-state" id="scans-empty" style="display: none;">No scans found</div>
    </div>

    <div class="admin-tab-content" id="tab-support">
      <div class="table-container">
        <table class="admin-table" id="support-table">
          <thead>
            <tr>
              <th>User</th>
              <th>Computer</th>
              <th>Score</th>
              <th>Sent</th>
              <th>Status</th>
              <th>Report</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </div>
      <div class="loading" id="support-loading">Loading support reports...</div>
      <div class="empty-state" id="support-empty" style="display: none;">No support reports</div>
    </div>

    <div class="admin-tab-content" id="tab-fixes">
      <div class="fix-stats" id="fix-stats"></div>
      <div class="table-container">
        <table class="admin-table" id="fixes-table">
          <thead>
            <tr>
              <th>User</th>
              <th>Fix</th>
              <th>Risk</th>
              <th>Result</th>
              <th>Computer</th>
              <th>Version</th>
              <th>Date</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </div>
      <div class="loading" id="fixes-loading">Loading fix history...</div>
      <div class="empty-state" id="fixes-empty" style="display: none;">No fixes recorded</div>
    </div>
  `;

  // Styles
  const style = document.createElement('style');
  style.textContent = `
    #admin-dashboard {
      padding: 20px;
      max-width: 1200px;
      margin: 0 auto;
    }
    .admin-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 20px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--border-color);
    }
    .admin-header h2 {
      font-size: 20px;
      font-weight: 600;
    }
    .admin-tabs {
      display: flex;
      gap: 4px;
      margin-bottom: 16px;
      border-bottom: 1px solid var(--border-color);
      padding-bottom: 4px;
    }
    .admin-tab-btn {
      background: none;
      border: none;
      padding: 10px 16px;
      font-size: 13px;
      font-weight: 500;
      color: var(--text-secondary);
      cursor: pointer;
      border-radius: var(--radius);
      transition: all var(--transition);
    }
    .admin-tab-btn:hover {
      background: var(--bg-tertiary);
      color: var(--text-primary);
    }
    .admin-tab-btn.active {
      background: var(--primary);
      color: white;
    }
    .admin-tab-content {
      display: none;
    }
    .admin-tab-content.active {
      display: block;
      animation: fadeIn 200ms ease;
    }
    .table-container {
      overflow: auto;
      max-height: 65vh;
      border: 1px solid var(--border-color);
      border-radius: var(--radius);
      background: var(--bg-secondary);
    }
    .admin-table th.sortable {
      cursor: pointer;
      user-select: none;
      white-space: nowrap;
    }
    .admin-table th.sortable:hover { color: var(--text-primary); }
    .admin-table th .sort-arrow { font-size: 10px; margin-left: 4px; }
    .admin-table td { white-space: nowrap; }
    /* Hide the User column when the table is filtered to one user */
    .admin-table.hide-user-col th:first-child,
    .admin-table.hide-user-col td:first-child { display: none; }
    .btn-report {
      padding: 4px 10px; font-size: 12px; font-weight: 600;
      background: var(--bg-tertiary); color: var(--text-primary);
      border: 1px solid var(--border-color); border-radius: var(--radius);
      cursor: pointer; white-space: nowrap;
    }
    .btn-report:hover { background: var(--primary); color: white; }
    .btn-report:disabled { opacity: 0.6; cursor: default; }
    .btn-resolve {
      padding: 4px 10px; font-size: 12px; font-weight: 600; margin-left: 4px;
      background: var(--bg-tertiary); color: var(--text-primary);
      border: 1px solid var(--border-color); border-radius: var(--radius);
      cursor: pointer; white-space: nowrap;
    }
    .btn-resolve:hover { background: #16a34a; color: white; border-color: #16a34a; }
    .btn-resolve:disabled { opacity: 0.6; cursor: default; }
    .admin-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }
    .admin-table th,
    .admin-table td {
      padding: 12px 16px;
      text-align: left;
      border-bottom: 1px solid var(--border-color);
    }
    .admin-table th {
      background: var(--bg-tertiary);
      font-weight: 600;
      color: var(--text-secondary);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      position: sticky;
      top: 0;
    }
    .admin-table tbody tr:hover {
      background: var(--bg-tertiary);
    }
    .admin-table tbody tr:last-child td {
      border-bottom: none;
    }
    .role-badge {
      display: inline-flex;
      padding: 2px 8px;
      border-radius: 12px;
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
    }
    .role-badge.admin {
      background: var(--danger-bg);
      color: var(--danger);
    }
    .role-badge.user {
      background: var(--info-bg);
      color: var(--info);
    }
    .status-badge {
      display: inline-flex;
      padding: 2px 8px;
      border-radius: 12px;
      font-size: 11px;
      font-weight: 600;
    }
    .status-badge.active {
      background: var(--success-bg);
      color: var(--success);
    }
    .status-badge.inactive {
      background: var(--danger-bg);
      color: var(--danger);
    }
    .count-badge {
      font-weight: 600;
      padding: 2px 8px;
      border-radius: 4px;
      font-size: 12px;
    }
    .count-badge.passed { background: var(--success-bg); color: var(--success); }
    .count-badge.failed { background: var(--danger-bg); color: var(--danger); }
    .count-badge.warning { background: var(--warning-bg); color: var(--warning); }
    .count-badge.critical { background: #fecaca; color: #991b1b; }
    .score-badge {
      font-weight: 700; padding: 2px 10px; border-radius: 12px; font-size: 12px;
      display: inline-block; min-width: 52px; text-align: center;
    }
    .score-badge.excellent { background: #064e3b; color: #34d399; }
    .score-badge.good      { background: #14532d; color: #a3e635; }
    .score-badge.fair      { background: #713f12; color: #facc15; }
    .score-badge.atrisk    { background: #7c2d12; color: #fb923c; }
    .score-badge.critical  { background: #7f1d1d; color: #f87171; }
    .score-badge.none      { background: var(--bg-tertiary); color: var(--text-muted); }
    .loading, .empty-state {
      padding: 40px;
      text-align: center;
      color: var(--text-muted);
    }
    .btn-icon-only {
      padding: 6px;
      background: none;
      border: none;
      cursor: pointer;
      border-radius: var(--radius);
      color: var(--text-secondary);
    }
    .btn-icon-only:hover {
      background: var(--bg-tertiary);
      color: var(--text-primary);
    }
    .fix-stats {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-bottom: 12px;
    }
    .fix-stat-chip {
      font-size: 11px;
      padding: 3px 10px;
      border-radius: 12px;
      background: var(--bg-tertiary);
      color: var(--text-secondary);
      border: 1px solid var(--border-color);
    }
    .fix-stat-chip.ok { background: var(--success-bg); color: var(--success); border-color: transparent; }
    .fix-stat-chip.fail { background: var(--danger-bg); color: var(--danger); border-color: transparent; }
    .fix-risk {
      font-size: 11px;
      padding: 2px 8px;
      border-radius: 10px;
      background: var(--bg-tertiary);
      color: var(--text-secondary);
    }
    .fix-risk.medium { background: #fef3c7; color: #92400e; }
  `;
  document.head.appendChild(style);

  // Tab switching
  const tabBtns = container.querySelectorAll('.admin-tab-btn');
  const tabContents = container.querySelectorAll('.admin-tab-content');

  tabBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      const tab = btn.dataset.tab;
      tabBtns.forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
      tabContents.forEach(c => c.classList.toggle('active', c.id === `tab-${tab}`));
      // Clicking "All Scans" clears a per-user filter
      if (tab === 'scans' && viewScans !== null) {
        viewScans = null;
        btn.textContent = `All Scans (${allScans.length})`;
        renderScans();
      }
      if (tab === 'support') loadSupport();
      if (tab === 'fixes' && fixHistory === null) loadFixHistory();
    });
  });

  // ── Fix History tab ───────────────────────────────────────────────────
  let fixHistory = null; // null = not loaded yet

  async function loadFixHistory() {
    const loading = container.querySelector('#fixes-loading');
    const empty = container.querySelector('#fixes-empty');
    const tabBtn = container.querySelector('[data-tab="fixes"]');
    loading.style.display = 'block';
    empty.style.display = 'none';
    try {
      fixHistory = await getAllFixHistory();
      tabBtn.textContent = `🔧 Fix History (${fixHistory.length})`;
      renderFixHistory();
    } catch (err) {
      console.error('Failed to load fix history:', err);
      loading.style.display = 'none';
      empty.style.display = 'block';
      empty.textContent = 'Failed to load — check that the fix_history table exists (run supabase/fix_history.sql in the Supabase SQL editor)';
    } finally {
      loading.style.display = 'none';
    }
  }

  function renderFixHistory() {
    const tbody = container.querySelector('#fixes-table tbody');
    const empty = container.querySelector('#fixes-empty');
    const stats = container.querySelector('#fix-stats');
    tbody.innerHTML = '';
    const rows = fixHistory || [];
    if (rows.length === 0) {
      empty.style.display = 'block';
      stats.innerHTML = '';
      return;
    }
    empty.style.display = 'none';

    // Efficiency overview: per-fix success rate
    const byFix = {};
    for (const r of rows) {
      byFix[r.fix_id] = byFix[r.fix_id] || { total: 0, ok: 0 };
      byFix[r.fix_id].total++;
      if (r.success) byFix[r.fix_id].ok++;
    }
    const okTotal = rows.filter(r => r.success).length;
    stats.innerHTML = `
      <span class="fix-stat-chip">Overall: <strong>${Math.round(okTotal / rows.length * 100)}%</strong> success (${okTotal}/${rows.length})</span>
      ${Object.entries(byFix)
        .sort((a, b) => b[1].total - a[1].total)
        .map(([fixId, s]) => `<span class="fix-stat-chip ${s.ok === s.total ? 'ok' : s.ok === 0 ? 'fail' : ''}" title="${s.ok} of ${s.total} succeeded">${fixId}: ${s.ok}/${s.total}</span>`)
        .join('')}
    `;

    rows.forEach(r => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${usersById[r.user_id]?.email || 'Unknown'}</td>
        <td title="${r.output || ''}">${r.fix_id}</td>
        <td><span class="fix-risk ${r.risk || 'low'}">${r.risk || 'low'}</span></td>
        <td>${r.success
            ? '<span class="count-badge passed">OK</span>'
            : '<span class="count-badge failed">FAIL</span>'}</td>
        <td>${r.computer_name || 'Unknown'}</td>
        <td>${r.tool_version || '—'}</td>
        <td>${formatDate(r.created_at)}</td>
      `;
      tbody.appendChild(tr);
    });
  }

  // ── Support Reports tab ──────────────────────────────────────────────
  let supportReports = null; // null = not loaded yet

  async function loadSupport() {
    const loading = container.querySelector('#support-loading');
    const empty = container.querySelector('#support-empty');
    const tabBtn = container.querySelector('[data-tab="support"]');
    loading.style.display = 'block';
    empty.style.display = 'none';
    try {
      supportReports = await getSupportReports();
      tabBtn.textContent = `📥 Support Reports (${supportReports.length})`;
      renderSupport();
    } catch (err) {
      console.error('Failed to load support reports:', err);
      loading.style.display = 'none';
      empty.style.display = 'block';
      empty.textContent = 'Failed to load — check that the support_reports table exists (run supabase/support_reports.sql in the Supabase SQL editor)';
    } finally {
      loading.style.display = 'none';
    }
  }

  function renderSupport() {
    const tbody = container.querySelector('#support-table tbody');
    const empty = container.querySelector('#support-empty');
    tbody.innerHTML = '';
    const rows = (supportReports || []).filter(r => !r.resolved);
    const resolvedCount = (supportReports || []).length - rows.length;
    if (rows.length === 0) {
      empty.style.display = 'block';
      empty.textContent = resolvedCount > 0
        ? `No open reports (${resolvedCount} resolved)`
        : 'No support reports';
      return;
    }
    empty.style.display = 'none';
    rows.forEach(r => {
      // find the matching scan (flagged by timestamp) to offer the full report
      const scan = (allScans || []).find(s =>
        s.user_id === r.user_id && s.created_at === r.scan_created_at) || null;
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${usersById[r.user_id]?.email || 'Unknown'}</td>
        <td>${r.computer_name || 'Unknown'}</td>
        <td>${r.score ?? '—'}</td>
        <td>${formatDate(r.created_at)}</td>
        <td><span class="count-badge critical">OPEN</span></td>
        <td>
          <button class="btn-report" title="Save the full scan report">⬇ Report</button>
          <button class="btn-resolve" title="Mark as handled">✓ Done</button>
        </td>
      `;
      const [reportBtn, resolveBtn] = tr.querySelectorAll('button');
      if (scan) {
        reportBtn.addEventListener('click', (e) => downloadReport(scan, e.currentTarget));
      } else {
        reportBtn.disabled = true;
        reportBtn.title = 'Original scan not found (maybe deleted)';
      }
      resolveBtn.addEventListener('click', async (e) => {
        e.currentTarget.disabled = true;
        try {
          await resolveSupportReport(r.id);
          r.resolved = true;
          renderSupport();
        } catch (err) {
          e.currentTarget.disabled = false;
          e.currentTarget.textContent = '✗ Error';
        }
      });
      tbody.appendChild(tr);
    });
  }

  // Column sorting (click header to toggle asc/desc)
  let sortKey = 'date';
  let sortDir = -1; // -1 desc, 1 asc

  function sortValue(scan, key) {
    const s = scan.summary || {};
    switch (key) {
      case 'user': return (usersById[scan.user_id]?.email || scan.user_name || '').toLowerCase();
      case 'computer': return (scan.computer_name || '').toLowerCase();
      case 'version': return scan.tool_version || '';
      case 'duration': return scan.duration_ms || 0;
      case 'passed': return s.passed || 0;
      case 'failed': return s.failed || 0;
      case 'warnings': return s.warnings || 0;
      case 'critical': return s.critical || 0;
      case 'score': return s.score ?? -1;
      default: return scan.created_at || '';
    }
  }

  function updateSortIndicators() {
    container.querySelectorAll('#scans-table th.sortable').forEach(th => {
      const arrow = th.querySelector('.sort-arrow');
      if (th.dataset.sort === sortKey) {
        if (arrow) arrow.textContent = sortDir === 1 ? '▲' : '▼';
      } else if (arrow) {
        arrow.textContent = '';
      }
    });
  }

  container.querySelectorAll('#scans-table th.sortable').forEach(th => {
    th.innerHTML = `${th.textContent}<span class="sort-arrow"></span>`;
    th.addEventListener('click', () => {
      const key = th.dataset.sort;
      if (sortKey === key) {
        sortDir = -sortDir;
      } else {
        sortKey = key;
        sortDir = key === 'date' || key === 'duration' || key === 'score' ? -1 : 1;
      }
      updateSortIndicators();
      renderScans();
    });
  });

  // Logout
  container.querySelector('#btn-logout').addEventListener('click', onLogout);

  // Score 0-100 colored badge (mirrors app.js scoreInfo thresholds)
  function scoreBadge(score) {
    if (score == null) return '<span class="score-badge none">—</span>';
    const cls = score >= 90 ? 'excellent' : score >= 75 ? 'good' : score >= 50 ? 'fair' : score >= 30 ? 'atrisk' : 'critical';
    return `<span class="score-badge ${cls}">${score}/100</span>`;
  }

  // Load data
  async function loadUsers() {
    const loading = container.querySelector('#users-loading');
    const empty = container.querySelector('#users-empty');
    const tbody = container.querySelector('#users-table tbody');
    const tabBtn = container.querySelector('[data-tab="users"]');

    loading.style.display = 'block';
    empty.style.display = 'none';
    tbody.innerHTML = '';

    try {
      const users = await getAllUsers();
      usersById = {};
      users.forEach(u => { usersById[u.id] = u; });
      tabBtn.textContent = `Users (${users.length})`;

      if (users.length === 0) {
        empty.style.display = 'block';
      } else {
        // Latest scan per user (allScans is sorted newest-first)
        const latestByUser = {};
        for (const s of allScans) {
          if (s.user_id && !latestByUser[s.user_id]) latestByUser[s.user_id] = s;
        }
        users.forEach(user => {
          const latest = latestByUser[user.id];
          const score = latest?.summary?.score;
          const tr = document.createElement('tr');
          tr.innerHTML = `
            <td>${user.email}</td>
            <td>${scoreBadge(score)}</td>
            <td>${latest ? formatDate(latest.created_at) : '—'}</td>
            <td>${user.last_sign_in_at ? formatDate(user.last_sign_in_at) : 'Never'}</td>
            <td>
              <button class="btn-icon-only" title="View scans" data-user-id="${user.id}" data-user-email="${user.email}">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
              </button>
            </td>
          `;
          tbody.appendChild(tr);
        });

        // Add click handlers for view scans
        tbody.querySelectorAll('[data-user-id]').forEach(btn => {
          btn.addEventListener('click', () => {
            filterScansByUser(btn.dataset.userId, btn.dataset.userEmail);
          });
        });
      }
    } catch (err) {
      console.error('Failed to load users:', err);
      empty.textContent = 'Failed to load users';
      empty.style.display = 'block';
    } finally {
      loading.style.display = 'none';
    }
  }

  let allScans = [];
  let viewScans = null; // null = all scans; otherwise a per-user filtered list
  let usersById = {};   // userId → profile (for showing account email on scans)
  async function loadScans() {
    const loading = container.querySelector('#scans-loading');
    const empty = container.querySelector('#scans-empty');
    const tbody = container.querySelector('#scans-table tbody');
    const tabBtn = container.querySelector('[data-tab="scans"]');

    loading.style.display = 'block';
    empty.style.display = 'none';
    tbody.innerHTML = '';

    try {
      allScans = await getAllScans();
      viewScans = null;
      tabBtn.textContent = `All Scans (${allScans.length})`;
      renderScans();
    } catch (err) {
      console.error('Failed to load scans:', err);
      empty.textContent = 'Failed to load scans';
      empty.style.display = 'block';
    } finally {
      loading.style.display = 'none';
    }
  }

  function renderScans() {
    const table = container.querySelector('#scans-table');
    const hideUser = viewScans !== null;
    table.classList.toggle('hide-user-col', hideUser);
    // Inline styles too — belt and suspenders vs CSS specificity issues
    const firstTh = table.querySelector('thead th');
    if (firstTh) firstTh.style.display = hideUser ? 'none' : '';
    const tbody = table.querySelector('tbody');
    tbody.innerHTML = '';
    updateSortIndicators();

    const scans = (viewScans ?? allScans).slice().sort((a, b) => {
      const va = sortValue(a, sortKey);
      const vb = sortValue(b, sortKey);
      if (va < vb) return -sortDir;
      if (va > vb) return sortDir;
      return 0;
    });

    if (scans.length === 0) {
      container.querySelector('#scans-empty').style.display = 'block';
      return;
    }

    scans.forEach(scan => {
      const summary = scan.summary || {};
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${usersById[scan.user_id]?.email || scan.user_name || 'Unknown'}</td>
        <td>${scan.computer_name || 'Unknown'}</td>
        <td>${scan.tool_version || '1.0.0'}</td>
        <td>${formatDuration(scan.duration_ms)}</td>
        <td><span class="count-badge passed">${summary.passed || 0}</span></td>
        <td><span class="count-badge failed">${summary.failed || 0}</span></td>
        <td><span class="count-badge warning">${summary.warnings || 0}</span></td>
        <td><span class="count-badge critical">${summary.critical || 0}</span></td>
        <td>${scoreBadge(summary.score)}</td>
        <td>${formatDate(scan.created_at)}</td>
        <td><button class="btn-report" title="Download full report">⬇ Report</button></td>
      `;
      if (hideUser) tr.children[0].style.display = 'none';
      tr.querySelector('.btn-report').addEventListener('click', (e) => downloadReport(scan, e.currentTarget));
      tbody.appendChild(tr);
    });
  }

  // Download a stored scan as a full HTML report (same generator as the main app)
  async function downloadReport(scan, btn) {
    const original = btn.textContent;
    btn.disabled = true;
    btn.textContent = '…';
    try {
      const scanResult = {
        timestamp: scan.created_at,
        computer_name: scan.computer_name || 'Unknown',
        user_name: usersById[scan.user_id]?.email || scan.user_name || 'Unknown',
        tool_version: scan.tool_version || '1.0.0',
        duration_ms: scan.duration_ms || 0,
        checks: scan.checks || [],
        summary: scan.summary || {},
      };
      const path = await invoke('save_report', { scanResult });
      btn.textContent = '✓ Saved';
      btn.title = path;
      setTimeout(() => { btn.textContent = original; btn.disabled = false; btn.title = 'Download full report'; }, 2500);
    } catch (err) {
      btn.textContent = '✗ Error';
      btn.title = String(err);
      setTimeout(() => { btn.textContent = original; btn.disabled = false; btn.title = 'Download full report'; }, 3000);
    }
  }

  function filterScansByUser(userId, userEmail) {
    container.querySelector('[data-tab="scans"]').click();
    viewScans = allScans.filter(s => s.user_id === userId);
    container.querySelector('[data-tab="scans"]').textContent = `Scans for ${userEmail} (${viewScans.length})`;
    renderScans();
  }

  // Initial load — scans first so the Users tab can show each user's latest scan;
  // re-render scans after users load so the User column can show account emails
  (async () => {
    await loadScans();
    await loadUsers();
    renderScans();
  })();

  return { container, refresh: async () => { await loadScans(); await loadUsers(); renderScans(); if (supportReports !== null) await loadSupport(); if (fixHistory !== null) await loadFixHistory(); } };
}
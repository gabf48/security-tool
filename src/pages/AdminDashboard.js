// AdminDashboard.js
import { getAllUsers, getAllScans } from '../lib/supabase.js';
import { formatDate, formatDuration } from '../lib/utils.js';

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
    </div>

    <div class="admin-tab-content active" id="tab-users">
      <div class="table-container">
        <table class="admin-table" id="users-table">
          <thead>
            <tr>
              <th>Email</th>
              <th>Role</th>
              <th>Status</th>
              <th>Created</th>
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
              <th>User</th>
              <th>Computer</th>
              <th>Version</th>
              <th>Duration</th>
              <th>Passed</th>
              <th>Failed</th>
              <th>Warnings</th>
              <th>Critical</th>
              <th>Date</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </div>
      <div class="loading" id="scans-loading">Loading scans...</div>
      <div class="empty-state" id="scans-empty" style="display: none;">No scans found</div>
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
      overflow-x: auto;
      border: 1px solid var(--border-color);
      border-radius: var(--radius);
      background: var(--bg-secondary);
    }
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
    });
  });

  // Logout
  container.querySelector('#btn-logout').addEventListener('click', onLogout);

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
      tabBtn.textContent = `Users (${users.length})`;

      if (users.length === 0) {
        empty.style.display = 'block';
      } else {
        users.forEach(user => {
          const tr = document.createElement('tr');
          tr.innerHTML = `
            <td>${user.email}</td>
            <td><span class="role-badge ${user.role}">${user.role}</span></td>
            <td><span class="status-badge ${user.is_active ? 'active' : 'inactive'}">${user.is_active ? 'Active' : 'Inactive'}</span></td>
            <td>${formatDate(user.created_at)}</td>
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
      tabBtn.textContent = `All Scans (${allScans.length})`;
      renderScans(allScans);
    } catch (err) {
      console.error('Failed to load scans:', err);
      empty.textContent = 'Failed to load scans';
      empty.style.display = 'block';
    } finally {
      loading.style.display = 'none';
    }
  }

  function renderScans(scans) {
    const tbody = container.querySelector('#scans-table tbody');
    tbody.innerHTML = '';

    if (scans.length === 0) {
      container.querySelector('#scans-empty').style.display = 'block';
      return;
    }

    scans.forEach(scan => {
      const summary = scan.summary || {};
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${scan.user_name || 'Unknown'} (${scan.user_id?.substring(0, 8)})</td>
        <td>${scan.computer_name || 'Unknown'}</td>
        <td>${scan.tool_version || '1.0.0'}</td>
        <td>${formatDuration(scan.duration_ms)}</td>
        <td><span class="count-badge passed">${summary.passed || 0}</span></td>
        <td><span class="count-badge failed">${summary.failed || 0}</span></td>
        <td><span class="count-badge warning">${summary.warnings || 0}</span></td>
        <td><span class="count-badge critical">${summary.critical || 0}</span></td>
        <td>${formatDate(scan.created_at)}</td>
      `;
      tbody.appendChild(tr);
    });
  }

  function filterScansByUser(userId, userEmail) {
    container.querySelector('[data-tab="scans"]').click();
    const filtered = allScans.filter(s => s.user_id === userId);
    renderScans(filtered);
    container.querySelector('#tab-scans .admin-tab-btn').textContent = `Scans for ${userEmail} (${filtered.length})`;
  }

  // Initial load
  loadUsers();
  loadScans();

  return { container, refresh: () => { loadUsers(); loadScans(); } };
}
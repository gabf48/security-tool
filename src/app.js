// SmartScan Frontend Application with Authentication
import { invoke } from '@tauri-apps/api/core';
import { listen, emit } from '@tauri-apps/api/event';
import { getCurrentWindow, currentMonitor, LogicalSize } from '@tauri-apps/api/window';
import { createLoginPage } from './pages/LoginPage.js';
import { createAdminDashboard } from './pages/AdminDashboard.js';
import { initAuth, subscribe, getAuthState, logout } from './lib/AuthContext.js';
import { saveScan, getMyScans, submitSupportReport, saveFixHistory, getMyFixes, notifyScanByEmail } from './lib/supabase.js';
import { formatDate } from './lib/utils.js';

function escapeHtml(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

class SecurityScannerApp {
    constructor() {
        this.scanInProgress = false;
        this.currentScanResult = null;
        this.displayedResult = null;
        this.resultFilter = null;
        this.searchQuery = '';
        this.checkDurations = {};
        this.fixableFixes = new Map();
        this.logFile = null;
        this.adminDashboard = null;
        this.unsubscribeAuth = null;
        this.init();
    }

    async init() {
        this.log('init() started');

        // Tauri IPC is only available inside the Tauri window, not in a plain browser
        if (!window.__TAURI_INTERNALS__) {
            const banner = document.createElement('div');
            banner.style.cssText = 'position:fixed;top:0;left:0;right:0;z-index:9999;background:#b45309;color:#fff;padding:10px 16px;font-size:13px;text-align:center;';
            banner.textContent = 'Running in a browser — backend (Tauri) features are disabled. Open the app from the SmartScan window.';
            document.body.appendChild(banner);
        }

        // Shrink the window so it fits smaller laptop screens (768p etc.)
        this.fitWindowToScreen();

        // Load list of checks that have an automatic fix
        invoke('fix_get_fixes')
            .then(fixes => { this.fixableFixes = new Map(fixes.map(f => [f.id, f])); })
            .catch(() => {});

        // Initialize authentication
        await initAuth();
        this.unsubscribeAuth = subscribe((state) => this.onAuthStateChange(state));

        // Initial check
        const authState = getAuthState();
        this.onAuthStateChange(authState);

        this.log('init() complete');
    }

    onAuthStateChange(state) {
        const { isAuthenticated, isAdmin, user, profile } = state;

        const logoutBtn = document.getElementById('logoutBtn');
        const userEmailEl = document.getElementById('userEmail');
        if (logoutBtn) logoutBtn.style.display = isAuthenticated ? 'inline-flex' : 'none';
        if (userEmailEl) {
            userEmailEl.textContent = user?.email || '';
            userEmailEl.style.display = isAuthenticated && user?.email ? 'inline' : 'none';
        }

        if (isAuthenticated) {
            // Gmail connection belongs to this app user — tell the backend who is signed in
            if (user?.id) {
                invoke('gmail_set_user', { userId: user.id }).catch(() => {});
            }
            this.showMainApp();
            if (isAdmin) {
                this.showAdminTab();
            } else {
                this.hideAdminTab();
            }
            this.loadUserConfig();
            this.loadLastScan();
        } else {
            invoke('gmail_set_user', { userId: '' }).catch(() => {});
            this.showLoginPage();
        }
    }

    showLoginPage() {
        // Hide main app
        document.querySelector('.app').style.display = 'none';

        // Remove existing login page if any
        const existingLogin = document.getElementById('login-page');
        if (existingLogin) existingLogin.remove();

        // Create and show login page
        const loginPage = createLoginPage(() => {
            // onLoginSuccess callback - auth state change will trigger onAuthStateChange
        });
        document.body.appendChild(loginPage);
    }

    showMainApp() {
        // Remove login page if exists
        const existingLogin = document.getElementById('login-page');
        if (existingLogin) existingLogin.remove();

        // Show main app
        document.querySelector('.app').style.display = 'flex';

        // Initialize main app components if not already done
        if (!this.initialized) {
            this.initializeMainApp();
        }
    }

    initializeMainApp() {
        this.initialized = true;
        this.loadVersion();
        this.bindEvents();
        this.bindLogout();
        this.checkForUpdatesOnStartup();
    }

    showAdminTab() {
        const adminTab = document.getElementById('adminTabBtn');
        if (adminTab) adminTab.style.display = 'inline-flex';

        // Create admin dashboard if not exists
        if (!this.adminDashboard) {
            const adminContainer = document.getElementById('admin-dashboard-container');
            if (adminContainer) {
                this.adminDashboard = createAdminDashboard(() => logout());
                adminContainer.appendChild(this.adminDashboard.container);
            }
        }
    }

    toggleAdminView() {
        const section = document.getElementById('adminDashboardSection');
        if (!section) return;
        const visible = section.style.display !== 'none';
        section.style.display = visible ? 'none' : 'block';
        if (!visible) {
            this.adminDashboard?.refresh();
            section.scrollIntoView({ behavior: 'smooth' });
        }
    }

    hideAdminTab() {
        const adminTab = document.getElementById('adminTabBtn');
        if (adminTab) adminTab.style.display = 'none';
        const section = document.getElementById('adminDashboardSection');
        if (section) section.style.display = 'none';
    }

    bindLogout() {
        const logoutBtn = document.getElementById('logoutBtn');
        if (logoutBtn && !logoutBtn.dataset.bound) {
            logoutBtn.dataset.bound = '1';
            logoutBtn.addEventListener('click', async () => {
                try {
                    await logout();
                } catch (err) {
                    console.error('Logout failed:', err);
                }
            });
        }
    }

    log(msg) {
        const line = `[${new Date().toISOString()}] ${msg}`;
        console.log(line);
    }

    async loadVersion() {
        try {
            const version = await invoke('get_version');
            document.getElementById('versionInfo').textContent = `v${version}`;
            document.getElementById('footerVersion').textContent = version;
            document.getElementById('currentVersion').textContent = version;
            document.getElementById('currentVer').textContent = version;
        } catch (e) {
            console.error('Failed to load version:', e);
        }
    }

    async loadUserConfig() {
        try {
            const config = await invoke('get_config');
            this.loadedConfig = config;
            this.applyConfigToUI(config);
            this.setScanButtonState(true);
        } catch (e) {
            console.error('Failed to load config:', e);
            this.setScanButtonState(true);
        }
    }

    applyConfigToUI(config) {
        // Scan options
        document.getElementById('chkWindowsUpdates').checked = config.scan.check_windows_updates;
        document.getElementById('chkBitlocker').checked = config.scan.check_bitlocker;
        document.getElementById('chkDefender').checked = config.scan.check_defender;
        document.getElementById('chkFirewall').checked = config.scan.check_firewall;
        document.getElementById('chkUAC').checked = config.scan.check_uac;
        document.getElementById('chkSMBv1').checked = config.scan.check_smbv1;
        document.getElementById('chkServices').checked = config.scan.check_services;
        document.getElementById('chkAudit').checked = config.scan.check_audit;
        document.getElementById('chkPasswords').checked = config.scan.check_passwords;
        document.getElementById('chkRegistry').checked = config.scan.check_registry;
        document.getElementById('chkRdp').checked = config.scan.check_rdp;
        document.getElementById('chkSecureBoot').checked = config.scan.check_secureboot;
        document.getElementById('chkSmbHardening').checked = config.scan.check_smb_hardening;
        document.getElementById('chkWifi').checked = config.scan.check_wifi;
        document.getElementById('chkAccountHardening').checked = config.scan.check_account_hardening ?? true;
        document.getElementById('chkSmartScreen').checked = config.scan.check_smartscreen ?? true;
        document.getElementById('chkAutoRun').checked = config.scan.check_autorun ?? true;
        document.getElementById('chkNtlm').checked = config.scan.check_ntlm ?? true;
        document.getElementById('chkListeningPorts').checked = config.scan.check_listening_ports ?? true;
        document.getElementById('chkBrowsers').checked = config.scan.check_browsers ?? true;
        document.getElementById('chkBookmarks').checked = config.scan.check_bookmarks ?? true;
        document.getElementById('chkSuspiciousFiles').checked = config.scan.check_suspicious_files ?? true;
        document.getElementById('chkHiddenPersistence').checked = config.scan.check_hidden_persistence ?? true;

        // Email config
        document.getElementById('chkEmailEnabled').checked = config.email.enabled;
        document.getElementById('txtSmtpServer').value = config.email.smtp_server;
        document.getElementById('txtSmtpPort').value = config.email.smtp_port;
        // Prefill from the logged-in Supabase account when not configured yet
        const authUser = getAuthState().user;
        const accountEmail = authUser?.email || '';
        document.getElementById('txtEmailUser').value = config.email.username || accountEmail;
        document.getElementById('txtEmailPass').value = config.email.password;
        document.getElementById('txtEmailFrom').value = config.email.from || (accountEmail ? `SmartScan <${accountEmail}>` : '');
        document.getElementById('txtEmailTo').value = (config.email.to || []).join(', ') || accountEmail;
        document.getElementById('chkEmailTls').checked = config.email.use_tls;

        // Updater config
        document.getElementById('txtGithubRepo').value = config.updater.github_repo;
        document.getElementById('txtUpdateInterval').value = config.updater.check_interval_hours;
        document.getElementById('chkAutoDownload').checked = config.updater.auto_download;
        document.getElementById('chkAutoCheckStartup').checked = config.updater.auto_check_on_startup;
    }

    async loadLastScan() {
        try {
            const history = this.mapScans(await getMyScans());
            if (history.length > 0) {
                document.getElementById('lastScan').style.display = 'flex';
                document.getElementById('lastScanTime').textContent = history[0].timestamp;
                this.renderHistory(history);
            }
        } catch (e) {
            console.error('Failed to load history:', e);
        }
    }

    // Normalize Supabase scan records for the history UI
    mapScans(scans) {
        return (scans || []).map(s => ({
            timestamp: s.created_at ? new Date(s.created_at).toLocaleString() : '',
            duration_ms: s.duration_ms,
            computer_name: s.computer_name,
            summary: s.summary || { passed: 0, failed: 0, warnings: 0 },
            score: s.summary ? (s.summary.score ?? null) : null,
        }));
    }

    bindEvents() {
        console.log('bindEvents() called');

        // Scan button
        document.getElementById('scanBtn').addEventListener('click', () => {
            console.log('scanBtn clicked!');
            this.startScan();
        });

        // Update button
        document.getElementById('updateBtn').addEventListener('click', () => this.checkUpdates());

        // History button — load per-user history from Supabase
        document.getElementById('historyBtn').addEventListener('click', async () => {
            this.showModal('historyModal');
            const container = document.getElementById('historyList');
            container.innerHTML = '<div class="empty-state">Loading…</div>';
            try {
                this.renderHistory(this.mapScans(await getMyScans()));
            } catch (e) {
                container.innerHTML = `<div class="empty-state">Failed to load history: ${e.message || e}</div>`;
            }
        });

        // My Fixes button — the signed-in user's fix history
        const myFixesBtn = document.getElementById('myFixesBtn');
        if (myFixesBtn) {
            myFixesBtn.addEventListener('click', () => this.showMyFixes());
        }

        // Send Report button — flags the latest scan for developer review
        const sendReportBtn = document.getElementById('sendReportBtn');
        if (sendReportBtn) {
            sendReportBtn.addEventListener('click', () => this.sendReportToSupport());
        }

        // Settings button
        document.getElementById('settingsBtn').addEventListener('click', () => this.showModal('settingsModal'));

        // Admin dashboard toggle button
        const adminTabBtn = document.getElementById('adminTabBtn');
        if (adminTabBtn) {
            adminTabBtn.addEventListener('click', () => this.toggleAdminView());
        }

        // Modal close buttons
        document.querySelectorAll('.modal-close').forEach(btn => {
            btn.addEventListener('click', (e) => this.hideModal(e.target.closest('.modal').id));
        });

        // Modal overlay click
        document.getElementById('modalOverlay').addEventListener('click', () => this.hideAllModals());

        // Settings tabs
        document.querySelectorAll('.tab-btn').forEach(btn => {
            btn.addEventListener('click', (e) => this.switchTab(e.target.dataset.tab));
        });

        // Settings save/cancel
        document.getElementById('settingsSave').addEventListener('click', () => this.saveSettings());
        document.getElementById('settingsCancel').addEventListener('click', () => this.hideModal('settingsModal'));

        // Scan Options: select/deselect all checks
        const scanChecks = () => document.querySelectorAll('#tab-scan input[type="checkbox"]');
        document.getElementById('selectAllChecks').addEventListener('click', () => scanChecks().forEach(cb => cb.checked = true));
        document.getElementById('deselectAllChecks').addEventListener('click', () => scanChecks().forEach(cb => cb.checked = false));

        // Test email
        document.getElementById('testEmailBtn').addEventListener('click', () => this.testEmail());

        // Check update now
        document.getElementById('checkUpdateNowBtn').addEventListener('click', () => this.checkUpdates(true));

        // Update modal
        document.getElementById('updateNow').addEventListener('click', () => this.installUpdate());
        document.getElementById('updateLater').addEventListener('click', () => this.hideModal('updateModal'));
        document.getElementById('updateClose').addEventListener('click', () => this.hideModal('updateModal'));

        // Report actions
        document.getElementById('emailReportBtn').addEventListener('click', () => this.emailReport());

        // External links (privacy policy, terms, GitHub) open in the default browser
        document.addEventListener('click', (e) => {
            const link = e.target.closest('.external-link');
            if (!link) return;
            e.preventDefault();
            const url = link.dataset.url || link.getAttribute('href');
            invoke('open_link', { url }).catch(() => window.open(url, '_blank'));
        });
        document.getElementById('checksSearch').addEventListener('input', (e) => {
            this.searchQuery = e.target.value.trim().toLowerCase();
            this.renderChecksList();
        });
        document.getElementById('saveReportBtn').addEventListener('click', () => this.saveReport());
        document.getElementById('reportClose').addEventListener('click', () => this.hideModal('reportModal'));

        // Gmail audit modal
        document.getElementById('gmailBtn').addEventListener('click', () => {
            this.showModal('gmailModal');
            this.refreshGmailStatus();
        });
        document.getElementById('gmailClose').addEventListener('click', () => this.hideModal('gmailModal'));
        document.getElementById('gmailSaveClientId').addEventListener('click', async () => {
            try {
                await invoke('gmail_set_client_id', { clientId: document.getElementById('txtGmailClientId').value.trim() });
                this.showError('Google Client ID saved');
                this.refreshGmailStatus();
            } catch (e) {
                this.showError('Failed to save Client ID: ' + e);
            }
        });
        document.getElementById('gmailConnectBtn').addEventListener('click', () => this.gmailConnect());
        document.getElementById('gmailAuditBtn').addEventListener('click', () => this.gmailRunAudit());
        document.getElementById('gmailDisconnectBtn').addEventListener('click', async () => {
            await invoke('gmail_disconnect');
            document.getElementById('gmailAuditResults').innerHTML = '';
            this.refreshGmailStatus();
        });

        // Keyboard shortcuts
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') this.hideAllModals();
            if (e.key === 'F5' && !this.scanInProgress) this.startScan();
        });
    }

    async refreshGmailStatus() {
        const statusEl = document.getElementById('gmailStatus');
        try {
            const st = await invoke('gmail_status');
            if (st.connected) {
                statusEl.innerHTML = `
                    <div class="gmail-connected">
                        <span class="gmail-dot"></span>
                        Connected as <strong>${st.email || 'unknown'}</strong>
                    </div>`;
            } else {
                statusEl.innerHTML = `<div class="gmail-disconnected">Not connected — link a Gmail account to run the audit.</div>`;
            }
            document.getElementById('gmailConnectBtn').style.display = st.connected ? 'none' : '';
            document.getElementById('gmailAuditBtn').style.display = st.connected ? '' : 'none';
            document.getElementById('gmailDisconnectBtn').style.display = st.connected ? '' : 'none';
            // OAuth config is developer-only: hidden when a Client ID is built in
            const oauthCfg = document.getElementById('gmailOAuthConfig');
            oauthCfg.style.display = st.has_client_id ? 'none' : '';
            if (!st.has_client_id) oauthCfg.open = true;
            const savedId = await invoke('gmail_get_client_id');
            if (savedId) document.getElementById('txtGmailClientId').value = savedId;
        } catch (e) {
            statusEl.innerHTML = `<div class="gmail-disconnected">Status check failed: ${e}</div>`;
        }
    }

    async gmailConnect() {
        const waiting = document.getElementById('gmailWaiting');
        document.getElementById('gmailConnectBtn').disabled = true;
        waiting.style.display = 'flex';
        try {
            const email = await invoke('gmail_connect');
            this.showError(`Gmail connected: ${email}`);
            document.getElementById('gmailAuditResults').innerHTML = '';
        } catch (e) {
            this.showError('Gmail connection failed: ' + e);
        } finally {
            waiting.style.display = 'none';
            document.getElementById('gmailConnectBtn').disabled = false;
            this.refreshGmailStatus();
        }
    }

    async gmailRunAudit() {
        const results = document.getElementById('gmailAuditResults');
        const btn = document.getElementById('gmailAuditBtn');
        btn.disabled = true;
        btn.textContent = 'Analyzing…';
        results.innerHTML = '<div class="empty-state">Querying Gmail API…</div>';
        try {
            const report = await invoke('gmail_audit');
            results.innerHTML = this.renderGmailAudit(report);
        } catch (e) {
            results.innerHTML = `<div class="gmail-verdict failed">Audit failed: ${e}</div>`;
        } finally {
            btn.disabled = false;
            btn.textContent = 'Run Analysis';
        }
    }

    renderGmailAudit(report) {
        const verdictLabel = { passed: 'CLEAN', warning: 'SUSPICIOUS', failed: 'COMPROMISED SIGNALS' }[report.verdict] || report.verdict.toUpperCase();
        const findings = report.findings.length === 0
            ? '<div class="gmail-finding info"><span class="gmail-finding-title">No anomalies detected</span></div>'
            : report.findings.map(f => `
                <div class="gmail-finding ${f.severity}">
                    <span class="gmail-finding-sev ${f.severity}">${f.severity.toUpperCase()}</span>
                    <span class="gmail-finding-title">${f.title}</span>
                    <div class="gmail-finding-detail">${f.detail}</div>
                </div>`).join('');

        const counts = report.counts || {};
        const fmt = v => v == null ? '—' : v;
        const checklist = (report.manual_checklist || []).map(c => `<li>${c}</li>`).join('');

        return `
            <div class="gmail-verdict ${report.verdict}">
                <span class="gmail-verdict-label">${verdictLabel}</span>
                <span class="gmail-verdict-meta">${report.email} · ${report.messages_total} messages</span>
            </div>
            <div class="gmail-findings">${findings}</div>
            <div class="gmail-counts">
                <span>Security alerts (90d): <strong>${fmt(counts.security_alerts_90d)}</strong></span>
                <span>Verification codes (90d): <strong>${fmt(counts.verification_codes_90d)}</strong></span>
                <span>Password-reset mail (90d): <strong>${fmt(counts.password_reset_mail_90d)}</strong></span>
                <span>Data breaches: <strong class="${counts.breach_count > 0 ? 'breach-hit' : ''}">${fmt(counts.breach_count)}</strong></span>
            </div>
            <details class="gmail-checklist">
                <summary>Manual checks (not available via API)</summary>
                <ul>${checklist}</ul>
            </details>`;
    }

    switchTab(tabName) {
        document.querySelectorAll('.tab-btn').forEach(btn => {
            btn.classList.toggle('active', btn.dataset.tab === tabName);
        });
        document.querySelectorAll('.tab-content').forEach(content => {
            content.classList.toggle('active', content.id === `tab-${tabName}`);
        });
    }

    showModal(modalId) {
        document.getElementById('modalOverlay').classList.add('visible');
        document.getElementById(modalId).classList.add('visible');
    }

    hideModal(modalId) {
        document.getElementById('modalOverlay').classList.remove('visible');
        document.getElementById(modalId).classList.remove('visible');
    }

    hideAllModals() {
        document.getElementById('modalOverlay').classList.remove('visible');
        document.querySelectorAll('.modal').forEach(m => m.classList.remove('visible'));
    }

    setScanButtonState(enabled, text = 'Initiate Scan') {
        console.log('setScanButtonState called with enabled=', enabled);
        const btn = document.getElementById('scanBtn');
        console.log('scanBtn element:', btn);
        if (!btn) {
            console.error('scanBtn not found!');
            return;
        }
        const btnText = btn.querySelector('span:not(.btn-loading)');
        const loading = btn.querySelector('.btn-loading');
        console.log('btnText:', btnText, 'loading:', loading);

        btn.disabled = !enabled;
        if (enabled) {
            btnText.textContent = text;
            btnText.style.display = '';
            loading.style.display = 'none';
        } else {
            btnText.style.display = 'none';
            loading.style.display = 'inline-flex';
        }
        console.log('btn.disabled after:', btn.disabled);
    }

    updateStatusIndicator(state, text) {
        const dot = document.querySelector('.status-dot');
        const statusText = document.querySelector('.status-text');

        dot.className = 'status-dot ' + state;
        statusText.textContent = text;
    }

    async startScan() {
        console.log('startScan() called');
        if (this.scanInProgress) return;

        this.scanInProgress = true;
        this.setScanButtonState(false, 'Scanning…');
        this.updateStatusIndicator('scanning', 'Scanning...');

        // Show progress section
        document.getElementById('progressSection').style.display = 'block';
        document.getElementById('resultsSummary').style.display = 'none';
        document.getElementById('progressFill').style.width = '0%';
        document.getElementById('progressText').textContent = 'Initializing scan...';
        document.getElementById('progressDetails').textContent = '';

        // Live scan terminal: timestamped lines as each check starts/finishes
        const terminal = document.getElementById('scanTerminal');
        terminal.innerHTML = '';
        const addTermLine = (text, cls) => {
            const line = document.createElement('div');
            line.className = 'st-line ' + (cls || 'st-dim');
            line.textContent = `[${new Date().toTimeString().slice(0, 8)}] ${text}`;
            terminal.appendChild(line);
            terminal.scrollTop = terminal.scrollHeight;
        };
        const statusIcons = { passed: '✓', failed: '✗', warning: '⚠', skipped: '⏭', error: '✖' };

        // Immediate boot lines so the terminal is alive from the first moment
        addTermLine('security scan engine initializing...', 'st-dim');
        addTermLine('loading security modules (defender, firewall, bitlocker, uac, smb, ...)', 'st-dim');

        // Real progress: Rust emits 'scan-progress' events when each check
        // starts and finishes. Every event carries `total`, so a missed
        // event never breaks the counter. The listener is registered in
        // parallel with the scan and can never block or fail the scan.
        const progressFill = document.getElementById('progressFill');
        const progressText = document.getElementById('progressText');
        let scanTotal = 0;
        const progressListener = listen('scan-progress', (e) => {
            const p = e.payload || {};
            if (p.total > 0) scanTotal = p.total;
            if (p.phase === 'total') {
                addTermLine(`scan started — ${p.total} checks`, 'st-dim');
            } else if (p.phase === 'start') {
                progressText.textContent = `Checking ${p.name}...`;
                addTermLine(`⟳ checking ${p.name}`, 'st-run');
            } else if (p.phase === 'done') {
                if (p.id && p.elapsed_ms != null) {
                    this.checkDurations[p.id] = p.elapsed_ms;
                }
                const done = scanTotal > 0 ? Math.min(p.done || 0, scanTotal) : (p.done || 0);
                if (scanTotal > 0) {
                    progressFill.style.width = `${Math.round((done / scanTotal) * 100)}%`;
                }
                progressText.textContent = `${done}/${scanTotal} checks done — ${p.name}`;
                const icon = statusIcons[p.status] || '•';
                const dur = p.elapsed_ms != null ? ` (${(p.elapsed_ms / 1000).toFixed(1)}s)` : '';
                addTermLine(`${icon} ${p.name} — ${(p.status || 'info').toUpperCase()}${dur}`, `st-${p.status || 'info'}`);
            }
        }).catch((err) => {
            console.warn('scan-progress listener unavailable:', err);
            addTermLine(`live progress unavailable: ${err}`, 'st-warning');
            return null;
        });

        try {
            const result = await invoke('start_scan');
            this.currentScanResult = result;

            progressFill.style.width = '100%';
            const secs = (result.duration_ms / 1000).toFixed(1);
            document.getElementById('progressText').textContent = `Scan complete in ${secs}s!`;
            addTermLine(`scan finished in ${secs}s — score ${result.summary.score}/100`, 'st-done');

            setTimeout(() => {
                document.getElementById('progressSection').style.display = 'none';
                this.displayResults(result);
                this.updateStatusPanel(result);
                this.loadLastScan();

                // Save scan to Supabase if authenticated
                this.saveScanToCloud(result);
            }, 1400);

            // Determine overall status
            const hasCritical = result.summary.critical > 0;
            const hasHigh = result.summary.high > 0;
            const hasFailed = result.summary.failed > 0;

            if (hasCritical || hasHigh || hasFailed) {
                this.updateStatusIndicator('error', 'Issues Found');
            } else if (result.summary.warnings > 0) {
                this.updateStatusIndicator('warning', 'Warnings Found');
            } else {
                this.updateStatusIndicator('success', 'All Checks Passed');
            }

        } catch (error) {
            document.getElementById('progressSection').style.display = 'none';
            this.updateStatusIndicator('error', 'Scan Failed');
            this.showError('Scan failed: ' + error);
        } finally {
            progressListener.then((fn) => { if (typeof fn === 'function') fn(); });
            this.scanInProgress = false;
            this.setScanButtonState(true, 'Initiate Scan');
        }
    }

    // Flag the user's latest cloud scan so the developer can review it in the
    // Admin Dashboard. The full check details are already uploaded by saveScanToCloud;
    // this only marks it as "needs attention".
    async sendReportToSupport() {
        const btn = document.getElementById('sendReportBtn');
        try {
            const authState = getAuthState();
            if (!authState.session?.access_token || !authState.user) {
                this.showError('Log in first — reports are sent from your account.');
                return;
            }
            if (btn) { btn.disabled = true; btn.querySelector('span').textContent = 'Sending…'; }

            const scans = await getMyScans();
            const scan = scans && scans[0];
            if (!scan) {
                this.showError('Run a scan first — there is nothing to send yet.');
                return;
            }

            await submitSupportReport({
                scanCreatedAt: scan.created_at,
                computerName: scan.computer_name || null,
                score: scan.summary?.score ?? null,
            });
            this.showError('✅ Report sent to support — it will be reviewed.');
        } catch (e) {
            console.error('Send report failed:', e);
            const detail = [e.message, e.code, e.details, e.hint].filter(Boolean).join(' | ');
            this.showError('Failed to send report: ' + detail);
        } finally {
            if (btn) { btn.disabled = false; btn.querySelector('span').textContent = 'Send Report'; }
        }
    }

    async saveScanToCloud(result) {
        try {
            const authState = getAuthState();
            if (authState.session?.access_token && authState.user) {
                await saveScan({
                    user_id: authState.user.id,
                    computer_name: result.computer_name,
                    user_name: result.user_name,
                    tool_version: result.tool_version,
                    duration_ms: result.duration_ms,
                    summary: result.summary,
                    checks: result.checks,
                });
                console.log('Scan saved to cloud');
                this.loadLastScan();
                // Notify the developer by email (best-effort, never blocks the scan)
                notifyScanByEmail({
                    computerName: result.computer_name,
                    userEmail: authState.user.email,
                    summary: result.summary,
                    toolVersion: result.tool_version,
                    checks: result.checks,
                }).catch(e => console.warn('Scan notification email failed:', e?.message || e));
            }
        } catch (err) {
            console.error('Failed to save scan to cloud:', err);
        }
    }

    scoreInfo(score) {
        if (score >= 90) return { label: 'Excellent', cls: 'excellent' };
        if (score >= 75) return { label: 'Good', cls: 'good' };
        if (score >= 50) return { label: 'Fair', cls: 'fair' };
        if (score >= 30) return { label: 'At Risk', cls: 'risk' };
        return { label: 'Critical', cls: 'critical' };
    }

    displayResults(result) {
        const container = document.getElementById('summaryCards');
        const score = result.summary.score ?? 0;
        const scoreInfo = this.scoreInfo(score);
        this.displayedResult = result;
        this.resultFilter = null;
        this.searchQuery = '';
        const searchInput = document.getElementById('checksSearch');
        if (searchInput) searchInput.value = '';
        container.innerHTML = `
            <div class="score-banner ${scoreInfo.cls}">
                <div class="score-ring">
                    <span class="score-number">${score}</span>
                    <span class="score-of">/100</span>
                </div>
                <div class="score-meta">
                    <span class="score-title">SECURITY SCORE</span>
                    <span class="score-verdict ${scoreInfo.cls}">${scoreInfo.label}</span>
                </div>
            </div>
            <div class="summary-card total" data-filter="all" title="Show all checks"><span class="summary-value">${result.summary.total}</span><span class="summary-label">Total</span></div>
            <div class="summary-card passed" data-filter="status:passed" title="Show only passed checks"><span class="summary-value">${result.summary.passed}</span><span class="summary-label">Passed</span></div>
            <div class="summary-card failed" data-filter="status:failed" title="Show only failed checks"><span class="summary-value">${result.summary.failed}</span><span class="summary-label">Failed</span></div>
            <div class="summary-card warning" data-filter="status:warning" title="Show only warnings"><span class="summary-value">${result.summary.warnings}</span><span class="summary-label">Warnings</span></div>
            <div class="summary-card critical" data-filter="severity:critical" title="Show only critical issues"><span class="summary-value">${result.summary.critical}</span><span class="summary-label">Critical</span></div>
            <div class="summary-card high" data-filter="severity:high" title="Show only high issues"><span class="summary-value">${result.summary.high}</span><span class="summary-label">High</span></div>
            <div class="summary-card medium" data-filter="severity:medium" title="Show only medium issues"><span class="summary-value">${result.summary.medium}</span><span class="summary-label">Medium</span></div>
            <div class="summary-card low" data-filter="severity:low" title="Show only low issues"><span class="summary-value">${result.summary.low}</span><span class="summary-label">Low</span></div>
        `;

        container.querySelectorAll('.summary-card[data-filter]').forEach(card => {
            card.addEventListener('click', () => this.applyResultFilter(card.dataset.filter));
        });

        this.renderChecksList();
        document.getElementById('resultsSummary').style.display = 'block';
    }

    applyResultFilter(filter) {
        this.resultFilter = filter === 'all' ? null : filter;
        document.querySelectorAll('#summaryCards .summary-card').forEach(card => {
            card.classList.toggle('active', (card.dataset.filter || '') === filter);
        });
        this.renderChecksList();
    }

    renderChecksList() {
        const list = document.getElementById('checksList');
        const bar = document.getElementById('checksFilterBar');
        const result = this.displayedResult;
        if (!result || !Array.isArray(result.checks)) {
            list.innerHTML = '';
            bar.style.display = 'none';
            return;
        }

        const all = result.checks;
        let checks = all;
        if (this.resultFilter) {
            const [kind, value] = this.resultFilter.split(':');
            checks = checks.filter(c => kind === 'status'
                ? c.status === value
                : (c.severity || '').toLowerCase() === value);
        }
        if (this.searchQuery) {
            const q = this.searchQuery;
            checks = checks.filter(c =>
                (c.name || '').toLowerCase().includes(q) ||
                (c.description || '').toLowerCase().includes(q) ||
                (c.details || '').toLowerCase().includes(q) ||
                (c.remediation || '').toLowerCase().includes(q));
        }

        if (this.resultFilter || this.searchQuery) {
            const label = document.querySelector(`#summaryCards .summary-card[data-filter="${this.resultFilter}"] .summary-label`);
            const parts = [`Showing ${checks.length} of ${all.length} checks`];
            if (label) parts.push(label.textContent);
            if (this.searchQuery) parts.push(`matching "${this.searchQuery}"`);
            bar.style.display = 'flex';
            bar.innerHTML = `<span>${parts.join(' — ')}</span>`;
        } else {
            bar.style.display = 'none';
            bar.innerHTML = '';
        }

        if (checks.length === 0) {
            list.innerHTML = '<div class="checks-empty">No checks match the current filter/search.</div>';
            return;
        }

        const statusIcon = { passed: '✅', failed: '❌', warning: '⚠️', skipped: '⏭️', error: '🔴' };

        // Group checks into categories by id
        const CATEGORIES = [
            { id: 'system', label: '🖥️ System & Windows', ids: ['windows_updates', 'bitlocker', 'secureboot', 'uac', 'defender', 'services', 'registry', 'wifi', 'account_hardening', 'smartscreen', 'autorun'] },
            { id: 'network', label: '🌐 Network & Sharing', ids: ['firewall', 'smbv1', 'smb_hardening', 'rdp', 'ntlm', 'listening_ports'] },
            { id: 'policy', label: '📋 Policies & Audit', ids: ['audit', 'passwords'] },
            { id: 'threats', label: '🛡️ Malware & Suspicious Activity', ids: ['suspicious_files', 'hidden_persistence'] },
            { id: 'browser', label: '🌍 Browser Data', ids: ['browsers', 'bookmarks'] },
            { id: 'email', label: '📧 Email Security (Gmail)', ids: ['gmail'], prefix: 'gmail' },
        ];
        const idToCategory = {};
        CATEGORIES.forEach(cat => cat.ids.forEach(cid => { idToCategory[cid] = cat.id; }));

        this.categoryOpen = this.categoryOpen || {};
        const inCategory = (c, cat) => cat.prefix
            ? c.id.startsWith(cat.prefix)
            : idToCategory[c.id] === cat.id;
        const grouped = CATEGORIES.map(cat => ({
            ...cat,
            checks: checks.filter(c => inCategory(c, cat)),
        }));
        const known = new Set(CATEGORIES.flatMap(c => c.ids));
        const others = checks.filter(c => !known.has(c.id) && !c.id.startsWith('gmail'));
        if (others.length) grouped.push({ id: 'other', label: '📦 Other Checks', checks: others });

        const renderCheckItem = (check) => {
            const sev = (check.severity || 'Info').toLowerCase();
            const showSeverity = check.status !== 'passed' && sev !== 'info';
            const snippet = check.status === 'passed'
                ? `<span class="check-item-snippet">${check.details || check.description || 'OK'}</span>`
                : '';
            const dur = this.checkDurations[check.id];
            const durText = dur == null ? '' : (dur >= 1000 ? `⏱ ${(dur / 1000).toFixed(1)}s` : `⏱ ${dur}ms`);
            // Fix buttons also on 'error' checks (e.g. audit policy query
            // failures) - the fix script elevates itself via UAC.
            const fix = (check.status === 'failed' || check.status === 'warning' || check.status === 'error')
                ? this.fixableFixes.get(check.id) : null;
            return `
            <div class="check-item ${check.status}">
                <div class="check-item-header" role="button" tabindex="0">
                    <span class="check-item-icon">${statusIcon[check.status] || '•'}</span>
                    <span class="check-item-name">${check.name}</span>
                    ${snippet}
                    ${showSeverity ? `<span class="check-item-severity ${sev}">${check.severity}</span>` : ''}
                    <span class="check-item-status ${check.status}">${check.status.toUpperCase()}</span>
                    <span class="check-item-chevron">▸</span>
                </div>
                <div class="check-item-body" style="display: none;">
                    <div class="check-item-details">${check.description ? `<em>${check.description}</em><br>` : ''}${check.details || ''}${durText ? ` <span class="check-item-duration">${durText}</span>` : ''}</div>
                    ${check.remediation ? `<div class="check-item-remediation"><strong>Fix:</strong> ${check.remediation}</div>` : ''}
                    ${fix ? `<div class="check-item-fix"><button class="fix-btn" data-fix-id="${check.id}" title="${fix.description}">⚡ Auto-Fix</button><span class="fix-risk ${fix.risk}">${fix.risk} risk</span><pre class="fix-output" style="display:none;"></pre></div>` : ''}
                </div>
            </div>`;
        };

        list.innerHTML = grouped
            .filter(cat => cat.checks.length > 0)
            .map(cat => {
                const failed = cat.checks.filter(c => c.status === 'failed' || c.status === 'error').length;
                const warned = cat.checks.filter(c => c.status === 'warning').length;
                const badges = [
                    failed ? `<span class="check-cat-badge bad">${failed} failed</span>` : '',
                    warned ? `<span class="check-cat-badge warn">${warned} warning${warned > 1 ? 's' : ''}</span>` : '',
                ].join('');
                // While filtering/searching, categories are force-open;
                // otherwise they are collapsed by default until clicked
                const filtering = !!(this.resultFilter || this.searchQuery);
                const open = filtering || this.categoryOpen[cat.id] === true;
                return `
                <div class="check-category" data-cat="${cat.id}">
                    <div class="check-category-header" role="button" tabindex="0">
                        <span class="check-category-chevron">${open ? '▾' : '▸'}</span>
                        <span class="check-category-label">${cat.label}</span>
                        <span class="check-category-count">${cat.checks.length} check${cat.checks.length > 1 ? 's' : ''}</span>
                        ${badges}
                    </div>
                    <div class="check-category-body" style="display: ${open ? 'block' : 'none'};">
                        ${cat.checks.map(renderCheckItem).join('')}
                    </div>
                </div>`;
            }).join('');

        list.querySelectorAll('.check-category-header').forEach(header => {
            const toggle = () => {
                const cat = header.parentElement;
                const body = cat.querySelector('.check-category-body');
                const chevron = header.querySelector('.check-category-chevron');
                const open = body.style.display !== 'none';
                body.style.display = open ? 'none' : 'block';
                chevron.textContent = open ? '▸' : '▾';
                this.categoryOpen[cat.dataset.cat] = open ? false : true;
            };
            header.addEventListener('click', toggle);
            header.addEventListener('keydown', e => {
                if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); }
            });
        });

        list.querySelectorAll('.fix-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                e.stopPropagation();
                this.applyFix(btn);
            });
        });

        list.querySelectorAll('.check-item-header').forEach(header => {
            const toggle = () => {
                const item = header.parentElement;
                const body = item.querySelector('.check-item-body');
                const open = body.style.display !== 'none';
                body.style.display = open ? 'none' : 'block';
                header.classList.toggle('expanded', !open);
            };
            header.addEventListener('click', toggle);
            header.addEventListener('keydown', e => {
                if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); }
            });
        });
    }

    updateStatusPanel(result) {
        const grid = document.getElementById('statusGrid');
        grid.innerHTML = '';

        const items = [
            { label: 'Critical', value: result.summary.critical, class: 'critical' },
            { label: 'High', value: result.summary.high, class: 'high' },
            { label: 'Medium', value: result.summary.medium, class: 'medium' },
            { label: 'Low', value: result.summary.low, class: 'low' },
            { label: 'Passed', value: result.summary.passed, class: 'passed' },
        ];

        items.forEach(item => {
            const div = document.createElement('div');
            div.className = 'status-item';
            const valueClass = item.value > 0 ? item.class : `${item.class} zero`;
            div.innerHTML = `
                <div class="status-item-label">${item.label}</div>
                <div class="status-item-value ${valueClass}">${item.value}</div>
            `;
            grid.appendChild(div);
        });
    }

    renderHistory(history) {
        const container = document.getElementById('historyList');
        if (history.length === 0) {
            container.innerHTML = '<div class="empty-state">No scan history yet</div>';
            return;
        }

        container.innerHTML = history.map((item, i) => {
            const prev = history[i + 1];
            let trend = '';
            if (item.score != null && prev && prev.score != null) {
                const d = item.score - prev.score;
                if (d > 0) trend = ` <span class="history-trend up">▲${d}</span>`;
                else if (d < 0) trend = ` <span class="history-trend down">▼${-d}</span>`;
                else trend = ` <span class="history-trend flat">=</span>`;
            }
            const badge = item.score != null ? `<span class="history-score">${item.score}/100</span>` : '';
            return `
            <div class="history-item">
                <div class="history-item-header">
                    <span class="history-item-date">${item.timestamp}${item.computer_name ? ' · ' + item.computer_name : ''} ${badge}${trend}</span>
                    <span class="history-item-duration">${(item.duration_ms / 1000).toFixed(1)}s</span>
                </div>
                <div class="history-item-summary">
                    <span class="history-summary-item passed">✅ ${item.summary.passed}</span>
                    <span class="history-summary-item failed">❌ ${item.summary.failed}</span>
                    <span class="history-summary-item warning">⚠️ ${item.summary.warnings}</span>
                </div>
            </div>
        `; }).join('');
    }

    setUpdateBadge(state) {
        const badge = document.getElementById('updateBadge');
        if (!badge) return;
        badge.hidden = false;
        badge.className = 'update-badge ' + state; // checking | available | error
    }

    clearUpdateBadge() {
        const badge = document.getElementById('updateBadge');
        if (badge) badge.hidden = true;
    }

    async checkUpdates(showModalIfNone = false) {
        this.setUpdateBadge('checking');
        try {
            const update = await invoke('check_updates');
            if (update) {
                this.setUpdateBadge('available');
                document.getElementById('newVer').textContent = update.version;
                document.getElementById('updateNotes').textContent = update.notes || 'No release notes available.';
                this.showModal('updateModal');
            } else {
                this.clearUpdateBadge();
                if (showModalIfNone) {
                    this.showError('You are on the latest version.');
                }
            }
        } catch (error) {
            console.error('Update check failed:', error);
            this.setUpdateBadge('error');
            if (showModalIfNone) {
                this.showError('Failed to check for updates: ' + error);
            }
        }
    }

    async installUpdate() {
        this.hideModal('updateModal');
        this.setScanButtonState(false, 'Updating...');
        this.updateStatusIndicator('scanning', 'Installing update...');

        try {
            await invoke('install_update');
            this.showError('Update installed. Please restart the application.');
        } catch (error) {
            this.showError('Update failed: ' + error);
        } finally {
            this.setScanButtonState(true, 'Initiate Scan');
            this.updateStatusIndicator('ready', 'Ready');
        }
    }

    async saveSettings() {
        const config = {
            supabase: this.loadedConfig?.supabase ?? { url: '', anon_key: '' },
            email: {
                enabled: document.getElementById('chkEmailEnabled').checked,
                smtp_server: document.getElementById('txtSmtpServer').value,
                smtp_port: parseInt(document.getElementById('txtSmtpPort').value) || 587,
                username: document.getElementById('txtEmailUser').value,
                password: document.getElementById('txtEmailPass').value,
                from: document.getElementById('txtEmailFrom').value,
                to: document.getElementById('txtEmailTo').value.split(',').map(s => s.trim()).filter(s => s),
                use_tls: document.getElementById('chkEmailTls').checked,
            },
            scan: {
                check_windows_updates: document.getElementById('chkWindowsUpdates').checked,
                check_bitlocker: document.getElementById('chkBitlocker').checked,
                check_defender: document.getElementById('chkDefender').checked,
                check_firewall: document.getElementById('chkFirewall').checked,
                check_uac: document.getElementById('chkUAC').checked,
                check_smbv1: document.getElementById('chkSMBv1').checked,
                check_services: document.getElementById('chkServices').checked,
                check_audit: document.getElementById('chkAudit').checked,
                check_passwords: document.getElementById('chkPasswords').checked,
                check_registry: document.getElementById('chkRegistry').checked,
                check_rdp: document.getElementById('chkRdp').checked,
                check_secureboot: document.getElementById('chkSecureBoot').checked,
                check_smb_hardening: document.getElementById('chkSmbHardening').checked,
                check_wifi: document.getElementById('chkWifi').checked,
                check_account_hardening: document.getElementById('chkAccountHardening').checked,
                check_smartscreen: document.getElementById('chkSmartScreen').checked,
                check_autorun: document.getElementById('chkAutoRun').checked,
                check_ntlm: document.getElementById('chkNtlm').checked,
                check_listening_ports: document.getElementById('chkListeningPorts').checked,
                check_browsers: document.getElementById("chkBrowsers").checked,
                check_bookmarks: document.getElementById("chkBookmarks").checked,
                check_suspicious_files: document.getElementById("chkSuspiciousFiles").checked,
                check_hidden_persistence: document.getElementById("chkHiddenPersistence").checked,
            },
            updater: {
                github_repo: document.getElementById('txtGithubRepo').value,
                check_interval_hours: parseInt(document.getElementById('txtUpdateInterval').value) || 24,
                auto_download: document.getElementById('chkAutoDownload').checked,
                auto_check_on_startup: document.getElementById('chkAutoCheckStartup').checked,
            }
        };

        try {
            await invoke('save_config', { config });
            this.hideModal('settingsModal');
            this.showError('Settings saved successfully!');
        } catch (error) {
            this.showError('Failed to save settings: ' + error);
        }
    }

    async testEmail() {
        const btn = document.getElementById('testEmailBtn');
        const originalText = btn.textContent;
        btn.disabled = true;
        btn.textContent = 'Sending...';

        const testResult = {
            timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
            computer_name: 'Test Computer',
            user_name: 'Test User',
            tool_version: '1.0.0',
            duration_ms: 1000,
            checks: [
                { id: 'test', name: 'Test Check', description: 'Test', severity: 'info', status: 'passed', details: 'This is a test email from SmartScan', remediation: null }
            ],
            summary: { total: 1, passed: 1, failed: 0, warnings: 0, critical: 0, high: 0, medium: 0, low: 0, score: 100 }
        };

        try {
            this.showError('Test email feature requires backend implementation. Check console for config.');
            console.log('Test email config:', {
                to: document.getElementById('txtEmailTo').value,
                server: document.getElementById('txtSmtpServer').value,
                port: document.getElementById('txtSmtpPort').value
            });
        } catch (error) {
            this.showError('Test email failed: ' + error);
        } finally {
            btn.disabled = false;
            btn.textContent = originalText;
        }
    }

    async viewReport() {
        if (!this.currentScanResult) return;

        const html = this.generateReportHTML(this.currentScanResult);
        const iframe = document.getElementById('reportFrame');
        iframe.srcdoc = html;
        this.showModal('reportModal');
    }

    generateReportHTML(scan) {
        let checksHtml = '';
        for (const check of scan.checks) {
            const statusClass = check.status;
            const statusIcon = { passed: '✅', failed: '❌', warning: '⚠️', skipped: '⏭️', error: '🔴' }[check.status];
            checksHtml += `
                <div class="check ${statusClass}">
                    <div class="check-header">
                        <span class="check-icon">${statusIcon}</span>
                        <span class="check-name">${check.name}</span>
                        <span class="check-status ${statusClass}">${check.status.toUpperCase()}</span>
                        <span class="check-severity ${check.severity.toLowerCase()}">${check.severity}</span>
                    </div>
                    <div class="check-details">${check.details}</div>
                    ${check.remediation ? `<div class="check-remediation"><strong>Fix:</strong> ${check.remediation}</div>` : ''}
                </div>
            `;
        }

        return `
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; padding: 20px; line-height: 1.6; }
        .header { background: #1e3a8a; color: white; padding: 20px; margin: -20px -20px 20px; border-radius: 0 0 8px 8px; }
        .check { border: 1px solid #e2e8f0; border-radius: 8px; margin-bottom: 15px; overflow: hidden; }
        .check-header { display: flex; gap: 10px; padding: 12px 16px; background: #f8fafc; border-bottom: 1px solid #e2e8f0; flex-wrap: wrap; align-items: center; }
        .check-name { font-weight: 600; flex: 1; min-width: 200px; }
        .check-status { font-size: 11px; font-weight: 600; padding: 3px 8px; border-radius: 12px; text-transform: uppercase; }
        .check-status.passed { background: #dcfce7; color: #166534; }
        .check-status.failed { background: #fee2e2; color: #991b1b; }
        .check-status.warning { background: #fef3c7; color: #92400e; }
        .check-severity { font-size: 10px; font-weight: 600; padding: 2px 6px; border-radius: 8px; text-transform: uppercase; }
        .check-severity.critical { background: #fee2e2; color: #991b1b; }
        .check-severity.high { background: #fed7aa; color: #9a3412; }
        .check-severity.medium { background: #fef3c7; color: #92400e; }
        .check-severity.low { background: #dbeafe; color: #1e40af; }
        .check-severity.info { background: #e0e7ff; color: #3730a3; }
        .check-details { padding: 12px 16px; color: #475569; }
        .check-remediation { padding: 10px 16px; background: #f0f9ff; border-top: 1px solid #e2e8f0; font-size: 13px; color: #0369a1; }
        .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(80px, 1fr)); gap: 10px; margin-bottom: 20px; }
        .summary-card { background: #f8fafc; border-radius: 8px; padding: 12px; text-align: center; border-left: 3px solid #3b82f6; }
        .summary-card.passed { border-color: #22c55e; }
        .summary-card.failed { border-color: #ef4444; }
        .summary-card.warning { border-color: #f59e0b; }
        .summary-card.score { border-color: #8b5cf6; }
        .summary-value { font-size: 24px; font-weight: 700; display: block; }
        .summary-label { font-size: 10px; color: #64748b; text-transform: uppercase; }
    </style>
</head>
<body>
    <div class="header">
        <h1>🛡️ Security Scan Report</h1>
        <div>Computer: ${scan.computer_name} | User: ${scan.user_name} | ${scan.timestamp} | v${scan.tool_version}</div>
    </div>
    <div class="summary">
        <div class="summary-card score"><span class="summary-value">${scan.summary.score ?? '—'}</span><span class="summary-label">Security Score</span></div>
        <div class="summary-card total"><span class="summary-value">${scan.summary.total}</span><span class="summary-label">Total</span></div>
        <div class="summary-card passed"><span class="summary-value">${scan.summary.passed}</span><span class="summary-label">Passed</span></div>
        <div class="summary-card failed"><span class="summary-value">${scan.summary.failed}</span><span class="summary-label">Failed</span></div>
        <div class="summary-card warning"><span class="summary-value">${scan.summary.warnings}</span><span class="summary-label">Warnings</span></div>
    </div>
    ${checksHtml}
</body>
</html>
        `;
    }

    async emailReport() {
        if (!this.currentScanResult) return;

        try {
            await invoke('email_report', { scanResult: this.currentScanResult });
            const to = document.getElementById('txtEmailTo')?.value || 'configured recipients';
            this.showError(`Report sent to ${to}`);
        } catch (error) {
            this.showError('Failed to send email: ' + error);
        }
    }

    async saveReport() {
        if (!this.currentScanResult) return;

        try {
            const path = await invoke('save_report', { scanResult: this.currentScanResult });
            this.showError(`Report saved to ${path}`);
        } catch (error) {
            this.showError('Failed to save report: ' + error);
        }
    }

    // On small screens (e.g. 1366x768 laptops) the configured 700x900 window
    // would overflow; clamp it to the monitor and re-center. No-op on big screens.
    async fitWindowToScreen() {
        try {
            if (!window.__TAURI_INTERNALS__) return;
            const win = getCurrentWindow();
            const mon = await currentMonitor();
            if (!mon) return;
            const size = mon.size; // logical px
            const maxW = size.width - 24;
            const maxH = size.height - 80; // taskbar + title bar headroom
            const cur = await win.innerSize();
            if (cur.height > maxH || cur.width > maxW) {
                await win.setSize(new LogicalSize(
                    Math.max(620, Math.min(cur.width, maxW)),
                    Math.max(560, Math.min(cur.height, maxH)),
                ));
                await win.center();
            }
        } catch (e) {
            console.warn('Window auto-fit skipped:', e);
        }
    }

    async checkForUpdatesOnStartup() {
        try {
            const config = await invoke('get_config');
            if (config.updater.auto_check_on_startup) {
                setTimeout(() => this.checkUpdates(false), 3000);
            }
        } catch (e) {
            console.error('Startup update check failed:', e);
        }
    }

    async applyFix(btn) {
        const id = btn.dataset.fixId;
        const info = this.fixableFixes.get(id);
        const outBox = btn.parentElement.querySelector('.fix-output');
        const riskNote = info?.risk === 'medium'
            ? '\n\nNote: medium-risk change — this may alter how your system behaves.'
            : '';
        if (!confirm(`Apply automatic fix?\n\n${info?.description || id}${riskNote}\n\nA Windows (UAC) prompt may appear — approve it to apply the fix.`)) return;

        const original = btn.textContent;
        btn.disabled = true;
        btn.textContent = '⏳ Applying…';
        outBox.style.display = 'block';
        outBox.className = 'fix-output';
        outBox.textContent = '';

        const scanMeta = this.currentScanResult || {};
        try {
            const outcome = await invoke('fix_apply', { id });
            outBox.textContent = outcome.output;
            outBox.className = `fix-output ${outcome.success ? 'ok' : 'fail'}`;
            this.showError(outcome.success
                ? `✅ Fix applied for "${info?.description || id}" — rescan to verify`
                : `❌ Fix did not complete for "${info?.description || id}" — see details`);
            this.logFixOutcome(id, info, outcome.success, outcome.output, scanMeta);
        } catch (e) {
            outBox.textContent = String(e);
            outBox.className = 'fix-output fail';
            this.showError(`❌ ${e}`);
            this.logFixOutcome(id, info, false, String(e), scanMeta);
        } finally {
            btn.disabled = false;
            btn.textContent = original;
        }
    }

    // Record a fix outcome for admin/user monitoring. Best-effort: failures
    // here never block or confuse the fix flow.
    async logFixOutcome(id, info, success, output, scanMeta) {
        try {
            await saveFixHistory({
                fixId: id,
                risk: info?.risk,
                success,
                computerName: scanMeta.computer_name,
                toolVersion: scanMeta.tool_version,
                output,
            });
        } catch (e) {
            console.warn('Could not log fix outcome:', e?.message || e);
            this.showError(`⚠️ Fix was applied but couldn't be recorded in your history (${e?.message || 'sign in required'})`);
        }
    }

    // "My Fixes" modal: the signed-in user's fix history from Supabase
    async showMyFixes() {
        this.showModal('fixesModal');
        const container = document.getElementById('fixesList');
        container.innerHTML = '<div class="empty-state">Loading…</div>';
        try {
            const fixes = await getMyFixes();
            if (!fixes.length) {
                container.innerHTML = '<div class="empty-state">No fixes applied yet</div>';
                return;
            }
            const ok = fixes.filter(f => f.success).length;
            container.innerHTML = `
                <div class="fixes-summary">
                    ${fixes.length} fix${fixes.length > 1 ? 'es' : ''} applied —
                    <strong>${ok}</strong> succeeded, <strong>${fixes.length - ok}</strong> failed
                </div>
                ${fixes.map(f => {
                    const info = this.fixableFixes.get(f.fix_id);
                    const desc = info?.description || f.fix_id;
                    return `
                    <div class="fix-history-item ${f.success ? 'ok' : 'fail'}">
                        <div class="fix-history-head" role="button" tabindex="0" title="Click to ${f.output ? 'view details' : 'view details'}">
                            <span class="fix-history-chevron">▸</span>
                            <span class="fix-history-title">${f.success ? '✅' : '❌'} ${desc}</span>
                            <span class="fix-history-date">${formatDate(f.created_at)}</span>
                            <span class="fix-risk ${f.risk || 'low'}">${f.risk || 'low'} risk</span>
                        </div>
                        <div class="fix-history-body" style="display: none;">
                            <div class="fix-history-meta">${f.computer_name || 'Unknown PC'} · v${f.tool_version || '?'}</div>
                            ${f.output ? `<pre class="fix-output ${f.success ? 'ok' : 'fail'}">${escapeHtml(f.output)}</pre>` : '<div class="fix-history-meta">No script output recorded</div>'}
                        </div>
                    </div>`;
                }).join('')}
            `;
            // Collapsible entries: click/Enter on the header toggles the details
            container.querySelectorAll('.fix-history-head').forEach(head => {
                const toggle = () => {
                    const item = head.parentElement;
                    const body = item.querySelector('.fix-history-body');
                    const chevron = head.querySelector('.fix-history-chevron');
                    const open = body.style.display !== 'none';
                    body.style.display = open ? 'none' : 'block';
                    chevron.textContent = open ? '▸' : '▾';
                    head.classList.toggle('expanded', !open);
                };
                head.addEventListener('click', toggle);
                head.addEventListener('keydown', e => {
                    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); }
                });
            });
        } catch (e) {
            container.innerHTML = `<div class="empty-state">Failed to load fix history: ${e.message || e}</div>`;
        }
    }

    showError(message) {
        const toast = document.createElement('div');
        toast.style.cssText = `
            position: fixed; bottom: 20px; right: 20px; z-index: 1000;
            background: #1e293b; color: white; padding: 12px 20px;
            border-radius: 8px; box-shadow: 0 10px 25px rgba(0,0,0,0.2);
            max-width: 350px; animation: slideIn 300ms ease;
        `;
        toast.textContent = message;
        document.body.appendChild(toast);

        setTimeout(() => {
            toast.style.animation = 'slideOut 300ms ease';
            setTimeout(() => toast.remove(), 300);
        }, 5000);
    }
}

const style = document.createElement('style');
style.textContent = `
@keyframes slideIn { from { opacity: 0; transform: translateX(100px); } to { opacity: 1; transform: translateX(0); } }
@keyframes slideOut { from { opacity: 1; transform: translateX(0); } to { opacity: 0; transform: translateX(100px); } }
@keyframes fadeIn { from { opacity: 0; } to { opacity: 1; } }
.fix-btn { background: #2563eb; color: #fff; border: none; border-radius: 6px; padding: 6px 14px; font-size: 13px; font-weight: 600; cursor: pointer; margin-right: 8px; }
.fix-btn:hover:not(:disabled) { background: #1d4ed8; }
.fix-btn:disabled { background: #94a3b8; cursor: wait; }
.fix-risk { font-size: 11px; padding: 2px 8px; border-radius: 10px; background: #e2e8f0; color: #475569; }
.fix-risk.medium { background: #fef3c7; color: #92400e; }
.fix-output { margin-top: 8px; padding: 8px 10px; border-radius: 6px; background: #f1f5f9; color: #334155; font-size: 12px; white-space: pre-wrap; max-height: 200px; overflow-y: auto; }
.fix-output.ok { background: #ecfdf5; color: #065f46; }
.fix-output.fail { background: #fef2f2; color: #991b1b; }
.fixes-summary { padding: 10px 4px 14px; font-size: 13px; color: #475569; }
.fix-history-item { border: 1px solid #e2e8f0; border-radius: 8px; margin-bottom: 8px; overflow: hidden; }
.fix-history-item.ok { border-left: 3px solid #10b981; }
.fix-history-item.fail { border-left: 3px solid #ef4444; }
.fix-history-head { display: flex; align-items: center; gap: 8px; font-size: 13px; font-weight: 600; color: #1e293b; padding: 10px 12px; cursor: pointer; user-select: none; }
.fix-history-head:hover { background: #f8fafc; }
.fix-history-chevron { color: #94a3b8; font-size: 11px; width: 10px; }
.fix-history-title { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.fix-history-date { font-size: 11px; font-weight: 400; color: #64748b; white-space: nowrap; }
.fix-history-body { padding: 0 12px 10px 30px; }
.fix-history-meta { font-size: 11px; color: #64748b; margin-bottom: 6px; }
.fix-history-item .fix-output { margin-top: 0; }
`;
document.head.appendChild(style);

// Initialize app when DOM is ready
document.addEventListener('DOMContentLoaded', () => {
    window.app = new SecurityScannerApp();
});
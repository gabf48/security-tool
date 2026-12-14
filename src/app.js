// Security Scanner Frontend Application
import { invoke } from '@tauri-apps/api/core';
import { listen, emit } from '@tauri-apps/api/event';

class SecurityScannerApp {
    constructor() {
        this.scanInProgress = false;
        this.currentScanResult = null;
        this.logFile = null;
        this.init();
    }

    async init() {
        this.log('init() started');
        await this.loadVersion();
        this.log('loadVersion done');
        await this.loadConfig();
        this.log('loadConfig done');
        this.setScanButtonState(true); // Enable scan button after config loads
        this.log('setScanButtonState(true) called');
        await this.loadLastScan();
        this.bindEvents();
        this.checkForUpdatesOnStartup();
        this.log('init() complete');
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

    async loadConfig() {
        try {
            const config = await invoke('get_config');
            this.applyConfigToUI(config);
        } catch (e) {
            console.error('Failed to load config:', e);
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

        // Email config
        document.getElementById('chkEmailEnabled').checked = config.email.enabled;
        document.getElementById('txtSmtpServer').value = config.email.smtp_server;
        document.getElementById('txtSmtpPort').value = config.email.smtp_port;
        document.getElementById('txtEmailUser').value = config.email.username;
        document.getElementById('txtEmailPass').value = config.email.password;
        document.getElementById('txtEmailFrom').value = config.email.from;
        document.getElementById('txtEmailTo').value = config.email.to.join(', ');
        document.getElementById('chkEmailTls').checked = config.email.use_tls;

        // Updater config
        document.getElementById('txtGithubRepo').value = config.updater.github_repo;
        document.getElementById('txtUpdateInterval').value = config.updater.check_interval_hours;
        document.getElementById('chkAutoDownload').checked = config.updater.auto_download;
        document.getElementById('chkAutoCheckStartup').checked = config.updater.auto_check_on_startup;
    }

    async loadLastScan() {
        try {
            const history = await invoke('get_scan_history');
            if (history.length > 0) {
                const last = history[0];
                document.getElementById('lastScan').style.display = 'flex';
                document.getElementById('lastScanTime').textContent = last.timestamp;
                this.renderHistory(history);
            }
        } catch (e) {
            console.error('Failed to load history:', e);
        }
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

        // History button
        document.getElementById('historyBtn').addEventListener('click', () => this.showModal('historyModal'));

        // Settings button
        document.getElementById('settingsBtn').addEventListener('click', () => this.showModal('settingsModal'));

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

        // Test email
        document.getElementById('testEmailBtn').addEventListener('click', () => this.testEmail());

        // Check update now
        document.getElementById('checkUpdateNowBtn').addEventListener('click', () => this.checkUpdates(true));

        // Update modal
        document.getElementById('updateNow').addEventListener('click', () => this.installUpdate());
        document.getElementById('updateLater').addEventListener('click', () => this.hideModal('updateModal'));
        document.getElementById('updateClose').addEventListener('click', () => this.hideModal('updateModal'));

        // Report actions
        document.getElementById('viewReportBtn').addEventListener('click', () => this.viewReport());
        document.getElementById('emailReportBtn').addEventListener('click', () => this.emailReport());
        document.getElementById('saveReportBtn').addEventListener('click', () => this.saveReport());
        document.getElementById('reportClose').addEventListener('click', () => this.hideModal('reportModal'));

        // Keyboard shortcuts
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') this.hideAllModals();
            if (e.key === 'F5' && !this.scanInProgress) this.startScan();
        });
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

    setScanButtonState(enabled, text = 'Start Scan') {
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
        this.setScanButtonState(false, 'Scanning...');
        this.updateStatusIndicator('scanning', 'Scanning...');

        // Show progress section
        document.getElementById('progressSection').style.display = 'block';
        document.getElementById('resultsSummary').style.display = 'none';
        document.getElementById('progressFill').style.width = '0%';
        document.getElementById('progressText').textContent = 'Initializing scan...';
        document.getElementById('progressDetails').textContent = '';

        // Simulate progress updates (since we can't get real-time progress from Rust easily)
        const progressSteps = [
            { pct: 10, text: 'Checking Windows Updates...' },
            { pct: 20, text: 'Checking BitLocker...' },
            { pct: 30, text: 'Checking Windows Defender...' },
            { pct: 40, text: 'Checking Firewall...' },
            { pct: 50, text: 'Checking UAC...' },
            { pct: 60, text: 'Checking SMBv1...' },
            { pct: 70, text: 'Checking Services...' },
            { pct: 80, text: 'Checking Audit Policy...' },
            { pct: 90, text: 'Checking Password Policy...' },
            { pct: 95, text: 'Checking Registry Hardening...' },
            { pct: 100, text: 'Finalizing results...' },
        ];

        let stepIndex = 0;
        const progressInterval = setInterval(() => {
            if (stepIndex < progressSteps.length) {
                const step = progressSteps[stepIndex];
                document.getElementById('progressFill').style.width = `${step.pct}%`;
                document.getElementById('progressText').textContent = step.text;
                stepIndex++;
            } else {
                clearInterval(progressInterval);
            }
        }, 300);

        try {
            const result = await invoke('start_scan');
            this.currentScanResult = result;

            clearInterval(progressInterval);
            document.getElementById('progressFill').style.width = '100%';
            document.getElementById('progressText').textContent = 'Scan complete!';

            setTimeout(() => {
                document.getElementById('progressSection').style.display = 'none';
                this.displayResults(result);
                this.updateStatusPanel(result);
                this.loadLastScan();
            }, 500);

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
            clearInterval(progressInterval);
            document.getElementById('progressSection').style.display = 'none';
            this.updateStatusIndicator('error', 'Scan Failed');
            this.showError('Scan failed: ' + error);
        } finally {
            this.scanInProgress = false;
            this.setScanButtonState(true, 'Start Scan');
        }
    }

    displayResults(result) {
        const container = document.getElementById('summaryCards');
        container.innerHTML = `
            <div class="summary-card total"><span class="summary-value">${result.summary.total}</span><span class="summary-label">Total</span></div>
            <div class="summary-card passed"><span class="summary-value">${result.summary.passed}</span><span class="summary-label">Passed</span></div>
            <div class="summary-card failed"><span class="summary-value">${result.summary.failed}</span><span class="summary-label">Failed</span></div>
            <div class="summary-card warning"><span class="summary-value">${result.summary.warnings}</span><span class="summary-label">Warnings</span></div>
            <div class="summary-card critical"><span class="summary-value">${result.summary.critical}</span><span class="summary-label">Critical</span></div>
            <div class="summary-card high"><span class="summary-value">${result.summary.high}</span><span class="summary-label">High</span></div>
            <div class="summary-card medium"><span class="summary-value">${result.summary.medium}</span><span class="summary-label">Medium</span></div>
            <div class="summary-card low"><span class="summary-value">${result.summary.low}</span><span class="summary-label">Low</span></div>
        `;

        document.getElementById('resultsSummary').style.display = 'block';
    }

    updateStatusPanel(result) {
        const grid = document.getElementById('statusGrid');
        grid.innerHTML = '';

        // Group by status
        const groups = {
            failed: result.checks.filter(c => c.status === 'failed'),
            warning: result.checks.filter(c => c.status === 'warning'),
            passed: result.checks.filter(c => c.status === 'passed'),
            error: result.checks.filter(c => c.status === 'error'),
            skipped: result.checks.filter(c => c.status === 'skipped'),
        };

        // Show summary items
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
            div.innerHTML = `
                <div class="status-item-label">${item.label}</div>
                <div class="status-item-value ${item.class}">${item.value}</div>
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

        container.innerHTML = history.map(item => `
            <div class="history-item">
                <div class="history-item-header">
                    <span class="history-item-date">${item.timestamp}</span>
                    <span class="history-item-duration">${item.duration_ms}ms</span>
                </div>
                <div class="history-item-summary">
                    <span class="history-summary-item passed">✅ ${item.summary.passed}</span>
                    <span class="history-summary-item failed">❌ ${item.summary.failed}</span>
                    <span class="history-summary-item warning">⚠️ ${item.summary.warnings}</span>
                </div>
            </div>
        `).join('');
    }

    async checkUpdates(showModalIfNone = false) {
        try {
            const update = await invoke('check_updates');
            if (update) {
                document.getElementById('newVer').textContent = update.version;
                document.getElementById('updateNotes').textContent = update.notes || 'No release notes available.';
                this.showModal('updateModal');
            } else if (showModalIfNone) {
                this.showError('You are on the latest version.');
            }
        } catch (error) {
            console.error('Update check failed:', error);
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
            this.setScanButtonState(true, 'Start Scan');
            this.updateStatusIndicator('ready', 'Ready');
        }
    }

    async saveSettings() {
        const config = {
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

        // Create a dummy scan result for test email
        const testResult = {
            timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
            computer_name: 'Test Computer',
            user_name: 'Test User',
            tool_version: '1.0.0',
            duration_ms: 1000,
            checks: [
                { id: 'test', name: 'Test Check', description: 'Test', severity: 'info', status: 'passed', details: 'This is a test email from Security Scanner', remediation: null }
            ],
            summary: { total: 1, passed: 1, failed: 0, warnings: 0, critical: 0, high: 0, medium: 0, low: 0 }
        };

        try {
            // We need to invoke a test email function - for now just show success
            // In production, you'd add a test_email command to the backend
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

        // Generate HTML report in iframe
        // const { generate_report } = await import('./reporter/template.js');
        // Since we can't import, we'll create a simple report view
        const html = this.generateReportHTML(this.currentScanResult);
        const iframe = document.getElementById('reportFrame');
        iframe.srcdoc = html;
        this.showModal('reportModal');
    }

    generateReportHTML(scan) {
        // Simplified version - in production use the Rust template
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
            // This would call a backend function to send email
            // For now, show that it would be sent
            this.showError('Email report feature requires backend implementation. Report would be sent to configured recipients.');
        } catch (error) {
            this.showError('Failed to send email: ' + error);
        }
    }

    async saveReport() {
        if (!this.currentScanResult) return;

        try {
            // This would call a backend function to save report
            this.showError('Save report feature requires backend implementation. Report would be saved to disk.');
        } catch (error) {
            this.showError('Failed to save report: ' + error);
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

    showError(message) {
        // Simple toast notification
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

// Add toast animations
const style = document.createElement('style');
style.textContent = `
@keyframes slideIn { from { opacity: 0; transform: translateX(100px); } to { opacity: 1; transform: translateX(0); } }
@keyframes slideOut { from { opacity: 1; transform: translateX(0); } to { opacity: 0; transform: translateX(100px); } }
`;
document.head.appendChild(style);

// Initialize app when DOM is ready
document.addEventListener('DOMContentLoaded', () => {
    window.app = new SecurityScannerApp();
});
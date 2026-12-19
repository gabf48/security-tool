# SmartScan - Implementation Plan

## Architecture Overview

**Tech Stack**: Tauri v2 (Rust backend + Vanilla JS/HTML/CSS frontend)
- Single `SmartScan_<version>_x64-setup.exe` ~5-10MB
- Native Windows performance
- Built-in auto-updater (tauri-updater)
- WebView2 rendering (Windows 10+)

## Project Structure

```
security-tool/
├── src-tauri/                    # Rust backend
│   ├── src/
│   │   ├── main.rs              # Entry point
│   │   ├── scanner/             # Vulnerability scanning modules
│   │   │   ├── mod.rs
│   │   │   ├── windows_updates.rs
│   │   │   ├── firewall.rs
│   │   │   ├── services.rs
│   │   │   ├── registry.rs
│   │   │   ├── smb.rs
│   │   │   ├── bitlocker.rs
│   │   │   ├── defender.rs
│   │   │   ├── uac.rs
│   │   │   ├── audit.rs
│   │   │   └── passwords.rs
│   │   ├── reporter/            # Email reporting
│   │   │   ├── mod.rs
│   │   │   ├── email.rs
│   │   │   └── template.rs
│   │   ├── updater/             # Auto-update logic
│   │   │   ├── mod.rs
│   │   │   └── github.rs
│   │   ├── config.rs            # Configuration
│   │   └── error.rs             # Error types
│   ├── Cargo.toml
│   ├── tauri.conf.json
│   └── build.rs
├── src/                         # Frontend
│   ├── index.html
│   ├── style.css
│   ├── app.js
│   └── components/
│       ├── scan-button.js
│       ├── update-button.js
│       ├── status-panel.js
│       └── results-modal.js
├── dist/                        # Built frontend (generated)
├── .github/
│   └── workflows/
│       └── release.yml          # CI/CD for releases
├── package.json
└── README.md
```

## Vulnerability Checks (Priority Order)

| # | Check | Description | Severity |
|---|-------|-------------|----------|
| 1 | Windows Updates | Missing critical/security updates | Critical |
| 2 | BitLocker | Drive encryption status | High |
| 3 | Windows Defender | Real-time protection, cloud-delivered protection | High |
| 4 | Firewall | Domain/Private/Public profiles enabled | High |
| 5 | UAC | User Account Control level | Medium |
| 6 | SMBv1 | Legacy protocol disabled | High |
| 7 | Dangerous Services | Unneeded services running (Remote Registry, etc.) | Medium |
| 8 | Audit Policy | Security auditing configured | Medium |
| 9 | Password Policy | Complexity, length, lockout | Medium |
| 10 | Registry Hardening | AutoRun, LLMNR, WPAD, etc. | Low-Medium |

## Email Report Format

```
Subject: [Security Scan] COMPUTER-NAME - 3 Issues Found - 2026-12-12

Body:
┌─────────────────────────────────────────────────────────────┐
│  SECURITY SCAN REPORT                                        │
│  ──────────────────────────────────────────────────────────  │
│  Computer:    DESKTOP-ABC123                                 │
│  User:        john.doe                                       │
│  Scan Date:   2026-12-12 14:32:15                            │
│  Tool Version: 1.2.0                                         │
│  Scan Duration: 4.2s                                         │
├─────────────────────────────────────────────────────────────┤
│  SUMMARY: 3 Issues Found (1 Critical, 1 High, 1 Medium)     │
├─────────────────────────────────────────────────────────────┤
│  ❌ CRITICAL: Windows Updates - 3 critical updates missing  │
│     KB5034441, KB5034442, KB5034443                         │
│                                                             │
│  ❌ HIGH: BitLocker - C: drive not encrypted                │
│     Enable via: Settings > Privacy & Security > BitLocker   │
│                                                             │
│  ⚠️  MEDIUM: SMBv1 - Legacy protocol enabled                │
│     Run: Disable-WindowsOptionalFeature -Online             │
│     -FeatureName SMB1Protocol                               │
├─────────────────────────────────────────────────────────────┤
│  ✅ PASSED: Firewall, Defender, UAC, Audit Policy,          │
│     Password Policy, Registry Hardening                     │
└─────────────────────────────────────────────────────────────┘
```

## Auto-Update Mechanism

1. **GitHub Releases** as distribution platform
2. **tauri-updater** with custom GitHub endpoint
3. **Version check** on startup + manual "Check Updates" button
4. **Silent download** in background, prompt to install on next launch
5. **Signed binaries** (code signing cert required for production)

## Configuration (config.toml)

```toml
[email]
smtp_server = "smtp.gmail.com"
smtp_port = 587
username = "security-reports@yourdomain.com"
password = "app-password"
from = "SmartScan <security-reports@yourdomain.com>"
to = "admin@yourdomain.com"

[scan]
check_windows_updates = true
check_bitlocker = true
check_defender = true
check_firewall = true
check_uac = true
check_smbv1 = true
check_services = true
check_audit = true
check_passwords = true
check_registry = true

[updater]
github_repo = "gabf48/security-tool"
check_interval_hours = 24
auto_download = true
```

## Development Phases

### Phase 1: Core Infrastructure (Week 1)
- [ ] Tauri project setup
- [ ] Rust scanner framework
- [ ] Basic UI with scan button
- [ ] Configuration system

### Phase 2: Vulnerability Scanners (Week 2)
- [ ] Windows Updates checker (WMI/PowerShell)
- [ ] BitLocker status (manage-bde / WMI)
- [ ] Windows Defender (WMI/Defender API)
- [ ] Firewall (netsh/COM)
- [ ] UAC (Registry)
- [ ] SMBv1 (PowerShell/DISM)
- [ ] Services (WMI)
- [ ] Audit Policy (auditpol)
- [ ] Password Policy (net accounts/secedit)
- [ ] Registry Hardening (Registry)

### Phase 3: Reporting & Email (Week 3)
- [ ] HTML/Text report generation
- [ ] SMTP email sender (lettre crate)
- [ ] Template system
- [ ] Attachment support (JSON/CSV)

### Phase 4: Auto-Updater (Week 3-4)
- [ ] GitHub Releases integration
- [ ] Version checking
- [ ] Download + verify signature
- [ ] Install on restart
- [ ] UI notifications

### Phase 5: Polish & Distribution (Week 4)
- [ ] Code signing setup
- [ ] CI/CD pipeline (GitHub Actions)
- [ ] Installer (MSI/NSIS)
- [ ] Documentation
- [ ] Testing on clean VMs

## Security Considerations

- **No admin required** for basic scans (read-only)
- **Admin optional** for deeper checks (BitLocker, Services)
- **Signed binaries** mandatory for production
- **Config encryption** for SMTP credentials
- **Local-only execution** - no telemetry
- **Transparent scanning** - user sees what's checked

## Distribution

```
GitHub Releases
├── SmartScan_<version>_x64.msi (signed)
├── SmartScan_<version>_x64.msi.sig
├── SmartScan_<version>_x64-setup.exe (signed)
└── SHA256SUMS
```

Clients download `SmartScan_<version>_x64-setup.exe`, run it, click "Start Scan", receive email report.
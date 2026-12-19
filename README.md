# SmartScan - Windows Vulnerability Scanner

A native Windows security tool that scans for common vulnerabilities and sends email reports. Built with Tauri (Rust + Web frontend) for a small, fast, single-executable distribution.

## Features

### 🔍 Vulnerability Checks
- **Windows Updates** - Missing critical/important security updates
- **BitLocker** - Drive encryption status
- **Windows Defender** - Real-time protection, cloud protection, behavior monitoring
- **Windows Firewall** - All profiles (Domain/Private/Public) enabled
- **User Account Control (UAC)** - Secure configuration
- **SMBv1** - Legacy protocol disabled
- **Unnecessary Services** - Remote Registry, SSDP, UPnP, etc.
- **Audit Policy** - Security event logging configured
- **Password Policy** - Complexity, history, lockout settings
- **Registry Hardening** - AutoRun, LLMNR, WPAD, SMB signing, WDigest, LSASS protection

### 📧 Email Reports
- HTML and plain-text formatted reports
- Configurable SMTP settings (Gmail, Outlook, custom)
- Summary with severity counts
- Detailed findings with remediation steps

### 🔄 Auto-Updater
- Checks GitHub Releases for updates
- Silent background download
- One-click install on restart
- Version notifications

### 🎯 Single Executable
- ~5-10 MB portable `.exe`
- No installation required (also offers MSI installer)
- Runs on Windows 10/11 (x64)

## Quick Start

### For End Users
1. Download latest `SmartScan_<version>_x64-setup.exe` from [Releases](https://github.com/gabf48/security-tool/releases)
2. Run the installer (no admin required for basic scans)
3. Click **"Start Scan"**
4. Review results or wait for email report

### For Administrators
1. Configure email in **Settings → Email Config**
2. Enable "Email Reports" and enter SMTP credentials
3. Distribute the installer to clients
4. Receive centralized reports

## Building from Source

### Prerequisites
- **Rust** (stable): `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
- **Node.js** 18+: `winget install OpenJS.NodeJS`
- **Tauri CLI**: `cargo install tauri-cli`
- **Visual Studio 2022** with C++ workload (for MSVC toolchain)

### Build Commands
```bash
# Clone and enter directory
git clone https://github.com/gabf48/security-tool.git
cd security-tool
```

# Install frontend dependencies
npm install

# Development mode (hot reload)
npm run dev

# Production build (creates MSI + EXE in src-tauri/target/release/bundle/)
npm run build
```

### Output Files
```
src-tauri/target/release/bundle/
├── msi/
│   └── SmartScan_<version>_x64.msi         # Windows Installer
├── nsis/
│   └── SmartScan_<version>_x64-setup.exe   # Portable EXE
```

## Configuration

### Config File Location
```
%APPDATA%\SmartScan\config.toml
```

### Example config.toml
```toml
[email]
enabled = true
smtp_server = "smtp.gmail.com"
smtp_port = 587
username = "security@yourdomain.com"
password = "app-specific-password"
from = "SmartScan <security@yourdomain.com>"
to = ["admin@yourdomain.com", "security-team@yourdomain.com"]
use_tls = true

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
auto_check_on_startup = true
```

## Email Setup

### Gmail
1. Enable 2FA on Google Account
2. Generate App Password: Google Account → Security → App Passwords
3. Use App Password in config (not your regular password)

### Outlook/Office 365
- SMTP: `smtp.office365.com`
- Port: `587`
- TLS: `true`

### Custom SMTP
- Use your organization's SMTP relay
- Ensure port 587 (TLS) or 465 (SSL) is open

## Distribution

### GitHub Releases (Recommended)
1. Push a version tag: `git tag v1.0.0 && git push origin v1.0.0`
2. GitHub Actions builds and creates release automatically
3. Share release URL with clients

### Manual Distribution
```bash
# Build locally
npm run build

# Files to distribute:
# - src-tauri/target/release/bundle/msi/SmartScan_*_x64.msi (installer)
# - src-tauri/target/release/bundle/nsis/SmartScan_*_x64-setup.exe (portable)
```

### Code Signing (Production)
For production distribution, sign binaries to avoid SmartScreen warnings:

```bash
# Using signtool (Windows SDK)
signtool sign /f cert.pfx /p "password" /tr http://timestamp.digicert.com /td sha256 /fd sha256 SmartScan_*.exe
```

Add certificate to GitHub Secrets for automated signing in CI/CD.

## Updater Setup

1. Create GitHub repository
2. Add `TAURI_PRIVATE_KEY` and `TAURI_KEY_PASSWORD` to GitHub Secrets:
   ```bash
   # Generate keys
   cargo install tauri-cli
   tauri signer generate -w ~/.tauri/key
   ```
3. Update `tauri.conf.json` with your GitHub repo (already set to gabf48/security-tool):
   ```json
   "updater": {
     "endpoints": ["https://github.com/gabf48/security-tool/releases/latest/download/{{target}}.json"]
   }
   ```
4. Public key goes in `tauri.conf.json` under `updater.pubkey`

## Architecture

```
┌─────────────────────────────────────┐
│         Tauri Application           │
├─────────────────────────────────────┤
│  Frontend (WebView2)                │
│  ├── HTML/CSS/JS UI                 │
│  ├── Scan Progress & Results        │
│  ├── Settings Management            │
│  └── Update Notifications           │
├─────────────────────────────────────┤
│  Backend (Rust)                     │
│  ├── Scanner Modules                │
│  │   ├── windows_updates (WMI/PS)   │
│  │   ├── bitlocker (manage-bde/PS)  │
│  │   ├── defender (WMI/PS)          │
│  │   ├── firewall (NetFirewall/PS)  │
│  │   ├── uac (Registry)             │
│  │   ├── smb (PS/DISM)              │
│  │   ├── services (WMI/PS)          │
│  │   ├── audit (auditpol/PS)        │
│  │   ├── passwords (net accounts)   │
│  │   └── registry (Registry)        │
│  ├── Reporter                       │
│  │   ├── Email (lettre/SMTP)        │
│  │   └── Templates (HTML/Text)      │
│  ├── Updater (tauri-updater)        │
│  └── Config (TOML)                  │
└─────────────────────────────────────┘
```

## Security Considerations

- **No Admin Required** for basic scans (read-only queries)
- **Admin Optional** for deeper checks (BitLocker, Services, Audit)
- **Signed Binaries** required for production (prevents tampering)
- **Local Execution Only** - no telemetry, no cloud dependencies
- **Encrypted Config** - SMTP passwords stored locally only
- **Transparent** - user sees exactly what's being checked

## Troubleshooting

### Scan Fails / Incomplete Results
- Run as Administrator for full results
- Ensure Windows Management Instrumentation (WMI) service is running
- Check PowerShell execution policy: `Set-ExecutionPolicy RemoteSigned`

### Email Not Sending
- Verify SMTP credentials (use App Password for Gmail)
- Check firewall allows outbound port 587/465
- Test with `telnet smtp.gmail.com 587`

### Updater Not Working
- Verify `github_repo` in config matches `owner/repo` (e.g., `gabf48/security-tool`)
- Check GitHub Releases have assets named `SmartScan_*_x64.msi` or `SmartScan_*_x64-setup.exe`
- Ensure `TAURI_PRIVATE_KEY` matches the one used to sign updates

## License

MIT License - see LICENSE file for details.

## Contributing

1. Fork the repository
2. Create feature branch: `git checkout -b feature/amazing-feature`
3. Commit changes: `git commit -m 'Add amazing feature'`
4. Push to branch: `git push origin feature/amazing-feature`
5. Open a Pull Request

## Support

- **Issues**: [GitHub Issues](https://github.com/gabf48/security-tool/issues)
- **Discussions**: [GitHub Discussions](https://github.com/gabf48/security-tool/discussions)
- **Security**: Email security@yourdomain.com for vulnerability reports
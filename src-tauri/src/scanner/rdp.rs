use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    let script = r#"
        try {
            $ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
            $rdp = $ts.fDenyTSConnections -eq 0

            $nla = $false
            if (Get-Command Get-WmiObject -ErrorAction SilentlyContinue) {
                $conns = Get-WmiObject Win32_TSGeneralSetting -Namespace 'root\cimv2\terminalservices' -ErrorAction SilentlyContinue
                foreach ($c in $conns) {
                    if ($c.UserAuthentication -ne $null -and $c.UserAuthentication -ne 0) { $nla = $true }
                }
            }

            @{
                RdpEnabled = [bool]$rdp
                NlaRequired = [bool]$nla
            } | ConvertTo-Json
        } catch {
            Write-Error $_.Exception.Message
        }
    "#;

    let fail = |details: String| CheckResult {
        id: "rdp".to_string(),
        name: "Remote Desktop (RDP)".to_string(),
        description: "Verify RDP exposure and Network Level Authentication".to_string(),
        severity: Severity::High,
        status: CheckStatus::Error,
        details,
        remediation: Some("Run as Administrator for accurate RDP status".to_string()),
    };

    match run_powershell(script).await {
        Ok(output) => {
            if output.contains("Write-Error") || output.trim().is_empty() {
                return fail("Failed to query RDP configuration".to_string());
            }

            #[derive(serde::Deserialize)]
            #[allow(dead_code, non_snake_case)]
            struct RdpInfo {
                RdpEnabled: bool,
                NlaRequired: bool,
            }

            let info: RdpInfo = match serde_json::from_str(&output) {
                Ok(i) => i,
                Err(_) => return fail(format!("Unexpected RDP output: {}", output)),
            };

            if !info.RdpEnabled {
                CheckResult {
                    id: "rdp".to_string(),
                    name: "Remote Desktop (RDP)".to_string(),
                    description: "Verify RDP exposure and Network Level Authentication".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: "RDP is disabled".to_string(),
                    remediation: None,
                }
            } else if !info.NlaRequired {
                CheckResult {
                    id: "rdp".to_string(),
                    name: "Remote Desktop (RDP)".to_string(),
                    description: "Verify RDP exposure and Network Level Authentication".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Failed,
                    details: "RDP enabled WITHOUT Network Level Authentication (NLA) — vulnerable to pre-authentication attacks".to_string(),
                    remediation: Some("Enable NLA: System Properties > Remote > uncheck 'Allow connections from computers running any version of Remote Desktop', or PowerShell (Admin): Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1".to_string()),
                }
            } else {
                CheckResult {
                    id: "rdp".to_string(),
                    name: "Remote Desktop (RDP)".to_string(),
                    description: "Verify RDP exposure and Network Level Authentication".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Warning,
                    details: "RDP is enabled (NLA required). Ensure it is only reachable from trusted networks".to_string(),
                    remediation: Some("Restrict RDP via firewall to specific IPs/networks, or disable if not needed".to_string()),
                }
            }
        }
        Err(e) => fail(format!("Scan error: {}", e)),
    }
}
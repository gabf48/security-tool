use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    let script = r#"
        try {
            # Check SMBv1 client
            $smb1Client = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue
            # Check SMBv1 server
            $smb1Server = Get-SmbServerConfiguration -ErrorAction SilentlyContinue

            @{
                SMB1ClientEnabled = if ($smb1Client) { $smb1Client.State -eq 'Enabled' } else { $false }
                SMB1ServerEnabled = if ($smb1Server) { $smb1Server.EnableSMB1Protocol -eq $true } else { $false }
                SMB2Enabled = if ($smb1Server) { $smb1Server.EnableSMB2Protocol -eq $true } else { $true }
            } | ConvertTo-Json
        } catch {
            Write-Error $_.Exception.Message
        }
    "#;

    match run_powershell(script).await {
        Ok(output) => {
            if output.contains("Write-Error") {
                return CheckResult {
                    id: "smbv1".to_string(),
                    name: "SMBv1 Protocol".to_string(),
                    description: "Verify legacy SMBv1 protocol is disabled".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Error,
                    details: "Failed to query SMB configuration (needs Admin)".to_string(),
                    remediation: Some("Run as Administrator for accurate SMB status".to_string()),
                };
            }

            #[derive(serde::Deserialize)]
            #[allow(dead_code, non_snake_case)]
            struct SmbInfo {
                SMB1ClientEnabled: bool,
                SMB1ServerEnabled: bool,
                SMB2Enabled: bool,
            }

            let info: SmbInfo = serde_json::from_str(&output).unwrap_or(SmbInfo {
                SMB1ClientEnabled: false,
                SMB1ServerEnabled: false,
                SMB2Enabled: true,
            });

            let mut issues = Vec::new();

            if info.SMB1ClientEnabled {
                issues.push("SMBv1 Client enabled");
            }
            if info.SMB1ServerEnabled {
                issues.push("SMBv1 Server enabled");
            }
            if !info.SMB2Enabled {
                issues.push("SMBv2 disabled (should be enabled)");
            }

            if info.SMB1ClientEnabled || info.SMB1ServerEnabled {
                CheckResult {
                    id: "smbv1".to_string(),
                    name: "SMBv1 Protocol".to_string(),
                    description: "Verify legacy SMBv1 protocol is disabled".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Failed,
                    details: issues.join("; "),
                    remediation: Some("Disable SMBv1: PowerShell (Admin) > Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol".to_string()),
                }
            } else if !issues.is_empty() {
                CheckResult {
                    id: "smbv1".to_string(),
                    name: "SMBv1 Protocol".to_string(),
                    description: "Verify legacy SMBv1 protocol is disabled".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Warning,
                    details: issues.join("; "),
                    remediation: Some("Enable SMBv2: Set-SmbServerConfiguration -EnableSMB2Protocol $true".to_string()),
                }
            } else {
                CheckResult {
                    id: "smbv1".to_string(),
                    name: "SMBv1 Protocol".to_string(),
                    description: "Verify legacy SMBv1 protocol is disabled".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: "SMBv1 disabled, SMBv2+ enabled".to_string(),
                    remediation: None,
                }
            }
        }
        Err(e) => CheckResult {
            id: "smbv1".to_string(),
            name: "SMBv1 Protocol".to_string(),
            description: "Verify legacy SMBv1 protocol is disabled".to_string(),
            severity: Severity::High,
            status: CheckStatus::Error,
            details: format!("Scan error: {}", e),
            remediation: Some("Run as Administrator for accurate SMB status".to_string()),
        },
    }
}
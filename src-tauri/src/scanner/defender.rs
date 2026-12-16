use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    let script = r#"
        try {
            $prefs = Get-MpPreference
            $status = Get-MpComputerStatus

            @{
                RealTimeProtection = $prefs.DisableRealtimeMonitoring -eq $false
                CloudProtection = $prefs.DisableBlockAtFirstSeen -eq $false
                BehaviorMonitor = $prefs.DisableBehaviorMonitoring -eq $false
                IntrusionPrevention = $prefs.DisableIntrusionPreventionSystem -eq $false
                IOAVProtection = $prefs.DisableIOAVProtection -eq $false
                ScriptScanning = $prefs.DisableScriptScanning -eq $false
                EmailScanning = $prefs.DisableEmailScanning -eq $false
                ArchiveScanning = $prefs.DisableArchiveScanning -eq $false
                RemovableDriveScanning = $prefs.DisableRemovableDriveScanning -eq $false
                LastQuickScan = $status.QuickScanStartTime
                LastFullScan = $status.FullScanStartTime
                AntivirusEnabled = $status.AntivirusEnabled
                AntispywareEnabled = $status.AntispywareEnabled
                RealTimeProtectionEnabled = $status.RealTimeProtectionEnabled
            } | ConvertTo-Json
        } catch {
            Write-Error $_.Exception.Message
        }
    "#;

    match run_powershell(script).await {
        Ok(output) => {
            if output.contains("Write-Error") {
                return CheckResult {
                    id: "defender".to_string(),
                    name: "Windows Defender".to_string(),
                    description: "Verify Windows Defender is active and properly configured".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Error,
                    details: "Failed to query Defender status (may need Admin)".to_string(),
                    remediation: Some("Run as Administrator or check if Defender is installed".to_string()),
                };
            }

            #[derive(serde::Deserialize)]
            #[allow(dead_code, non_snake_case)]
            struct DefenderInfo {
                RealTimeProtection: bool,
                CloudProtection: bool,
                BehaviorMonitor: bool,
                IntrusionPrevention: bool,
                IOAVProtection: bool,
                ScriptScanning: bool,
                EmailScanning: bool,
                ArchiveScanning: bool,
                RemovableDriveScanning: bool,
                LastQuickScan: Option<String>,
                LastFullScan: Option<String>,
                AntivirusEnabled: bool,
                AntispywareEnabled: bool,
                RealTimeProtectionEnabled: bool,
            }

            let info: DefenderInfo = serde_json::from_str(&output).unwrap_or(DefenderInfo {
                RealTimeProtection: false,
                CloudProtection: false,
                BehaviorMonitor: false,
                IntrusionPrevention: false,
                IOAVProtection: false,
                ScriptScanning: false,
                EmailScanning: false,
                ArchiveScanning: false,
                RemovableDriveScanning: false,
                LastQuickScan: None,
                LastFullScan: None,
                AntivirusEnabled: false,
                AntispywareEnabled: false,
                RealTimeProtectionEnabled: false,
            });

            let mut issues = Vec::new();

            if !info.RealTimeProtectionEnabled || !info.RealTimeProtection {
                issues.push("Real-time protection disabled");
            }
            if !info.CloudProtection {
                issues.push("Cloud-delivered protection disabled");
            }
            if !info.BehaviorMonitor {
                issues.push("Behavior monitoring disabled");
            }
            if !info.IntrusionPrevention {
                issues.push("Network intrusion prevention disabled");
            }
            if !info.ScriptScanning {
                issues.push("Script scanning disabled");
            }

            if !info.AntivirusEnabled || !info.AntispywareEnabled {
                issues.push("Antivirus/Antispyware not enabled");
            }

            if issues.is_empty() {
                CheckResult {
                    id: "defender".to_string(),
                    name: "Windows Defender".to_string(),
                    description: "Verify Windows Defender is active and properly configured".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: "All Defender protections enabled".to_string(),
                    remediation: None,
                }
            } else if issues.iter().any(|i| i.contains("Real-time") || i.contains("Antivirus")) {
                CheckResult {
                    id: "defender".to_string(),
                    name: "Windows Defender".to_string(),
                    description: "Verify Windows Defender is active and properly configured".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Failed,
                    details: format!("Issues: {}", issues.join("; ")),
                    remediation: Some("Enable in Windows Security > Virus & threat protection > Manage settings".to_string()),
                }
            } else {
                CheckResult {
                    id: "defender".to_string(),
                    name: "Windows Defender".to_string(),
                    description: "Verify Windows Defender is active and properly configured".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Warning,
                    details: format!("Issues: {}", issues.join("; ")),
                    remediation: Some("Enable in Windows Security > Virus & threat protection > Manage settings".to_string()),
                }
            }
        }
        Err(e) => CheckResult {
            id: "defender".to_string(),
            name: "Windows Defender".to_string(),
            description: "Verify Windows Defender is active and properly configured".to_string(),
            severity: Severity::High,
            status: CheckStatus::Error,
            details: format!("Scan error: {}", e),
            remediation: Some("Run as Administrator for accurate Defender status".to_string()),
        },
    }
}
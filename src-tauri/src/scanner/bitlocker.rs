use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    let script = r#"
        if (-not (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) {
            '{"Error":"unavailable"}'
        } else {
        $volumes = Get-BitLockerVolume | Where-Object { $_.VolumeType -eq 'OperatingSystem' -or $_.VolumeType -eq 'FixedData' }
        $results = @()
        foreach ($vol in $volumes) {
            $results += @{
                Drive = $vol.MountPoint
                ProtectionStatus = $vol.ProtectionStatus
                EncryptionPercentage = $vol.EncryptionPercentage
                VolumeType = $vol.VolumeType
                KeyProtector = $vol.KeyProtector
            }
        }
        $results | ConvertTo-Json
        }
    "#;

    match run_powershell(script).await {
        Ok(output) => {
            #[derive(serde::Deserialize)]
            #[allow(dead_code, non_snake_case)]
            struct VolumeInfo {
                Drive: String,
                ProtectionStatus: String,
                EncryptionPercentage: u32,
                VolumeType: String,
                KeyProtector: Option<Vec<String>>,
            }

            // Windows Home has no BitLocker management cmdlets at all
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&output) {
                if v.get("Error").and_then(|e| e.as_str()) == Some("unavailable") {
                    return CheckResult {
                        id: "bitlocker".to_string(),
                        name: "BitLocker Drive Encryption".to_string(),
                        description: "Verify drives are encrypted with BitLocker".to_string(),
                        severity: Severity::Medium,
                        status: CheckStatus::Warning,
                        details: "BitLocker management is not available on this Windows edition (Home does not include BitLocker)".to_string(),
                        remediation: Some("Upgrade to Pro/Enterprise for BitLocker, or enable Device Encryption if supported (Settings > Privacy & Security > Device encryption)".to_string()),
                    };
                }
            }

            let volumes: Vec<VolumeInfo> = serde_json::from_str(&output).unwrap_or_default();

            if volumes.is_empty() {
                return CheckResult {
                    id: "bitlocker".to_string(),
                    name: "BitLocker Drive Encryption".to_string(),
                    description: "Verify drives are encrypted with BitLocker".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Warning,
                    details: "No fixed drives found to check".to_string(),
                    remediation: None,
                };
            }

            let unprotected: Vec<&VolumeInfo> = volumes.iter()
                .filter(|v| v.ProtectionStatus != "On" && v.ProtectionStatus != "OnWithAutoUnlock")
                .collect();

            let encrypting: Vec<&VolumeInfo> = volumes.iter()
                .filter(|v| v.EncryptionPercentage > 0 && v.EncryptionPercentage < 100)
                .collect();

            if !unprotected.is_empty() {
                let drives: Vec<String> = unprotected.iter().map(|v| v.Drive.clone()).collect();
                CheckResult {
                    id: "bitlocker".to_string(),
                    name: "BitLocker Drive Encryption".to_string(),
                    description: "Verify drives are encrypted with BitLocker".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Failed,
                    details: format!("Drives not encrypted: {}", drives.join(", ")),
                    remediation: Some("Enable BitLocker: Settings > Privacy & Security > BitLocker > Turn on BitLocker".to_string()),
                }
            } else if !encrypting.is_empty() {
                let drives: Vec<String> = encrypting.iter().map(|v| format!("{} ({}%)", v.Drive, v.EncryptionPercentage)).collect();
                CheckResult {
                    id: "bitlocker".to_string(),
                    name: "BitLocker Drive Encryption".to_string(),
                    description: "Verify drives are encrypted with BitLocker".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Warning,
                    details: format!("Drives currently encrypting: {}", drives.join(", ")),
                    remediation: Some("Wait for encryption to complete".to_string()),
                }
            } else {
                let drives: Vec<String> = volumes.iter().map(|v| format!("{} ({})", v.Drive, v.ProtectionStatus)).collect();
                CheckResult {
                    id: "bitlocker".to_string(),
                    name: "BitLocker Drive Encryption".to_string(),
                    description: "Verify drives are encrypted with BitLocker".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: format!("All drives encrypted: {}", drives.join(", ")),
                    remediation: None,
                }
            }
        }
        Err(e) => CheckResult {
            id: "bitlocker".to_string(),
            name: "BitLocker Drive Encryption".to_string(),
            description: "Verify drives are encrypted with BitLocker".to_string(),
            severity: Severity::High,
            status: CheckStatus::Error,
            details: format!("Scan error: {}", e),
            remediation: Some("Run as Administrator for accurate BitLocker status".to_string()),
        },
    }
}
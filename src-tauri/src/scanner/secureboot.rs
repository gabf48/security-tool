use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    let script = r#"
        try {
            $uefi = $env:firmware_type -eq 'UEFI'
            if (-not $uefi) {
                $uefi = (Get-ComputerInfo -Property 'CsFirmwareType' -ErrorAction SilentlyContinue).CsFirmwareType -eq 'UEFI'
            }

            $secureBoot = $false
            if ($uefi) {
                try { $secureBoot = Confirm-SecureBootUEFI -ErrorAction Stop } catch { $secureBoot = $false }
            }

            $tpm = $false
            try {
                $tpmInfo = Get-Tpm -ErrorAction Stop
                $tpm = [bool]$tpmInfo.TpmPresent
            } catch { $tpm = $false }

            @{
                UefiFirmware = [bool]$uefi
                SecureBootEnabled = [bool]$secureBoot
                TpmPresent = [bool]$tpm
            } | ConvertTo-Json
        } catch {
            Write-Error $_.Exception.Message
        }
    "#;

    let fail = |details: String| CheckResult {
        id: "secureboot".to_string(),
        name: "Secure Boot & TPM".to_string(),
        description: "Verify firmware and hardware root-of-trust protection".to_string(),
        severity: Severity::Medium,
        status: CheckStatus::Error,
        details,
        remediation: Some("Run as Administrator for accurate firmware status".to_string()),
    };

    match run_powershell(script).await {
        Ok(output) => {
            if output.contains("Write-Error") || output.trim().is_empty() {
                return fail("Failed to query firmware/TPM status".to_string());
            }

            #[derive(serde::Deserialize)]
            #[allow(dead_code, non_snake_case)]
            struct FirmwareInfo {
                UefiFirmware: bool,
                SecureBootEnabled: bool,
                TpmPresent: bool,
            }

            let info: FirmwareInfo = match serde_json::from_str(&output) {
                Ok(i) => i,
                Err(_) => return fail(format!("Unexpected firmware output: {}", output)),
            };

            let mut issues = Vec::new();
            if !info.UefiFirmware {
                issues.push("System uses legacy BIOS (no Secure Boot support)".to_string());
            } else if !info.SecureBootEnabled {
                issues.push("Secure Boot disabled".to_string());
            }
            if !info.TpmPresent {
                issues.push("No TPM detected".to_string());
            }

            if issues.is_empty() {
                CheckResult {
                    id: "secureboot".to_string(),
                    name: "Secure Boot & TPM".to_string(),
                    description: "Verify firmware and hardware root-of-trust protection".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: "Secure Boot enabled, TPM present".to_string(),
                    remediation: None,
                }
            } else if info.TpmPresent && info.UefiFirmware {
                // Only Secure Boot missing — medium
                CheckResult {
                    id: "secureboot".to_string(),
                    name: "Secure Boot & TPM".to_string(),
                    description: "Verify firmware and hardware root-of-trust protection".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Warning,
                    details: issues.join("; "),
                    remediation: Some("Enable Secure Boot in UEFI firmware settings".to_string()),
                }
            } else {
                CheckResult {
                    id: "secureboot".to_string(),
                    name: "Secure Boot & TPM".to_string(),
                    description: "Verify firmware and hardware root-of-trust protection".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Failed,
                    details: issues.join("; "),
                    remediation: Some("Enable Secure Boot and TPM (fTPM) in UEFI firmware settings; TPM is required for BitLocker and Windows 11 features".to_string()),
                }
            }
        }
        Err(e) => fail(format!("Scan error: {}", e)),
    }
}
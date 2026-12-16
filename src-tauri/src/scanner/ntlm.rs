use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    let script = r#"
        try {
            $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name LmCompatibilityLevel -ErrorAction SilentlyContinue
            # Missing value means the modern default (3 = send NTLMv2 only)
            $lmLevel = if ($null -ne $lsa.LmCompatibilityLevel) { [int]$lsa.LmCompatibilityLevel } else { 3 }

            $wd = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name UseLogonCredential -ErrorAction SilentlyContinue
            $wdigestEnabled = [bool]($wd.UseLogonCredential -eq 1)

            @{
                LmCompatibilityLevel = $lmLevel
                WdigestEnabled = $wdigestEnabled
            } | ConvertTo-Json
        } catch {
            Write-Error $_.Exception.Message
        }
    "#;

    let fail = |details: String| CheckResult {
        id: "ntlm".to_string(),
        name: "NTLM & Legacy Authentication".to_string(),
        description: "Verify NTLMv1/LM are blocked and WDigest plaintext caching is off".to_string(),
        severity: Severity::High,
        status: CheckStatus::Error,
        details,
        remediation: Some("Run as Administrator for accurate results".to_string()),
    };

    match run_powershell(script).await {
        Ok(output) => {
            if output.contains("Write-Error") || output.trim().is_empty() {
                return fail("Failed to query authentication configuration".to_string());
            }

            let parsed: serde_json::Value = match serde_json::from_str(&output) {
                Ok(v) => v,
                Err(_) => return fail(format!("Unexpected NTLM output: {}", output)),
            };

            let lm_level = parsed["LmCompatibilityLevel"].as_i64().unwrap_or(3);
            let wdigest = parsed["WdigestEnabled"].as_bool().unwrap_or(false);

            let mut issues = Vec::new();
            if lm_level < 3 {
                issues.push(format!(
                    "LmCompatibilityLevel = {} — NTLMv1/LM hash versions allowed (crackable via pass-the-hash)",
                    lm_level
                ));
            }
            if wdigest {
                issues.push("WDigest UseLogonCredential = 1 — plaintext credentials cached in LSASS memory".to_string());
            }

            if !issues.is_empty() {
                CheckResult {
                    id: "ntlm".to_string(),
                    name: "NTLM & Legacy Authentication".to_string(),
                    description: "Verify NTLMv1/LM are blocked and WDigest plaintext caching is off".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Failed,
                    details: issues.join("; "),
                    remediation: Some("Set LmCompatibilityLevel=5 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa and remove UseLogonCredential (or set to 0) under HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest, then reboot".to_string()),
                }
            } else {
                CheckResult {
                    id: "ntlm".to_string(),
                    name: "NTLM & Legacy Authentication".to_string(),
                    description: "Verify NTLMv1/LM are blocked and WDigest plaintext caching is off".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: format!("NTLMv2-only authentication (LmCompatibilityLevel = {}), WDigest plaintext caching disabled", lm_level),
                    remediation: None,
                }
            }
        }
        Err(e) => fail(format!("Scan error: {}", e)),
    }
}
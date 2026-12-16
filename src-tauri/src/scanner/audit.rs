use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    let script = r#"
        try {
            $categories = auditpol /get /category:* /r
            $lines = $categories -split "`n" | Where-Object { $_ -match "," }
            $results = @()
            foreach ($line in $lines) {
                $parts = $line -split ","
                if ($parts.Count -ge 4) {
                    $results += @{
                        Category = $parts[0].Trim()
                        Subcategory = $parts[1].Trim()
                        Setting = $parts[2].Trim()
                    }
                }
            }
            $results | ConvertTo-Json
        } catch {
            Write-Error $_.Exception.Message
        }
    "#;

    match run_powershell(script).await {
        Ok(output) => {
            if output.contains("Write-Error") {
                return CheckResult {
                    id: "audit".to_string(),
                    name: "Audit Policy".to_string(),
                    description: "Verify security audit policies are configured".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Error,
                    details: "Failed to query audit policy (needs Admin)".to_string(),
                    remediation: Some("Run as Administrator for accurate audit policy status".to_string()),
                };
            }

            #[derive(serde::Deserialize)]
            #[allow(dead_code, non_snake_case)]
            struct AuditEntry {
                Category: String,
                Subcategory: String,
                Setting: String,
            }

            let entries: Vec<AuditEntry> = serde_json::from_str(&output).unwrap_or_default();

            // Key security audit subcategories that should be enabled
            let critical_audits = [
                "Security System Extension",
                "System Integrity",
                "IPsec Driver",
                "Other System Events",
                "Logon",
                "Logoff",
                "Account Lockout",
                "IPsec Main Mode",
                "IPsec Quick Mode",
                "IPsec Extended Mode",
                "Audit Policy Change",
                "Authentication Policy Change",
                "Authorization Policy Change",
                "MPSSVC Rule-Level Policy Change",
                "Filtering Platform Policy Change",
                "Other Policy Change Events",
                "Sensitive Privilege Use",
                "Non Sensitive Privilege Use",
                "Process Creation",
                "Process Termination",
                "DPAPI Activity",
                "RPC Events",
            ];

            let mut missing = Vec::new();
            let mut configured = Vec::new();

            for entry in &entries {
                if critical_audits.contains(&entry.Subcategory.as_str()) {
                    if entry.Setting == "No Auditing" {
                        missing.push(entry.Subcategory.clone());
                    } else {
                        configured.push(format!("{} ({})", entry.Subcategory, entry.Setting));
                    }
                }
            }

            if !missing.is_empty() {
                CheckResult {
                    id: "audit".to_string(),
                    name: "Audit Policy".to_string(),
                    description: "Verify security audit policies are configured".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Warning,
                    details: format!("Missing audit for: {}", missing.join(", ")),
                    remediation: Some("Enable via: Local Security Policy > Advanced Audit Policy Configuration > System Audit Policies".to_string()),
                }
            } else if !configured.is_empty() {
                CheckResult {
                    id: "audit".to_string(),
                    name: "Audit Policy".to_string(),
                    description: "Verify security audit policies are configured".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: format!("Key audits configured: {}", configured.join(", ")),
                    remediation: None,
                }
            } else {
                CheckResult {
                    id: "audit".to_string(),
                    name: "Audit Policy".to_string(),
                    description: "Verify security audit policies are configured".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Warning,
                    details: "Could not determine audit policy status".to_string(),
                    remediation: Some("Run as Administrator to check audit policies".to_string()),
                }
            }
        }
        Err(e) => CheckResult {
            id: "audit".to_string(),
            name: "Audit Policy".to_string(),
            description: "Verify security audit policies are configured".to_string(),
            severity: Severity::Medium,
            status: CheckStatus::Error,
            details: format!("Scan error: {}", e),
            remediation: Some("Run as Administrator for accurate audit policy status".to_string()),
        },
    }
}
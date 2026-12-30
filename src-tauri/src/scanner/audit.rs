use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    // auditpol /get /category:* /r emits CSV:
    //   Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting
    // Header names AND setting values are localized; GUIDs and column order are not.
    // Parse positionally and keep only lines containing a GUID.
    let script = r#"
        try {
            $out = & auditpol /get /category:* /r 2>&1
            if ($LASTEXITCODE -ne 0) {
                Write-Output ('AUDITPOL_ERROR: exit ' + $LASTEXITCODE + ' - ' + (($out | Out-String).Trim()))
                exit
            }
            $out | Where-Object { $_ -match '\{[0-9A-Fa-f-]{36}\}' } | ForEach-Object {
                $p = $_ -split ','
                if ($p.Count -ge 5) {
                    @{
                        Guid = $p[3].Trim()
                        Name = $p[2].Trim()
                        Setting = $p[4].Trim()
                    }
                }
            } | ConvertTo-Json
        } catch {
            Write-Output ('AUDITPOL_ERROR: ' + $_.Exception.Message)
        }
    "#;

    match run_powershell(script).await {
        Ok(output) => {
            if let Some(pos) = output.find("AUDITPOL_ERROR:") {
                let msg = output[pos..].trim().to_string();
                return CheckResult {
                    id: "audit".to_string(),
                    name: "Audit Policy".to_string(),
                    description: "Verify security audit policies are configured".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Error,
                    details: format!("Failed to query audit policy: {}", msg),
                    remediation: Some("Try running the app as Administrator for accurate audit policy status".to_string()),
                };
            }
            if output.trim().is_empty() {
                return CheckResult {
                    id: "audit".to_string(),
                    name: "Audit Policy".to_string(),
                    description: "Verify security audit policies are configured".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Error,
                    details: "auditpol returned no data".to_string(),
                    remediation: Some("Try running the app as Administrator for accurate audit policy status".to_string()),
                };
            }

            #[derive(serde::Deserialize)]
            #[allow(dead_code, non_snake_case)]
            struct AuditEntry {
                Guid: String,
                Name: String,
                Setting: String,
            }

            let entries: Vec<AuditEntry> = serde_json::from_str(&output).unwrap_or_default();

            // Key security audit subcategories that should be enabled,
            // matched by GUID (stable across Windows languages).
            const CRITICAL_GUIDS: &[(&str, &str)] = &[
                ("0CCE9211-69AE-11D9-BED3-505054503030", "Security System Extension"),
                ("0CCE9212-69AE-11D9-BED3-505054503030", "System Integrity"),
                ("0CCE9213-69AE-11D9-BED3-505054503030", "IPsec Driver"),
                ("0CCE9214-69AE-11D9-BED3-505054503030", "Other System Events"),
                ("0CCE9215-69AE-11D9-BED3-505054503030", "Logon"),
                ("0CCE9216-69AE-11D9-BED3-505054503030", "Logoff"),
                ("0CCE9217-69AE-11D9-BED3-505054503030", "Account Lockout"),
                ("0CCE9218-69AE-11D9-BED3-505054503030", "IPsec Main Mode"),
                ("0CCE9219-69AE-11D9-BED3-505054503030", "IPsec Quick Mode"),
                ("0CCE921A-69AE-11D9-BED3-505054503030", "IPsec Extended Mode"),
                ("0CCE9228-69AE-11D9-BED3-505054503030", "Sensitive Privilege Use"),
                ("0CCE9229-69AE-11D9-BED3-505054503030", "Non Sensitive Privilege Use"),
                ("0CCE922B-69AE-11D9-BED3-505054503030", "Process Creation"),
                ("0CCE922C-69AE-11D9-BED3-505054503030", "Process Termination"),
                ("0CCE922D-69AE-11D9-BED3-505054503030", "DPAPI Activity"),
                ("0CCE922E-69AE-11D9-BED3-505054503030", "RPC Events"),
                ("0CCE922F-69AE-11D9-BED3-505054503030", "Audit Policy Change"),
                ("0CCE9230-69AE-11D9-BED3-505054503030", "Authentication Policy Change"),
                ("0CCE9231-69AE-11D9-BED3-505054503030", "Authorization Policy Change"),
                ("0CCE9232-69AE-11D9-BED3-505054503030", "MPSSVC Rule-Level Policy Change"),
                ("0CCE9233-69AE-11D9-BED3-505054503030", "Filtering Platform Policy Change"),
                ("0CCE9234-69AE-11D9-BED3-505054503030", "Other Policy Change Events"),
            ];

            let mut missing = Vec::new();
            let mut configured = Vec::new();

            for entry in &entries {
                let guid = entry.Guid.trim().to_uppercase();
                let known = CRITICAL_GUIDS.iter().any(|(g, _)| {
                    guid == format!("{{{}}}", g) || guid.trim_matches(['{', '}']) == *g
                });
                if !known {
                    continue;
                }
                // "No Auditing" is localized; anything mentioning Success/Failure
                // is configured, otherwise fall back to known no-audit phrasings.
                let s = entry.Setting.to_lowercase();
                let is_configured = s.contains("success") || s.contains("failure")
                    || s.contains("reușit") || s.contains("reușită")
                    || s.contains("verbunden") || s.contains("éxito") || s.contains("errore");
                if is_configured {
                    configured.push(format!("{} ({})", entry.Name, entry.Setting));
                } else {
                    missing.push(entry.Name.clone());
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
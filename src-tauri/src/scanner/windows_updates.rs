use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    let script = r#"
        $ErrorActionPreference = "Stop"
        try {
            $session = New-Object -ComObject Microsoft.Update.Session
            $searcher = $session.CreateUpdateSearcher()
            $searcher.Online = $true
            $result = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
            $updates = @($result.Updates)
            $list = @()
            foreach ($update in $updates) {
                $list += @{Title=$update.Title; Severity=$update.MsrcSeverity; KB=@($update.KBArticleIDs)}
            }
            [pscustomobject]@{ ok = $true; updates = $list } | ConvertTo-Json -Depth 3
        } catch {
            [pscustomobject]@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Depth 2
        }
    "#;

    match run_powershell(script).await {
        Ok(output) => {
            let v: serde_json::Value = match serde_json::from_str(&output) {
                Ok(v) => v,
                Err(_) => serde_json::json!({ "ok": false, "error": "invalid response from Windows Update query" }),
            };

            if v["ok"].as_bool() != Some(true) {
                let err = v["error"].as_str().unwrap_or("unknown error");
                return CheckResult {
                    id: "windows_updates".to_string(),
                    name: "Windows Updates".to_string(),
                    description: "Check for missing security updates".to_string(),
                    severity: Severity::Critical,
                    status: CheckStatus::Error,
                    details: format!("Failed to query Windows Update: {}", err),
                    remediation: Some("Run Windows Update manually or check internet connectivity".to_string()),
                };
            }

            // "updates" may be an array, a single object (one update) or absent (zero)
            let updates: Vec<&serde_json::Value> = match &v["updates"] {
                serde_json::Value::Array(arr) => arr.iter().collect(),
                serde_json::Value::Object(_) => vec![&v["updates"]],
                _ => Vec::new(),
            };

            let critical_count = updates.iter().filter(|u| u["Severity"].as_str() == Some("Critical")).count();
            let important_count = updates.iter().filter(|u| u["Severity"].as_str() == Some("Important")).count();

            let kb_list = |sev: &str| -> Vec<String> {
                updates.iter()
                    .filter(|u| u["Severity"].as_str() == Some(sev))
                    .flat_map(|u| u["KB"].as_array().map(|a| a.iter()).unwrap_or_default().filter_map(|k| k.as_str()).map(|s| s.to_string()))
                    .collect()
            };

            if critical_count > 0 {
                let kb_list = kb_list("Critical");
                CheckResult {
                    id: "windows_updates".to_string(),
                    name: "Windows Updates".to_string(),
                    description: "Check for missing security updates".to_string(),
                    severity: Severity::Critical,
                    status: CheckStatus::Failed,
                    details: format!("{} critical updates missing{}", critical_count,
                        if !kb_list.is_empty() { format!(": {}", kb_list.join(", ")) } else { String::new() }),
                    remediation: Some("Install updates via Settings > Update & Security > Windows Update".to_string()),
                }
            } else if important_count > 0 {
                let kb_list = kb_list("Important");
                CheckResult {
                    id: "windows_updates".to_string(),
                    name: "Windows Updates".to_string(),
                    description: "Check for missing security updates".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Warning,
                    details: format!("{} important updates missing{}", important_count,
                        if !kb_list.is_empty() { format!(": {}", kb_list.join(", ")) } else { String::new() }),
                    remediation: Some("Install updates via Settings > Update & Security > Windows Update".to_string()),
                }
            } else {
                CheckResult {
                    id: "windows_updates".to_string(),
                    name: "Windows Updates".to_string(),
                    description: "Check for missing security updates".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: if updates.is_empty() {
                        "All security updates installed".to_string()
                    } else {
                        format!("No critical or important updates missing ({} other update(s) pending)", updates.len())
                    },
                    remediation: None,
                }
            }
        }
        Err(e) => CheckResult {
            id: "windows_updates".to_string(),
            name: "Windows Updates".to_string(),
            description: "Check for missing security updates".to_string(),
            severity: Severity::Critical,
            status: CheckStatus::Error,
            details: format!("Scan error: {}", e),
            remediation: Some("Ensure Windows Update service is running".to_string()),
        },
    }
}
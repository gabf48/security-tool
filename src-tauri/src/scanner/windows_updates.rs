use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    let script = r#"
        $session = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        $searcher.Online = $true
        try {
            $result = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
            $updates = $result.Updates
            $critical = 0
            $important = 0
            $list = @()
            foreach ($update in $updates) {
                if ($update.MsrcSeverity -eq "Critical") { $critical++ }
                elseif ($update.MsrcSeverity -eq "Important") { $important++ }
                $list += @{Title=$update.Title; Severity=$update.MsrcSeverity; KB=$update.KBArticleIDs}
            }
            $list | ConvertTo-Json -Depth 3
        } catch {
            Write-Error $_.Exception.Message
        }
    "#;

    match run_powershell(script).await {
        Ok(output) => {
            if output.is_empty() || output.contains("Write-Error") {
                return CheckResult {
                    id: "windows_updates".to_string(),
                    name: "Windows Updates".to_string(),
                    description: "Check for missing security updates".to_string(),
                    severity: Severity::Critical,
                    status: CheckStatus::Error,
                    details: "Failed to query Windows Update".to_string(),
                    remediation: Some("Run Windows Update manually or check internet connectivity".to_string()),
                };
            }

            #[derive(serde::Deserialize)]
            #[allow(dead_code, non_snake_case)]
            struct UpdateInfo {
                Title: String,
                Severity: String,
                KB: Option<Vec<String>>,
            }

            let updates: Vec<UpdateInfo> = serde_json::from_str(&output).unwrap_or_default();
            let critical_count = updates.iter().filter(|u| u.Severity == "Critical").count();
            let important_count = updates.iter().filter(|u| u.Severity == "Important").count();

            if critical_count > 0 {
                let kb_list: Vec<String> = updates.iter()
                    .filter(|u| u.Severity == "Critical")
                    .flat_map(|u| u.KB.clone().unwrap_or_default())
                    .collect();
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
                let kb_list: Vec<String> = updates.iter()
                    .filter(|u| u.Severity == "Important")
                    .flat_map(|u| u.KB.clone().unwrap_or_default())
                    .collect();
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
                    details: "All security updates installed".to_string(),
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
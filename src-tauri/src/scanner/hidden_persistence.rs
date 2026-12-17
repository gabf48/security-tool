use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

/// Detects hidden-script persistence: scheduled tasks and WMI event
/// subscriptions that launch encoded PowerShell / scripts from
/// user-writable or temp locations.

const PS_SCRIPT: &str = r#"
    $ErrorActionPreference = "Stop"
    try {
        $tasks = @()
        foreach ($t in Get-ScheduledTask -ErrorAction SilentlyContinue) {
            if ($t.State -eq "Disabled") { continue }
            foreach ($a in $t.Actions) {
                $cmd = "$($a.Execute) $($a.Arguments)".Trim()
                if ($cmd -match "(?i)(powershell|pwsh|cmd\.exe|wscript|cscript|mshta|rundll32)") {
                    $suspicious = ($cmd -match "(?i)(-enc\b|-EncodedCommand|-w\s+hidden|-WindowStyle\s+Hidden|-NoProfile|-NonI|\.vbs|\.js\b|\.wsf|\\Temp\\|\\AppData\\|\\Public\\|\\ProgramData\\|\\Downloads\\)")
                    if ($suspicious) {
                        $tasks += [pscustomobject]@{ task = "$($t.TaskPath)$($t.TaskName)"; command = $cmd }
                    }
                }
            }
        }
        $wmi = @()
        try {
            foreach ($c in Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue) {
                $wmi += [pscustomobject]@{ name = $c.Name; command = "$($c.CommandLineTemplate)" }
            }
        } catch {}
        [pscustomobject]@{ ok = $true; tasks = @($tasks); wmi = @($wmi) } | ConvertTo-Json -Depth 4
    } catch {
        [pscustomobject]@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Depth 2
    }
"#;

pub async fn check() -> CheckResult {
    let result = |status: CheckStatus, severity: Severity, details: String, remediation: Option<&str>| CheckResult {
        id: "hidden_persistence".to_string(),
        name: "Hidden Persistence".to_string(),
        description: "Scheduled tasks and WMI subscriptions launching hidden scripts (PowerShell encoded, vbs/js from temp locations)".to_string(),
        severity,
        status,
        details,
        remediation: remediation.map(|s| s.to_string()),
    };

    let output = match run_powershell(PS_SCRIPT).await {
        Ok(o) => o,
        Err(e) => {
            return result(
                CheckStatus::Error,
                Severity::Info,
                format!("Could not query scheduled tasks / WMI: {}", e),
                Some("Check Task Scheduler (taskschd.msc) manually"),
            );
        }
    };

    let v: serde_json::Value = match serde_json::from_str(&output) {
        Ok(v) => v,
        Err(_) => {
            return result(
                CheckStatus::Error,
                Severity::Info,
                "Invalid response from the scheduled-task query".to_string(),
                Some("Check Task Scheduler (taskschd.msc) manually"),
            );
        }
    };

    if v["ok"].as_bool() != Some(true) {
        let err = v["error"].as_str().unwrap_or("unknown error");
        return result(
            CheckStatus::Error,
            Severity::Info,
            format!("Persistence query failed: {}", err),
            Some("Check Task Scheduler (taskschd.msc) manually"),
        );
    }

    let as_vec = |key: &str| -> Vec<(String, String)> {
        match &v[key] {
            serde_json::Value::Array(arr) => arr
                .iter()
                .map(|item| {
                    let name = item["task"].as_str().or_else(|| item["name"].as_str()).unwrap_or("?").to_string();
                    let cmd = item["command"].as_str().unwrap_or("").to_string();
                    (name, cmd)
                })
                .collect(),
            _ => Vec::new(),
        }
    };

    let tasks = as_vec("tasks");
    let wmi = as_vec("wmi");

    if tasks.is_empty() && wmi.is_empty() {
        return result(
            CheckStatus::Passed,
            Severity::Info,
            "No hidden-script persistence found in scheduled tasks or WMI subscriptions".to_string(),
            None,
        );
    }

    let mut findings: Vec<String> = Vec::new();
    for (name, cmd) in tasks.iter().take(8) {
        let short_cmd: String = cmd.chars().take(140).collect();
        findings.push(format!("[task] {} → {}", name, short_cmd));
    }
    if tasks.len() > 8 {
        findings.push(format!("(+{} more tasks)", tasks.len() - 8));
    }
    for (name, cmd) in wmi.iter().take(5) {
        let short_cmd: String = cmd.chars().take(140).collect();
        findings.push(format!("[wmi] {} → {}", name, short_cmd));
    }

    result(
        CheckStatus::Failed,
        Severity::High,
        format!(
            "{} suspicious scheduled task(s) and {} WMI subscription(s) launch scripts from risky locations: {}",
            tasks.len(),
            wmi.len(),
            findings.join(" | ")
        ),
        Some("Malware commonly hides in scheduled tasks and WMI subscriptions that run encoded PowerShell or scripts from Temp/AppData/Public. Open taskschd.msc, inspect and disable these entries, delete the referenced files and run a full Windows Defender scan. Legitimate admin tools can also appear here — verify before removing"),
    )
}
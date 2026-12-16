use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    let script = r#"
        try {
            $profiles = Get-NetFirewallProfile
            $results = @()
            foreach ($profile in $profiles) {
                $results += @{
                    Name = $profile.Name
                    Enabled = $profile.Enabled
                    DefaultInboundAction = $profile.DefaultInboundAction
                    DefaultOutboundAction = $profile.DefaultOutboundAction
                    AllowInboundRules = $profile.AllowInboundRules
                    AllowOutboundRules = $profile.AllowOutboundRules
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
                    id: "firewall".to_string(),
                    name: "Windows Firewall".to_string(),
                    description: "Verify Windows Firewall is enabled for all profiles".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Error,
                    details: "Failed to query firewall status".to_string(),
                    remediation: Some("Run as Administrator or check firewall service".to_string()),
                };
            }

            #[derive(serde::Deserialize)]
            #[allow(dead_code, non_snake_case)]
            struct FirewallProfile {
                Name: String,
                Enabled: bool,
                DefaultInboundAction: String,
                DefaultOutboundAction: String,
                AllowInboundRules: bool,
                AllowOutboundRules: bool,
            }

            let profiles: Vec<FirewallProfile> = serde_json::from_str(&output).unwrap_or_default();

            let mut disabled_profiles = Vec::new();
            let mut issues = Vec::new();

            for profile in &profiles {
                if !profile.Enabled {
                    disabled_profiles.push(profile.Name.clone());
                }
                if profile.DefaultInboundAction != "Block" {
                    issues.push(format!("{} profile: inbound allows by default", profile.Name));
                }
            }

            if !disabled_profiles.is_empty() {
                CheckResult {
                    id: "firewall".to_string(),
                    name: "Windows Firewall".to_string(),
                    description: "Verify Windows Firewall is enabled for all profiles".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Failed,
                    details: format!("Disabled profiles: {}", disabled_profiles.join(", ")),
                    remediation: Some("Enable via: Control Panel > System and Security > Windows Defender Firewall > Turn Windows Defender Firewall on or off".to_string()),
                }
            } else if !issues.is_empty() {
                CheckResult {
                    id: "firewall".to_string(),
                    name: "Windows Firewall".to_string(),
                    description: "Verify Windows Firewall is enabled for all profiles".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Warning,
                    details: issues.join("; "),
                    remediation: Some("Set default inbound to Block in firewall advanced settings".to_string()),
                }
            } else {
                let profile_names: Vec<String> = profiles.iter().map(|p| p.Name.clone()).collect();
                CheckResult {
                    id: "firewall".to_string(),
                    name: "Windows Firewall".to_string(),
                    description: "Verify Windows Firewall is enabled for all profiles".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: format!("All profiles enabled: {}", profile_names.join(", ")),
                    remediation: None,
                }
            }
        }
        Err(e) => CheckResult {
            id: "firewall".to_string(),
            name: "Windows Firewall".to_string(),
            description: "Verify Windows Firewall is enabled for all profiles".to_string(),
            severity: Severity::High,
            status: CheckStatus::Error,
            details: format!("Scan error: {}", e),
            remediation: Some("Run as Administrator or check if firewall service is running".to_string()),
        },
    }
}
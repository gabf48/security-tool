use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    let script = r#"
        try {
            $policy = net accounts
            $lines = $policy -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -match ":" }
            $results = @{}
            foreach ($line in $lines) {
                $parts = $line -split ":", 2
                if ($parts.Count -eq 2) {
                    $key = $parts[0].Trim().Replace(" ", "")
                    $value = $parts[1].Trim()
                    $results[$key] = $value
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
                    id: "passwords".to_string(),
                    name: "Password Policy".to_string(),
                    description: "Verify password policy meets security requirements".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Error,
                    details: "Failed to query password policy".to_string(),
                    remediation: Some("Run as Administrator or check Local Security Policy".to_string()),
                };
            }

            #[derive(serde::Deserialize)]
            #[allow(dead_code, non_snake_case)]
            struct PasswordPolicy {
                #[serde(rename = "Forcelogoff")]
                ForceLogoff: Option<String>,
                #[serde(rename = "Minimumpasswordage")]
                MinPasswordAge: Option<String>,
                #[serde(rename = "Maximumpasswordage")]
                MaxPasswordAge: Option<String>,
                #[serde(rename = "Minimumpasswordlength")]
                MinPasswordLength: Option<String>,
                #[serde(rename = "Passwordhistorylength")]
                PasswordHistoryLength: Option<String>,
                #[serde(rename = "Lockoutthreshold")]
                LockoutThreshold: Option<String>,
                #[serde(rename = "Lockoutduration")]
                LockoutDuration: Option<String>,
                #[serde(rename = "Lockoutobservationwindow")]
                LockoutWindow: Option<String>,
            }

            let policy: PasswordPolicy = serde_json::from_str(&output).unwrap_or(PasswordPolicy {
                ForceLogoff: None,
                MinPasswordAge: None,
                MaxPasswordAge: None,
                MinPasswordLength: None,
                PasswordHistoryLength: None,
                LockoutThreshold: None,
                LockoutDuration: None,
                LockoutWindow: None,
            });

            let mut issues = Vec::new();
            let mut warnings = Vec::new();

            // Check minimum password length (should be >= 12)
            if let Some(len) = policy.MinPasswordLength {
                if let Ok(l) = len.parse::<u32>() {
                    if l < 8 {
                        issues.push(format!("Minimum password length: {} (recommend ≥12)", l));
                    } else if l < 12 {
                        warnings.push(format!("Minimum password length: {} (recommend ≥12)", l));
                    }
                }
            } else {
                issues.push("Minimum password length not configured".to_string());
            }

            // Check password history (should be >= 24)
            if let Some(hist) = policy.PasswordHistoryLength {
                if let Ok(h) = hist.parse::<u32>() {
                    if h == 0 {
                        issues.push("Password history not enforced (reuse allowed)".to_string());
                    } else if h < 10 {
                        warnings.push(format!("Password history: {} (recommend ≥24)", h));
                    }
                }
            } else {
                issues.push("Password history not configured".to_string());
            }

            // Check max password age (should be <= 90 days)
            if let Some(max) = policy.MaxPasswordAge {
                if let Ok(m) = max.parse::<u32>() {
                    if m == 0 || m > 90 {
                        warnings.push(format!("Maximum password age: {} days (recommend ≤90)", m));
                    }
                }
            }

            // Check lockout threshold (should be <= 5)
            if let Some(thresh) = policy.LockoutThreshold {
                if let Ok(t) = thresh.parse::<u32>() {
                    if t == 0 {
                        issues.push("Account lockout threshold not configured (no lockout)".to_string());
                    } else if t > 5 {
                        warnings.push(format!("Lockout threshold: {} attempts (recommend ≤5)", t));
                    }
                }
            } else {
                issues.push("Lockout threshold not configured".to_string());
            }

            // Check lockout duration (should be >= 15 min)
            if let Some(dur) = policy.LockoutDuration {
                if let Ok(d) = dur.parse::<u32>() {
                    if d < 15 {
                        warnings.push(format!("Lockout duration: {} min (recommend ≥15)", d));
                    }
                }
            }

            if !issues.is_empty() {
                CheckResult {
                    id: "passwords".to_string(),
                    name: "Password Policy".to_string(),
                    description: "Verify password policy meets security requirements".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Failed,
                    details: issues.join("; "),
                    remediation: Some("Configure via: Local Security Policy > Account Policies > Password Policy / Account Lockout Policy".to_string()),
                }
            } else if !warnings.is_empty() {
                CheckResult {
                    id: "passwords".to_string(),
                    name: "Password Policy".to_string(),
                    description: "Verify password policy meets security requirements".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Warning,
                    details: warnings.join("; "),
                    remediation: Some("Consider strengthening in Local Security Policy".to_string()),
                }
            } else {
                CheckResult {
                    id: "passwords".to_string(),
                    name: "Password Policy".to_string(),
                    description: "Verify password policy meets security requirements".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: "Password policy meets baseline requirements".to_string(),
                    remediation: None,
                }
            }
        }
        Err(e) => CheckResult {
            id: "passwords".to_string(),
            name: "Password Policy".to_string(),
            description: "Verify password policy meets security requirements".to_string(),
            severity: Severity::Medium,
            status: CheckStatus::Error,
            details: format!("Scan error: {}", e),
            remediation: Some("Run as Administrator for accurate policy status".to_string()),
        },
    }
}
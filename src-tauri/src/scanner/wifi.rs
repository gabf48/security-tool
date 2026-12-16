use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    let script = r#"
        try {
            $raw = netsh wlan show profiles
            $profiles = @()
            $capture = $false
            foreach ($line in $raw) {
                if ($line -match 'profil') { $capture = $true; continue }
                if ($capture) {
                    if ($line -match '^\s*$') { $capture = $false; continue }
                    if ($line -match ':\s*(\S.*)$') {
                        $name = $matches[1].Trim()
                        if ($name) { $profiles += $name }
                    }
                }
            }

            $results = @()
            foreach ($p in $profiles) {
                $out = netsh wlan show profile name="$p" 2>$null | Out-String
                $level = 0
                if ($out -match 'WPA3') { $level = 3 }
                elseif ($out -match 'WPA2') { $level = 2 }
                elseif ($out -match '\bWPA\b|WPA-') { $level = 1 }
                elseif ($out -match 'WEP') { $level = 0 }
                else { $level = 0 }
                $results += [PSCustomObject]@{ Name = $p; Level = $level }
            }

            $ssid = ''
            $iface = netsh wlan show interfaces 2>$null | Out-String
            if ($iface -match 'SSID\s*:\s*(\S.*)') { $ssid = $matches[1].Trim() }

            @{
                CurrentSsid = $ssid
                Profiles = @($results)
            } | ConvertTo-Json -Depth 4
        } catch {
            Write-Error $_.Exception.Message
        }
    "#;

    let fail = |details: String| CheckResult {
        id: "wifi".to_string(),
        name: "Wi-Fi Security".to_string(),
        description: "Verify security of saved and current Wi-Fi networks".to_string(),
        severity: Severity::Medium,
        status: CheckStatus::Error,
        details,
        remediation: None,
    };

    match run_powershell(script).await {
        Ok(output) => {
            if output.contains("Write-Error") || output.trim().is_empty() {
                return fail("Failed to query Wi-Fi profiles".to_string());
            }

            let parsed: serde_json::Value = match serde_json::from_str(&output) {
                Ok(v) => v,
                Err(_) => return fail(format!("Unexpected Wi-Fi output: {}", output)),
            };

            let current_ssid = parsed["CurrentSsid"].as_str().unwrap_or("").to_string();

            // PowerShell serializes single-element arrays as scalars — normalize
            let profiles_value = &parsed["Profiles"];
            let profiles: Vec<(String, i64)> = match profiles_value {
                serde_json::Value::Array(arr) => arr
                    .iter()
                    .filter_map(|p| {
                        Some((
                            p["Name"].as_str()?.to_string(),
                            p["Level"].as_i64().unwrap_or(0),
                        ))
                    })
                    .collect(),
                serde_json::Value::Object(_) => match profiles_value["Name"].as_str() {
                    Some(name) => vec![(name.to_string(), profiles_value["Level"].as_i64().unwrap_or(0))],
                    None => Vec::new(),
                },
                _ => Vec::new(),
            };

            if profiles.is_empty() {
                return CheckResult {
                    id: "wifi".to_string(),
                    name: "Wi-Fi Security".to_string(),
                    description: "Verify security of saved and current Wi-Fi networks".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: "No saved Wi-Fi profiles found".to_string(),
                    remediation: None,
                };
            }

            let mut weak_current = Vec::new();
            let mut weak_saved = Vec::new();
            let mut secure_count = 0;

            for (name, level) in &profiles {
                if *level >= 2 {
                    secure_count += 1;
                } else if *name == current_ssid {
                    let kind = match level {
                        1 => "WPA (legacy TKIP era)",
                        0 => "Open/WEP (no or broken encryption)",
                        _ => "weak security",
                    };
                    weak_current.push(format!("{} [{}]", name, kind));
                } else {
                    weak_saved.push(name.clone());
                }
            }

            if !weak_current.is_empty() {
                CheckResult {
                    id: "wifi".to_string(),
                    name: "Wi-Fi Security".to_string(),
                    description: "Verify security of saved and current Wi-Fi networks".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Failed,
                    details: format!(
                        "Currently connected network uses weak security: {}. {} other saved profile(s) also use weak security.",
                        weak_current.join(", "),
                        weak_saved.len()
                    ),
                    remediation: Some("Move the network to WPA2/WPA3-Personal (AES/CCMP) in your router settings; avoid WEP, WPA-TKIP and open networks".to_string()),
                }
            } else if !weak_saved.is_empty() {
                CheckResult {
                    id: "wifi".to_string(),
                    name: "Wi-Fi Security".to_string(),
                    description: "Verify security of saved and current Wi-Fi networks".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Warning,
                    details: format!(
                        "Saved Wi-Fi profile(s) with weak security: {}. Current network '{}' is secure.",
                        weak_saved.join(", "),
                        current_ssid
                    ),
                    remediation: Some("Remove or reconfigure weak saved networks: netsh wlan delete profile name=\"<network>\"".to_string()),
                }
            } else {
                CheckResult {
                    id: "wifi".to_string(),
                    name: "Wi-Fi Security".to_string(),
                    description: "Verify security of saved and current Wi-Fi networks".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: format!(
                        "All {} saved Wi-Fi profile(s) use WPA2/WPA3 security",
                        secure_count
                    ),
                    remediation: None,
                }
            }
        }
        Err(e) => fail(format!("Scan error: {}", e)),
    }
}
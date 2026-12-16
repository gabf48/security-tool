use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

// Ports that are dangerous to expose on all interfaces
const HARD_RISK_PORTS: &[i64] = &[21, 23, 69, 5900, 5985, 5986, 6667];

pub async fn check() -> CheckResult {
    let script = r#"
        try {
            $risky = @{
                21   = 'FTP'; 23 = 'Telnet'; 69 = 'TFTP'; 135 = 'RPC';
                137  = 'NetBIOS'; 138 = 'NetBIOS'; 139 = 'NetBIOS'; 445 = 'SMB';
                593  = 'HTTP-RPC'; 1433 = 'MSSQL'; 3306 = 'MySQL'; 3389 = 'RDP';
                5432 = 'PostgreSQL'; 5900 = 'VNC'; 5985 = 'WinRM-HTTP';
                5986 = 'WinRM-HTTPS'; 6667 = 'IRC'; 8080 = 'HTTP-Alt'
            }
            $procs = @{}
            $items = @()
            $conns = Get-NetTCPConnection -State Listen -ErrorAction Stop |
                Where-Object { $_.LocalAddress -in @('0.0.0.0', '::') }
            foreach ($c in $conns) {
                $port = [int]$c.LocalPort
                if ($risky.ContainsKey($port)) {
                    $owner = $c.OwningProcess
                    if (-not $procs.ContainsKey($owner)) {
                        $procs[$owner] = (Get-Process -Id $owner -ErrorAction SilentlyContinue).ProcessName
                    }
                    $items += @{
                        Port = $port
                        Service = $risky[$port]
                        Process = if ($procs[$owner]) { $procs[$owner] } else { 'unknown' }
                    }
                }
            }
            @{ Exposed = @($items) } | ConvertTo-Json -Depth 3
        } catch {
            Write-Error $_.Exception.Message
        }
    "#;

    let fail = |details: String| CheckResult {
        id: "listening_ports".to_string(),
        name: "Listening Ports Exposure".to_string(),
        description: "Detect dangerous services listening on all network interfaces".to_string(),
        severity: Severity::Medium,
        status: CheckStatus::Error,
        details,
        remediation: Some("Run as Administrator for process attribution".to_string()),
    };

    match run_powershell(script).await {
        Ok(output) => {
            if output.contains("Write-Error") || output.trim().is_empty() {
                return fail("Failed to query listening ports".to_string());
            }

            let parsed: serde_json::Value = match serde_json::from_str(&output) {
                Ok(v) => v,
                Err(_) => return fail(format!("Unexpected ports output: {}", output)),
            };

            // PowerShell serializes single-element arrays as scalars — normalize
            let items: Vec<serde_json::Value> = match &parsed["Exposed"] {
                serde_json::Value::Array(arr) => arr.clone(),
                serde_json::Value::Object(_) if parsed["Exposed"].is_object() => vec![parsed["Exposed"].clone()],
                _ => Vec::new(),
            };

            let mut hard = Vec::new();
            let mut info = Vec::new();
            for item in &items {
                let port = item["Port"].as_i64().unwrap_or(0);
                let service = item["Service"].as_str().unwrap_or("?");
                let process = item["Process"].as_str().unwrap_or("?");
                let label = format!("{} (port {}, process: {})", service, port, process);
                if HARD_RISK_PORTS.contains(&port) {
                    hard.push(label);
                } else {
                    info.push(label);
                }
            }

            if !hard.is_empty() {
                CheckResult {
                    id: "listening_ports".to_string(),
                    name: "Listening Ports Exposure".to_string(),
                    description: "Detect dangerous services listening on all network interfaces".to_string(),
                    severity: Severity::High,
                    status: CheckStatus::Failed,
                    details: format!(
                        "Dangerous service(s) listening on all interfaces: {}",
                        hard.join("; ")
                    ),
                    remediation: Some("Stop the service if not needed, or restrict it with firewall rules to specific remote addresses (e.g. New-NetFirewallRule -RemoteAddress <trusted>)".to_string()),
                }
            } else if !info.is_empty() {
                CheckResult {
                    id: "listening_ports".to_string(),
                    name: "Listening Ports Exposure".to_string(),
                    description: "Detect dangerous services listening on all network interfaces".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: format!(
                        "Standard Windows services listening on all interfaces (verify firewall scope): {}",
                        info.join(", ")
                    ),
                    remediation: None,
                }
            } else {
                CheckResult {
                    id: "listening_ports".to_string(),
                    name: "Listening Ports Exposure".to_string(),
                    description: "Detect dangerous services listening on all network interfaces".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: "No risky services listening on all interfaces".to_string(),
                    remediation: None,
                }
            }
        }
        Err(e) => fail(format!("Scan error: {}", e)),
    }
}
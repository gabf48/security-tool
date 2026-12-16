use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::run_powershell;

pub async fn check() -> CheckResult {
    // Dangerous/unnecessary services that should be disabled
    let dangerous_services = [
        "RemoteRegistry",      // Remote Registry - allows remote registry access
        "TermService",         // Remote Desktop Services - if not needed
        "SSDPSRV",             // SSDP Discovery - UPnP, often exploited
        "upnphost",            // UPnP Device Host
        "WSearch",             // Windows Search - if not needed (indexing)
        "DiagTrack",           // Connected User Experiences and Telemetry
        "dmwappushservice",    // WAP Push Message Routing Service
        "RetailDemo",          // Retail Demo Service
        "XblGameSave",         // Xbox Live Game Save
        "XblAuthManager",      // Xbox Live Auth Manager
        "XboxNetApiSvc",       // Xbox Live Networking Service
    ];

    let script = format!(r#"
        $services = @({})
        $results = @()
        foreach ($svc in $services) {{
            $service = Get-Service -Name $svc -ErrorAction SilentlyContinue
            if ($service) {{
                $results += @{{
                    Name = $service.Name
                    DisplayName = $service.DisplayName
                    Status = $service.Status
                    StartType = $service.StartType
                }}
            }}
        }}
        $results | ConvertTo-Json
    "#, dangerous_services.iter().map(|s| format!("\"{}\"", s)).collect::<Vec<_>>().join(", "));

    match run_powershell(&script).await {
        Ok(output) => {
            #[derive(serde::Deserialize)]
            #[allow(dead_code, non_snake_case)]
            struct ServiceInfo {
                Name: String,
                DisplayName: String,
                Status: String,
                StartType: String,
            }

            let services: Vec<ServiceInfo> = serde_json::from_str(&output).unwrap_or_default();

            let running: Vec<&ServiceInfo> = services.iter()
                .filter(|s| s.Status == "Running")
                .collect();

            let auto_start: Vec<&ServiceInfo> = services.iter()
                .filter(|s| s.StartType == "Automatic")
                .collect();

            if !running.is_empty() {
                let names: Vec<String> = running.iter()
                    .map(|s| format!("{} ({})", s.DisplayName, s.Name))
                    .collect();
                CheckResult {
                    id: "services".to_string(),
                    name: "Unnecessary Services".to_string(),
                    description: "Check for potentially dangerous or unnecessary running services".to_string(),
                    severity: Severity::Medium,
                    status: CheckStatus::Warning,
                    details: format!("Running services: {}", names.join(", ")),
                    remediation: Some("Disable unneeded services: services.msc > Right-click > Properties > Startup type: Disabled".to_string()),
                }
            } else if !auto_start.is_empty() {
                let names: Vec<String> = auto_start.iter()
                    .map(|s| format!("{} ({})", s.DisplayName, s.Name))
                    .collect();
                CheckResult {
                    id: "services".to_string(),
                    name: "Unnecessary Services".to_string(),
                    description: "Check for potentially dangerous or unnecessary running services".to_string(),
                    severity: Severity::Low,
                    status: CheckStatus::Warning,
                    details: format!("Services set to auto-start (not running): {}", names.join(", ")),
                    remediation: Some("Consider setting to Manual or Disabled if not needed".to_string()),
                }
            } else {
                CheckResult {
                    id: "services".to_string(),
                    name: "Unnecessary Services".to_string(),
                    description: "Check for potentially dangerous or unnecessary running services".to_string(),
                    severity: Severity::Info,
                    status: CheckStatus::Passed,
                    details: "No unnecessary services running or set to auto-start".to_string(),
                    remediation: None,
                }
            }
        }
        Err(e) => CheckResult {
            id: "services".to_string(),
            name: "Unnecessary Services".to_string(),
            description: "Check for potentially dangerous or unnecessary running services".to_string(),
            severity: Severity::Medium,
            status: CheckStatus::Error,
            details: format!("Scan error: {}", e),
            remediation: Some("Run as Administrator for complete service enumeration".to_string()),
        },
    }
}
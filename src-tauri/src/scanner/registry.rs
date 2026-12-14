use crate::error::Result;
use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::{get_registry_dword, get_registry_value};

pub async fn check() -> CheckResult {
    let mut issues = Vec::new();
    let mut warnings = Vec::new();
    let mut passed = Vec::new();

    // 1. AutoRun - Disable AutoRun for all drives
    let autorun = get_registry_dword(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        "NoDriveTypeAutoRun"
    ).unwrap_or(None).unwrap_or(0);

    if autorun != 0xFF { // 0xFF = Disable on all drives
        warnings.push("AutoRun not fully disabled (NoDriveTypeAutoRun != 0xFF)".to_string());
    } else {
        passed.push("AutoRun disabled on all drives".to_string());
    }

    // 2. LLMNR - Link-Local Multicast Name Resolution (should be disabled)
    let llmnr = get_registry_dword(
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "EnableMulticast"
    ).unwrap_or(None).unwrap_or(1);

    if llmnr == 1 {
        warnings.push("LLMNR enabled (should be disabled to prevent spoofing)".to_string());
    } else {
        passed.push("LLMNR disabled".to_string());
    }

    // 3. WPAD - Web Proxy Auto-Discovery (should be disabled)
    let wpad = get_registry_dword(
        r"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings",
        "DisableWpad"
    ).unwrap_or(None).unwrap_or(0);

    if wpad == 0 {
        warnings.push("WPAD enabled (should be disabled)".to_string());
    } else {
        passed.push("WPAD disabled".to_string());
    }

    // 4. SMB Signing (should be required)
    let smb_signing = get_registry_dword(
        r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters",
        "RequireSecuritySignature"
    ).unwrap_or(None).unwrap_or(0);

    if smb_signing == 0 {
        warnings.push("SMB signing not required for client".to_string());
    } else {
        passed.push("SMB client signing required".to_string());
    }

    let smb_server_signing = get_registry_dword(
        r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "RequireSecuritySignature"
    ).unwrap_or(None).unwrap_or(0);

    if smb_server_signing == 0 {
        warnings.push("SMB signing not required for server".to_string());
    } else {
        passed.push("SMB server signing required".to_string());
    }

    // 5. Null Session restrictions
    let restrict_null = get_registry_dword(
        r"SYSTEM\CurrentControlSet\Control\Lsa",
        "RestrictAnonymous"
    ).unwrap_or(None).unwrap_or(0);

    if restrict_null < 1 {
        issues.push("Null sessions not restricted (RestrictAnonymous < 1)".to_string());
    } else {
        passed.push(format!("Null session restriction level: {}", restrict_null));
    }

    let restrict_null_sam = get_registry_dword(
        r"SYSTEM\CurrentControlSet\Control\Lsa",
        "RestrictAnonymousSAM"
    ).unwrap_or(None).unwrap_or(0);

    if restrict_null_sam == 0 {
        warnings.push("Anonymous SAM access not restricted".to_string());
    } else {
        passed.push("Anonymous SAM access restricted".to_string());
    }

    // 6. WDigest - Store credentials in memory (should be disabled)
    let wdigest = get_registry_dword(
        r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
        "UseLogonCredential"
    ).unwrap_or(None).unwrap_or(1);

    if wdigest == 1 {
        issues.push("WDigest credential caching enabled (UseLogonCredential = 1)".to_string());
    } else {
        passed.push("WDigest credential caching disabled".to_string());
    }

    // 7. PowerShell Script Block Logging
    let ps_logging = get_registry_dword(
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
        "EnableScriptBlockLogging"
    ).unwrap_or(None).unwrap_or(0);

    if ps_logging == 0 {
        warnings.push("PowerShell Script Block Logging not enabled".to_string());
    } else {
        passed.push("PowerShell Script Block Logging enabled".to_string());
    }

    // 8. PowerShell Transcription
    let ps_transcription = get_registry_dword(
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription",
        "EnableTranscriptioning"
    ).unwrap_or(None).unwrap_or(0);

    if ps_transcription == 0 {
        warnings.push("PowerShell Transcription not enabled".to_string());
    } else {
        passed.push("PowerShell Transcription enabled".to_string());
    }

    // 9. LSASS Protection (RunAsPPL)
    let lsass_ppl = get_registry_dword(
        r"SYSTEM\CurrentControlSet\Control\Lsa",
        "RunAsPPL"
    ).unwrap_or(None).unwrap_or(0);

    if lsass_ppl == 0 {
        warnings.push("LSASS Protection (RunAsPPL) not enabled".to_string());
    } else {
        passed.push("LSASS Protection (RunAsPPL) enabled".to_string());
    }

    // 10. Safe DLL Search Mode
    let safe_dll = get_registry_dword(
        r"SYSTEM\CurrentControlSet\Control\Session Manager",
        "SafeDllSearchMode"
    ).unwrap_or(None).unwrap_or(1);

    if safe_dll == 0 {
        warnings.push("Safe DLL Search Mode disabled".to_string());
    } else {
        passed.push("Safe DLL Search Mode enabled".to_string());
    }

    // Determine overall status
    if !issues.is_empty() {
        CheckResult {
            id: "registry".to_string(),
            name: "Registry Hardening".to_string(),
            description: "Check security-relevant registry settings".to_string(),
            severity: Severity::High,
            status: CheckStatus::Failed,
            details: issues.join("; "),
            remediation: Some("Apply via Group Policy or registry (requires Admin). See Microsoft Security Baselines.".to_string()),
        }
    } else if !warnings.is_empty() {
        CheckResult {
            id: "registry".to_string(),
            name: "Registry Hardening".to_string(),
            description: "Check security-relevant registry settings".to_string(),
            severity: Severity::Medium,
            status: CheckStatus::Warning,
            details: warnings.join("; "),
            remediation: Some("Consider hardening via Group Policy or Microsoft Security Baselines".to_string()),
        }
    } else {
        CheckResult {
            id: "registry".to_string(),
            name: "Registry Hardening".to_string(),
            description: "Check security-relevant registry settings".to_string(),
            severity: Severity::Info,
            status: CheckStatus::Passed,
            details: format!("All {} checks passed", passed.len()),
            remediation: None,
        }
    }
}
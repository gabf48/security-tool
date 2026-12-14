use crate::error::Result;
use crate::types::{CheckResult, CheckStatus, Severity};
use crate::scanner::get_registry_dword;

pub async fn check() -> CheckResult {
    // Check UAC level
    // 0 = Never notify, 1 = Notify only when programs try to make changes (default),
    // 2 = Notify only when programs try to make changes (do not dim desktop),
    // 3 = Always notify
    let uac_level = get_registry_dword(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA"
    ).unwrap_or(None).unwrap_or(1);

    let consent_level = get_registry_dword(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "ConsentPromptBehaviorAdmin"
    ).unwrap_or(None).unwrap_or(5);

    let secure_desktop = get_registry_dword(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "PromptOnSecureDesktop"
    ).unwrap_or(None).unwrap_or(1);

    let filter_admin_token = get_registry_dword(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "FilterAdministratorToken"
    ).unwrap_or(None).unwrap_or(0);

    let mut issues = Vec::new();
    let mut details = Vec::new();

    if uac_level == 0 {
        issues.push("UAC is completely disabled (EnableLUA = 0)");
    } else {
        details.push("UAC enabled".to_string());
    }

    match consent_level {
        0 => issues.push("Consent prompt behavior: Never notify (Elevate without prompting)"),
        1 => issues.push("Consent prompt behavior: Prompt for credentials on secure desktop (Admin)"),
        2 => details.push("Consent: Prompt for consent on secure desktop (Admin)".to_string()),
        3 => details.push("Consent: Prompt for credentials (Admin)".to_string()),
        4 => details.push("Consent: Prompt for consent (Admin)".to_string()),
        5 => details.push("Consent: Prompt for consent on secure desktop (Admin) - Default".to_string()),
        _ => details.push(format!("Consent level: {}", consent_level)),
    }

    if secure_desktop == 0 {
        issues.push("Secure desktop disabled for UAC prompts");
    } else {
        details.push("Secure desktop enabled".to_string());
    }

    if filter_admin_token == 0 {
        issues.push("Built-in Administrator runs with full token (no filtering)");
    } else {
        details.push("Built-in Admin token filtered".to_string());
    }

    if issues.iter().any(|i| i.contains("disabled") || i.contains("Never notify") || i.contains("full token")) {
        CheckResult {
            id: "uac".to_string(),
            name: "User Account Control (UAC)".to_string(),
            description: "Verify UAC is enabled and configured securely".to_string(),
            severity: Severity::High,
            status: CheckStatus::Failed,
            details: issues.join("; "),
            remediation: Some("Enable UAC: Control Panel > User Accounts > Change User Account Control settings > Set to default (Notify me only when apps try to make changes)".to_string()),
        }
    } else if !issues.is_empty() {
        CheckResult {
            id: "uac".to_string(),
            name: "User Account Control (UAC)".to_string(),
            description: "Verify UAC is enabled and configured securely".to_string(),
            severity: Severity::Medium,
            status: CheckStatus::Warning,
            details: issues.join("; "),
            remediation: Some("Review UAC settings in Control Panel > User Accounts > Change User Account Control settings".to_string()),
        }
    } else {
        CheckResult {
            id: "uac".to_string(),
            name: "User Account Control (UAC)".to_string(),
            description: "Verify UAC is enabled and configured securely".to_string(),
            severity: Severity::Info,
            status: CheckStatus::Passed,
            details: details.join("; "),
            remediation: None,
        }
    }
}
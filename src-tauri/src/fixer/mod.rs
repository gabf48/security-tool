//! Automatic fixes for failed/warning checks.
//!
//! Each fixable check id maps to a PowerShell script (see `scripts.rs`) that
//! applies the remediation. Fixes need Administrator rights: a small wrapper
//! runs the script directly when the app is already elevated, and otherwise
//! relaunches it through a UAC prompt (`Start-Process -Verb RunAs`), with the
//! script output captured to a temp file and read back here.

pub mod scripts;

use crate::error::{Result, ScannerError};
use serde::Serialize;
use std::collections::HashMap;
use std::time::Duration;

/// Metadata for a fixable check.
#[derive(Debug, Clone, Serialize)]
pub struct FixInfo {
    /// Check id this fix applies to (matches CheckResult.id)
    pub id: String,
    /// One-line description of what the fix does
    pub description: String,
    /// "low" | "medium" — how much changing this could surprise the user
    pub risk: &'static str,
}

/// Result of applying one fix.
#[derive(Debug, Clone, Serialize)]
pub struct FixOutcome {
    pub id: String,
    pub success: bool,
    /// Per-line output from the PowerShell script ("OK: ..." / "FAIL: ...")
    pub output: String,
}

/// All checks that have an automatic fix.
pub fn fixable_fixes() -> Vec<FixInfo> {
    let descriptions: HashMap<&str, (&str, &str)> = HashMap::from([
        ("bitlocker", ("Encrypt unprotected drives with BitLocker (TPM + recovery key saved to Desktop)", "medium")),
        ("windows_updates", ("Install pending critical/important Windows updates", "medium")),
        ("uac", ("Re-enable UAC with default (secure) settings", "low")),
        ("defender", ("Enable Windows Defender real-time protection", "low")),
        ("firewall", ("Turn on the Windows Firewall for all profiles", "low")),
        ("smbv1", ("Disable the insecure SMBv1 protocol", "low")),
        ("rdp", ("Harden RDP: require NLA and encryption", "medium")),
        ("services", ("Disable risky default services (e.g. RemoteRegistry)", "medium")),
        ("audit", ("Enable security audit policies (logon, privilege use)", "low")),
        ("passwords", ("Enforce password complexity requirements", "low")),
        ("registry", ("Apply registry hardening values (WDigest, NTLM, etc.)", "medium")),
        ("smb_hardening", ("Disable insecure guest logons for SMB", "low")),
        ("account_hardening", ("Disable auto-logon and stored credentials; protect LSASS", "medium")),
        ("smartscreen", ("Enable SmartScreen and block untrusted scripts", "low")),
        ("autorun", ("Disable AutoRun and AutoPlay", "low")),
        ("ntlm", ("Restrict NTLM usage per Microsoft guidance", "medium")),
    ]);
    scripts::fix_scripts()
        .keys()
        .filter_map(|id| {
            descriptions
                .get(id)
                .map(|(desc, risk)| FixInfo {
                    id: id.to_string(),
                    description: desc.to_string(),
                    risk,
                })
        })
        .collect()
}

/// Base64-encode UTF-16LE for PowerShell `-EncodedCommand` (quoting-safe).
fn encode_base64_utf16le(s: &str) -> String {
    use base64::Engine;
    let utf16: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    base64::engine::general_purpose::STANDARD.encode(utf16)
}

/// Apply the fix for one check. Returns per-line output from the script.
pub async fn apply_fix(id: &str) -> Result<FixOutcome> {
    let script = scripts::fix_scripts()
        .get(id)
        .copied()
        .ok_or_else(|| ScannerError::Unknown(format!("No automatic fix available for '{id}'")))?;

    let dir = std::env::temp_dir().join("security-scanner-fix");
    tokio::fs::create_dir_all(&dir).await?;
    let script_path = dir.join(format!("{id}.ps1"));
    let out_path = dir.join(format!("{id}.out.txt"));
    let err_path = dir.join(format!("{id}.err.txt"));
    let _ = tokio::fs::remove_file(&out_path).await;
    let _ = tokio::fs::remove_file(&err_path).await;
    tokio::fs::write(&script_path, script).await?;

    // Wrapper (runs elevated, see below): launches the fix script as a child
    // process and captures its stdout/stderr into out_path.
    let wrapper = format!(
        "$out = '{out}'; $script = '{script}';\n\
         $si = New-Object System.Diagnostics.ProcessStartInfo\n\
         $si.FileName = 'powershell.exe'\n\
         $si.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{script}\"'\n\
         $si.RedirectStandardOutput = $true\n\
         $si.RedirectStandardError = $true\n\
         $si.UseShellExecute = $false\n\
         $si.CreateNoWindow = $true\n\
         $p = [System.Diagnostics.Process]::Start($si)\n\
         $outText = $p.StandardOutput.ReadToEnd()\n\
         $errText = $p.StandardError.ReadToEnd()\n\
         $p.WaitForExit()\n\
         if ($p.ExitCode -ne 0) {{ $outText += \"`nFAIL: process exited with code \" + $p.ExitCode }}\n\
         if ($errText) {{ $outText += \"`n\" + $errText }}\n\
         Set-Content -Path $out -Value $outText -Encoding UTF8",
        out = out_path.display(),
        script = script_path.display(),
    );

    // Run the wrapper elevated: UAC prompt unless already admin (in which case
    // Start-Process -Verb RunAs does not prompt). EncodedCommand avoids all
    // nested-quoting problems.
    let launch = format!(
        "$p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -WindowStyle Hidden \
         -ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand','{enc}'; \
         if ($p.ExitCode -ne 0) {{ Set-Content -Path '{out}' -Value 'FAIL: elevated wrapper exited with code ' + $p.ExitCode -Encoding UTF8 }}",
        enc = encode_base64_utf16le(&wrapper),
        out = out_path.display(),
    );

    let result = tokio::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &launch])
        .output()
        .await;

    let outcome = match result {
        Ok(spawn) => {
            if !spawn.status.success() {
                let err = String::from_utf8_lossy(&spawn.stderr).to_string();
                let lower = err.to_lowercase();
                let msg = if lower.contains("cancel") || lower.contains("rejected") || lower.contains("dismissed") {
                    "Fix cancelled — UAC prompt declined".to_string()
                } else {
                    format!("Fix failed to launch: {err}")
                };
                let _ = tokio::fs::remove_file(&script_path).await;
                return Err(ScannerError::Unknown(msg));
            }
            // Read the captured script output (with a short defensive retry).
            let mut text = String::new();
            for _ in 0..20 {
                if let Ok(t) = tokio::fs::read_to_string(&out_path).await {
                    text = t;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            if text.is_empty() {
                "FAIL: no output captured from fix script".to_string()
            } else {
                text
            }
        }
        Err(e) => format!("FAIL: {e}"),
    };

    let _ = tokio::fs::remove_file(&script_path).await;
    let _ = tokio::fs::remove_file(&out_path).await;
    let _ = tokio::fs::remove_file(&err_path).await;

    let success = outcome.contains("DONE") && !outcome.lines().any(|l| l.starts_with("FAIL:"));
    Ok(FixOutcome {
        id: id.to_string(),
        success,
        output: outcome,
    })
}
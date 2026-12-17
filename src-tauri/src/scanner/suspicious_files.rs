use crate::types::{CheckResult, CheckStatus, Severity};
use std::path::{Path, PathBuf};

/// Local heuristic scan of high-risk locations (no signature engine).
/// Flags classic malware tricks: double extensions (invoice.pdf.exe),
/// script files in Temp/Startup, executables in Startup folders.

const DANGEROUS_SCRIPT_EXT: &[&str] = &["vbs", "vbe", "js", "jse", "wsf", "wsh", "bat", "cmd", "scr", "pif"];
const EXEC_EXT: &[&str] = &["exe", "scr", "com", "pif"];
const DOCUMENT_EXT: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "txt",
    "zip", "rar", "7z", "csv", "mp3", "mp4", "one",
];

const MAX_FILES: usize = 30_000;
const MAX_DEPTH: usize = 3;

/// True if the file name is a double-extension trick, e.g. "cv.doc.scr".
fn is_double_extension(name_lower: &str) -> bool {
    let parts: Vec<&str> = name_lower.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let last = parts[parts.len() - 1];
    EXEC_EXT.contains(&last) && parts[..parts.len() - 1].iter().any(|p| DOCUMENT_EXT.contains(p))
}

fn ext_of(path: &Path) -> Option<String> {
    path.extension().and_then(|e| e.to_str()).map(|e| e.to_lowercase())
}

/// Walk a directory (bounded depth/count) and collect findings.
/// kind: "startup" folders get stricter rules than temp/downloads.
fn scan_dir(dir: &Path, kind: &str, findings: &mut Vec<String>, scanned: &mut usize) {
    let mut stack: Vec<(PathBuf, usize)> = vec![(dir.to_path_buf(), 0)];
    while let Some((path, depth)) = stack.pop() {
        if *scanned >= MAX_FILES {
            return;
        }
        let entries = match std::fs::read_dir(&path) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            if *scanned >= MAX_FILES {
                return;
            }
            let ft = match entry.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if ft.is_dir() {
                if depth + 1 < MAX_DEPTH {
                    stack.push((entry.path(), depth + 1));
                }
                continue;
            }
            *scanned += 1;
            let name = entry.file_name().to_string_lossy().to_lowercase();
            let ext = ext_of(&entry.path());

            // 1. Double-extension trick anywhere
            if is_double_extension(&name) {
                findings.push(format!("[double-extension] {}", entry.path().display()));
                continue;
            }
            let ext = match ext {
                Some(e) => e,
                None => continue,
            };
            // 2. Scripts in startup / temp locations
            if DANGEROUS_SCRIPT_EXT.contains(&ext.as_str()) {
                match kind {
                    "startup" => findings.push(format!("[script-in-startup] {}", entry.path().display())),
                    "temp" => findings.push(format!("[script-in-temp] {}", entry.path().display())),
                    _ => {
                        if DANGEROUS_SCRIPT_EXT.contains(&ext.as_str()) && !["bat", "cmd"].contains(&ext.as_str()) {
                            findings.push(format!("[script-file] {}", entry.path().display()));
                        }
                    }
                }
                continue;
            }
            // 3. Executables in startup folders
            if kind == "startup" && EXEC_EXT.contains(&ext.as_str()) {
                findings.push(format!("[executable-in-startup] {}", entry.path().display()));
            }
        }
    }
}

pub async fn check() -> CheckResult {
    let result = |status: CheckStatus, severity: Severity, details: String, remediation: Option<&str>| CheckResult {
        id: "suspicious_files".to_string(),
        name: "Suspicious Files".to_string(),
        description: "Heuristic scan of high-risk locations for malware tricks (double extensions, scripts in Temp/Startup)".to_string(),
        severity,
        status,
        details,
        remediation: remediation.map(|s| s.to_string()),
    };

    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let profile = std::env::var("USERPROFILE").unwrap_or_default();
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    let common_start = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup".to_string();

    let mut findings: Vec<String> = Vec::new();
    let mut scanned = 0usize;

    let locations: Vec<(String, &str)> = vec![
        (format!(r"{}\Temp", local), "temp"),
        (format!(r"{}\Microsoft\Windows\INetCache", local), "temp"),
        (format!(r"{}\Downloads", profile), "downloads"),
        (format!(r"{}\Desktop", profile), "user"),
        (format!(r"{}\Documents", profile), "user"),
        (format!(r"{}\Microsoft\Windows\Start Menu\Programs\Startup", appdata), "startup"),
        (common_start, "startup"),
    ];

    for (dir, kind) in locations {
        let p = Path::new(&dir);
        if p.exists() {
            scan_dir(p, kind, &mut findings, &mut scanned);
        }
    }

    if findings.is_empty() {
        return result(
            CheckStatus::Passed,
            Severity::Info,
            format!("No suspicious files found — {} files examined in high-risk locations", scanned),
            None,
        );
    }

    // Startup findings and double extensions are high severity
    let high = findings
        .iter()
        .any(|f| f.starts_with("[double-extension]") || f.starts_with("[script-in-startup]") || f.starts_with("[executable-in-startup]"));

    let listed: Vec<String> = findings.iter().take(10).cloned().collect();
    let more = if findings.len() > 10 { format!(" (+{} more)", findings.len() - 10) } else { String::new() };
    let details = format!(
        "{} suspicious file(s) found among {} examined: {}{}",
        findings.len(),
        scanned,
        listed.join(" | "),
        more
    );

    if high {
        result(
            CheckStatus::Failed,
            Severity::High,
            details,
            Some("Double-extension files (e.g. invoice.pdf.exe) and scripts/executables in Startup are typical malware. Do NOT open them — delete them and run a full Windows Defender scan. Check Task Scheduler for entries pointing to these files"),
        )
    } else {
        result(
            CheckStatus::Warning,
            Severity::Medium,
            details,
            Some("Script files in Temp/Downloads folders are unusual — verify they belong to software you installed. Delete anything you did not put there, then run Windows Defender"),
        )
    }
}
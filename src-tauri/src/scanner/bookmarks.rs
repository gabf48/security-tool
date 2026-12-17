use crate::types::{CheckResult, CheckStatus, Severity};
use std::collections::HashSet;
use std::path::Path;

/// PRIVACY: bookmark URLs are read locally and NEVER sent anywhere.
/// They are matched against the URLhaus public malware-URL list, which is
/// downloaded once per scan and compared locally (hostname equality).

/// Lowercase hostname from a URL, without scheme/port/userinfo; strips a
/// leading "www.". Returns None for non http(s) URLs.
fn host_of(url: &str) -> Option<String> {
    let rest = if let Some(r) = url.strip_prefix("https://") {
        r
    } else if let Some(r) = url.strip_prefix("http://") {
        r
    } else {
        return None;
    };
    let hostport = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = hostport.rsplit('@').next().unwrap_or("");
    // strip :port (careful with IPv6 literal, rare in bookmarks)
    let host = if hostport.starts_with('[') {
        hostport
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    let host = host.to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    if host.is_empty() || !host.contains('.') {
        None
    } else {
        Some(host)
    }
}

/// Recursively collect http(s) URLs from a Chromium "Bookmarks" JSON value.
fn collect_chromium_urls(v: &serde_json::Value, out: &mut Vec<String>) {
    if let Some(u) = v.get("url").and_then(|x| x.as_str()) {
        if u.starts_with("http://") || u.starts_with("https://") {
            out.push(u.to_string());
        }
    }
    if let Some(children) = v.get("children").and_then(|x| x.as_array()) {
        for c in children {
            collect_chromium_urls(c, out);
        }
    }
}

/// All bookmark URLs from Chrome/Edge (Bookmarks JSON files in profile dirs).
fn chromium_bookmarks(user_data: &Path) -> Vec<String> {
    let mut urls = Vec::new();
    if let Ok(entries) = std::fs::read_dir(user_data) {
        for e in entries.flatten().take(12) {
            let path = e.path().join("Bookmarks");
            if let Ok(text) = std::fs::read_to_string(path) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                    if let Some(roots) = v.get("roots") {
                        collect_chromium_urls(roots, &mut urls);
                    }
                }
            }
        }
    }
    urls
}

/// All bookmark URLs from Firefox (places.sqlite). The file is copied to temp
/// because Firefox keeps it locked while running.
fn firefox_bookmarks(profiles_dir: &Path) -> Vec<String> {
    let mut urls = Vec::new();
    let tmp = std::env::temp_dir().join(format!("secscan_bookmarks_{}.sqlite", std::process::id()));
    if let Ok(entries) = std::fs::read_dir(profiles_dir) {
        for e in entries.flatten().take(12) {
            let src = e.path().join("places.sqlite");
            if !src.exists() {
                continue;
            }
            let _ = std::fs::remove_file(&tmp);
            if std::fs::copy(&src, &tmp).is_err() {
                continue;
            }
            if let Ok(conn) = rusqlite::Connection::open(&tmp) {
                // bookmark rows whose fk points at moz_places; folders have fk = NULL
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT DISTINCT p.url FROM moz_bookmarks b JOIN moz_places p ON b.fk = p.id",
                ) {
                    if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
                        for r in rows.flatten() {
                            if r.starts_with("http://") || r.starts_with("https://") {
                                urls.push(r);
                            }
                        }
                    }
                }
            }
            let _ = std::fs::remove_file(&tmp);
        }
    }
    urls
}

/// Download the URLhaus "recent online malware URLs" list and extract hostnames.
async fn urlhaus_bad_hosts() -> Option<HashSet<String>> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .user_agent("security-tool/1.0")
        .build()
        .ok()?;
    let resp = client
        .get("https://urlhaus.abuse.ch/downloads/text_recent/")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let text = resp.text().await.ok()?;
    let mut hosts = HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(h) = host_of(line) {
            hosts.insert(h);
        }
    }
    if hosts.is_empty() {
        None
    } else {
        Some(hosts)
    }
}

pub async fn check() -> CheckResult {
    let result = |status: CheckStatus, severity: Severity, details: String, remediation: Option<&str>| CheckResult {
        id: "bookmarks".to_string(),
        name: "Bookmark Safety".to_string(),
        description: "Bookmarks in Chrome/Edge/Firefox matched against the URLhaus malware list (checked locally)".to_string(),
        severity,
        status,
        details,
        remediation: remediation.map(|s| s.to_string()),
    };

    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let appdata = std::env::var("APPDATA").unwrap_or_default();

    let mut all_urls: Vec<String> = Vec::new();
    let mut found_any = false;
    for base in [
        format!(r"{}\Google\Chrome\User Data", local),
        format!(r"{}\Microsoft\Edge\User Data", local),
    ] {
        let p = Path::new(&base);
        if p.exists() {
            found_any = true;
            all_urls.extend(chromium_bookmarks(p));
        }
    }
    let ff = Path::new(&appdata).join("Mozilla").join("Firefox").join("Profiles");
    if ff.exists() {
        found_any = true;
        all_urls.extend(firefox_bookmarks(&ff));
    }

    if !found_any {
        return result(
            CheckStatus::Passed,
            Severity::Info,
            "No supported browsers found (Chrome, Edge or Firefox)".to_string(),
            None,
        );
    }

    // Deduplicate hosts
    let mut bookmark_hosts: HashSet<String> = HashSet::new();
    for u in &all_urls {
        if let Some(h) = host_of(u) {
            bookmark_hosts.insert(h);
        }
    }

    if bookmark_hosts.is_empty() {
        return result(
            CheckStatus::Passed,
            Severity::Info,
            "No web bookmarks found in installed browsers".to_string(),
            None,
        );
    }

    let total = bookmark_hosts.len();
    let bad_hosts = match urlhaus_bad_hosts().await {
        Some(h) => h,
        None => {
            return result(
                CheckStatus::Passed,
                Severity::Info,
                format!(
                    "{} bookmark domains collected, but the URLhaus malware list could not be downloaded — no check performed",
                    total
                ),
                None,
            );
        }
    };

    let flagged: Vec<String> = bookmark_hosts.iter().filter(|h| bad_hosts.contains(*h)).cloned().collect();
    if flagged.is_empty() {
        result(
            CheckStatus::Passed,
            Severity::Info,
            format!("All {} bookmark domains are clear of the URLhaus malware list", total),
            None,
        )
    } else {
        let list = flagged
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let more = if flagged.len() > 10 { format!(" (+{} more)", flagged.len() - 10) } else { String::new() };
        result(
            CheckStatus::Failed,
            Severity::High,
            format!(
                "{} bookmark domain(s) reported as malware-distributing by URLhaus: {}{}",
                flagged.len(),
                list,
                more
            ),
            Some("Remove these bookmarks immediately and do NOT visit them — they distribute malware. Scan the PC with Windows Defender Offline and check browser extensions for unwanted add-ons"),
        )
    }
}
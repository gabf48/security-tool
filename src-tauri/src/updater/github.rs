use crate::error::Result;
use crate::main::UpdateInfo;
use reqwest::Client;
use serde::Deserialize;

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    name: String,
    body: Option<String>,
    published_at: String,
    assets: Vec<GitHubAsset>,
    prerelease: bool,
    draft: bool,
}

#[derive(Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
    size: u64,
    content_type: String,
}

pub async fn fetch_latest_release(repo: &str) -> Result<Option<UpdateInfo>> {
    if repo.is_empty() || repo == "yourorg/security-tool" {
        return Ok(None);
    }

    let client = Client::new();
    let url = format!("https://api.github.com/repos/{}/releases/latest", repo);

    let response = client
        .get(&url)
        .header("User-Agent", "Security-Scanner")
        .header("Accept", "application/vnd.github.v3+json")
        .send()
        .await?;

    if !response.status().is_success() {
        return Ok(None);
    }

    let release: GitHubRelease = response.json().await?;

    if release.prerelease || release.draft {
        return Ok(None);
    }

    // Find the Windows executable asset
    let asset = release.assets.iter()
        .find(|a| a.name.ends_with(".exe") || a.name.ends_with(".msi"))
        .or_else(|| release.assets.first());

    let download_url = asset.map(|a| a.browser_download_url.clone()).unwrap_or_default();

    Ok(Some(UpdateInfo {
        version: release.tag_name.trim_start_matches('v').to_string(),
        notes: release.body.unwrap_or_default(),
        release_date: release.published_at,
        download_url,
    }))
}

pub fn verify_signature(file_path: &str, public_key: &str) -> Result<bool> {
    // Placeholder for signature verification
    // In production, use minisign or similar to verify the binary signature
    Ok(true)
}
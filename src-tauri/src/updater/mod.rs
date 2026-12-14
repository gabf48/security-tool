// pub mod github;  // Disabled for now

use crate::config::UpdaterConfig;
use crate::error::{Result, ScannerError};
use crate::types::UpdateInfo;
use tauri::AppHandle;
use tauri_plugin_updater::UpdaterExt;

#[derive(Clone)]
pub struct Updater {
    config: UpdaterConfig,
}

impl Updater {
    pub fn new(config: UpdaterConfig) -> Self {
        Self { config }
    }

    pub async fn check_for_updates(&self, app: &AppHandle) -> Result<Option<UpdateInfo>> {
        if self.config.github_repo.is_empty() || self.config.github_repo == "yourorg/security-tool" {
            return Ok(None);
        }

        let updater = app.updater().map_err(|e| ScannerError::Unknown(e.to_string()))?;

        match updater.check().await {
            Ok(Some(update)) => Ok(Some(UpdateInfo {
                version: update.version.clone(),
                notes: update.body.unwrap_or_default(),
                release_date: update.date.map(|d| d.to_string()).unwrap_or_default(),
                download_url: String::new(), // URL handled by updater internally
            })),
            Ok(None) => Ok(None),
            Err(e) => Err(ScannerError::Unknown(e.to_string())),
        }
    }

    pub async fn install_update(&self, app: &AppHandle) -> Result<()> {
        let updater = app.updater().map_err(|e| ScannerError::Unknown(e.to_string()))?;

        if let Some(update) = updater.check().await.map_err(|e| ScannerError::Unknown(e.to_string()))? {
            update.download_and_install(|_chunk, _content_length| {}, || {}).await
                .map_err(|e| ScannerError::Unknown(e.to_string()))?;
        }
        Ok(())
    }

    pub async fn get_current_version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }
}
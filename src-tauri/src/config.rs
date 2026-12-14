use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub email: EmailConfig,
    pub scan: ScanConfig,
    pub updater: UpdaterConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailConfig {
    pub enabled: bool,
    pub smtp_server: String,
    pub smtp_port: u16,
    pub username: String,
    pub password: String,
    pub from: String,
    pub to: Vec<String>,
    pub use_tls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    pub check_windows_updates: bool,
    pub check_bitlocker: bool,
    pub check_defender: bool,
    pub check_firewall: bool,
    pub check_uac: bool,
    pub check_smbv1: bool,
    pub check_services: bool,
    pub check_audit: bool,
    pub check_passwords: bool,
    pub check_registry: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdaterConfig {
    pub github_repo: String,
    pub check_interval_hours: u64,
    pub auto_download: bool,
    pub auto_check_on_startup: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            email: EmailConfig {
                enabled: false,
                smtp_server: "smtp.gmail.com".to_string(),
                smtp_port: 587,
                username: "".to_string(),
                password: "".to_string(),
                from: "Security Scanner <noreply@localhost>".to_string(),
                to: vec!["admin@localhost".to_string()],
                use_tls: true,
            },
            scan: ScanConfig {
                check_windows_updates: true,
                check_bitlocker: true,
                check_defender: true,
                check_firewall: true,
                check_uac: true,
                check_smbv1: true,
                check_services: true,
                check_audit: true,
                check_passwords: true,
                check_registry: true,
            },
            updater: UpdaterConfig {
                github_repo: "yourorg/security-tool".to_string(),
                check_interval_hours: 24,
                auto_download: true,
                auto_check_on_startup: true,
            },
        }
    }
}

impl AppConfig {
    pub fn load() -> Result<Self> {
        let path = Self::config_path();
        if !path.exists() {
            return Ok(Self::default());
        }

        let content = std::fs::read_to_string(&path)?;
        let config: Self = toml::from_str(&content)?;
        Ok(config)
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::config_path();
        std::fs::create_dir_all(path.parent().unwrap())?;
        let content = toml::to_string_pretty(self)?;
        std::fs::write(&path, content)?;
        Ok(())
    }

    fn config_path() -> PathBuf {
        dirs::config_dir()
            .unwrap_or_else(|| std::env::temp_dir())
            .join("security-scanner")
            .join("config.toml")
    }

    pub fn config_dir() -> PathBuf {
        dirs::config_dir()
            .unwrap_or_else(|| std::env::temp_dir())
            .join("security-scanner")
    }
}
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub email: EmailConfig,
    pub scan: ScanConfig,
    pub updater: UpdaterConfig,
    #[serde(default)]
    pub supabase: SupabaseConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupabaseConfig {
    pub url: String,
    pub anon_key: String,
}

impl Default for SupabaseConfig {
    fn default() -> Self {
        Self {
            url: "https://exihlguqhxdnegbbnmww.supabase.co".to_string(),
            anon_key: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImV4aWhsZ3VxaHhkbmVnYmJubXd3Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3NzA5OTU5MzgsImV4cCI6MjA4NjU3MTkzOH0.Hwv-qsO9Y5lXAI7YweFFc1BWhJMICPe9ELib7aFrJY4".to_string(),
        }
    }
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
    pub check_rdp: bool,
    pub check_secureboot: bool,
    pub check_smb_hardening: bool,
    pub check_wifi: bool,
    pub check_account_hardening: bool,
    pub check_smartscreen: bool,
    pub check_autorun: bool,
    pub check_ntlm: bool,
    pub check_listening_ports: bool,
    #[serde(default = "default_true")]
    pub check_browsers: bool,
    #[serde(default = "default_true")]
    pub check_bookmarks: bool,
    #[serde(default = "default_true")]
    pub check_suspicious_files: bool,
    #[serde(default = "default_true")]
    pub check_hidden_persistence: bool,
}

fn default_true() -> bool {
    true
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
                enabled: true,
                smtp_server: "smtp.gmail.com".to_string(),
                smtp_port: 587,
                username: "".to_string(),
                password: "".to_string(),
                from: "Security Scanner <noreply@localhost>".to_string(),
                to: vec![],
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
                check_rdp: true,
                check_secureboot: true,
                check_smb_hardening: true,
                check_wifi: true,
                check_account_hardening: true,
                check_smartscreen: true,
                check_autorun: true,
                check_ntlm: true,
                check_listening_ports: true,
                check_browsers: true,
                check_bookmarks: true,
                check_suspicious_files: true,
                check_hidden_persistence: true,
            },
            updater: UpdaterConfig {
                github_repo: "yourorg/security-tool".to_string(),
                check_interval_hours: 24,
                auto_download: true,
                auto_check_on_startup: true,
            },
            supabase: SupabaseConfig::default(),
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
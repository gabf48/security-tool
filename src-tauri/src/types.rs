use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub timestamp: String,
    pub computer_name: String,
    pub user_name: String,
    pub tool_version: String,
    pub duration_ms: u64,
    pub checks: Vec<CheckResult>,
    pub summary: ScanSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub name: String,
    pub description: String,
    pub severity: Severity,
    pub status: CheckStatus,
    pub details: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Passed,
    Failed,
    Warning,
    Skipped,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub warnings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub version: String,
    pub notes: String,
    pub release_date: String,
    pub download_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanHistoryEntry {
    pub id: String,
    pub timestamp: String,
    pub computer_name: String,
    pub summary: ScanSummary,
    pub duration_ms: u64,
}

impl ScanHistoryEntry {
    pub async fn load_all() -> anyhow::Result<Vec<Self>> {
        let path = dirs::data_dir()
            .unwrap_or_else(|| std::env::temp_dir())
            .join("security-scanner")
            .join("history.json");

        if !path.exists() {
            return Ok(Vec::new());
        }

        let content = tokio::fs::read_to_string(&path).await?;
        let entries: Vec<Self> = serde_json::from_str(&content)?;
        Ok(entries)
    }

    pub async fn save_entry(&self) -> anyhow::Result<()> {
        let mut entries = Self::load_all().await?;
        entries.insert(0, self.clone());
        entries.truncate(50);

        let path = dirs::data_dir()
            .unwrap_or_else(|| std::env::temp_dir())
            .join("security-scanner")
            .join("history.json");

        tokio::fs::create_dir_all(path.parent().unwrap()).await?;
        tokio::fs::write(&path, serde_json::to_string_pretty(&entries)?).await?;
        Ok(())
    }
}
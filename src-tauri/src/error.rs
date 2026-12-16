use thiserror::Error;

#[derive(Error, Debug)]
pub enum ScannerError {
    #[error("WMI query failed: {0}")]
    WmiError(String),

    #[error("PowerShell execution failed: {0}")]
    PowerShellError(String),

    #[error("Registry access failed: {0}")]
    RegistryError(String),

    #[error("Service query failed: {0}")]
    ServiceError(String),

    #[error("Permission denied: {0}")]
    PermissionDenied(String),

    #[error("Not supported on this Windows version: {0}")]
    Unsupported(String),

    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    JsonError(#[from] serde_json::Error),

    #[error("TOML error: {0}")]
    TomlError(#[from] toml::ser::Error),

    #[error("Parse error: {0}")]
    ParseError(String),

    #[error("Unknown error: {0}")]
    Unknown(String),

    #[error("Supabase error: {0}")]
    SupabaseError(String),

    #[error("Anyhow error: {0}")]
    AnyhowError(#[from] anyhow::Error),
}

pub type Result<T> = std::result::Result<T, ScannerError>;
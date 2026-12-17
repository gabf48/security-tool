pub mod template;

use crate::config::EmailConfig;
use crate::error::Result;
use crate::types::ScanResult;
use crate::reporter::template::generate_report;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Message, SmtpTransport, Transport};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

#[derive(Clone)]
pub struct Reporter {
    config: Arc<Mutex<EmailConfig>>,
}

impl Reporter {
    pub fn new(config: EmailConfig) -> Self {
        Self { config: Arc::new(Mutex::new(config)) }
    }

    /// Update the email settings at runtime (called when settings are saved).
    pub async fn update_config(&self, config: EmailConfig) {
        *self.config.lock().await = config;
    }

    pub async fn send_report(&self, scan_result: &ScanResult) -> Result<()> {
        let config = self.config.lock().await.clone();

        if !config.enabled {
            return Ok(());
        }

        if config.to.is_empty() {
            tracing::warn!("Email reporting enabled but no recipients configured — skipping send");
            return Ok(());
        }

        let (html_body, text_body) = generate_report(scan_result);

        let mut builder = Message::builder()
            .from(config.from.parse::<lettre::message::Mailbox>().map_err(|e| crate::error::ScannerError::Unknown(e.to_string()))?);

        for addr in &config.to {
            builder = builder.to(addr.parse::<lettre::message::Mailbox>().map_err(|e| crate::error::ScannerError::Unknown(e.to_string()))?);
        }

        let email = builder
            .subject(format!(
                "[Security Scan] {} - {} Issue(s) Found - {}",
                scan_result.computer_name,
                scan_result.summary.failed + scan_result.summary.warnings,
                scan_result.timestamp.split(' ').next().unwrap_or("")
            ))
            .multipart(
                lettre::message::MultiPart::alternative()
                    .singlepart(
                        lettre::message::SinglePart::builder()
                            .header(lettre::message::header::ContentType::TEXT_PLAIN)
                            .body(text_body)
                    )
                    .singlepart(
                        lettre::message::SinglePart::builder()
                            .header(lettre::message::header::ContentType::TEXT_HTML)
                            .body(html_body)
                    )
            )
            .map_err(|e| crate::error::ScannerError::Unknown(e.to_string()))?;

        let creds = Credentials::new(
            config.username.clone(),
            config.password.clone()
        );

        let mailer = if config.use_tls && config.smtp_port == 465 {
            // Implicit TLS (SMTPS) — TLS from the first byte
            SmtpTransport::relay(&config.smtp_server)
                .map_err(|e| crate::error::ScannerError::Unknown(e.to_string()))?
                .port(config.smtp_port)
                .credentials(creds)
                .timeout(Some(Duration::from_secs(30)))
                .build()
        } else if config.use_tls {
            // STARTTLS upgrade on the submission port (587)
            SmtpTransport::starttls_relay(&config.smtp_server)
                .map_err(|e| crate::error::ScannerError::Unknown(e.to_string()))?
                .port(config.smtp_port)
                .credentials(creds)
                .timeout(Some(Duration::from_secs(30)))
                .build()
        } else {
            SmtpTransport::builder_dangerous(&config.smtp_server)
                .port(config.smtp_port)
                .credentials(creds)
                .timeout(Some(Duration::from_secs(30)))
                .build()
        };

        mailer.send(&email)
            .map_err(|e| crate::error::ScannerError::Unknown(e.to_string()))?;

        Ok(())
    }

    pub async fn save_report(&self, scan_result: &ScanResult) -> Result<PathBuf> {
        use std::fs;
        let (html_body, _) = generate_report(scan_result);

        let dir = dirs::data_dir()
            .unwrap_or_else(|| std::env::temp_dir())
            .join("security-scanner")
            .join("reports");

        fs::create_dir_all(&dir)?;

        let filename = format!("scan-report-{}-{}.html",
            scan_result.computer_name.replace(' ', "-"),
            scan_result.timestamp.replace(':', "-").replace(' ', "_"));

        let path = dir.join(filename);
        fs::write(&path, html_body)?;

        Ok(path)
    }
}
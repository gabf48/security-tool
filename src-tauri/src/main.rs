mod config;
mod error;
mod fixer;
mod scanner;
mod reporter;
mod types;
mod updater;
mod supabase;
mod gmail;

use std::sync::Arc;
use tauri::Manager;
use tokio::sync::Mutex;
use tauri_plugin_notification::NotificationExt;

use config::AppConfig;
use scanner::Scanner;
use reporter::Reporter;
use supabase::SupabaseClient;
use types::{ScanResult, UpdateInfo, ScanHistoryEntry};
use updater::Updater;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Mutex<AppConfig>>,
    pub scanner: Scanner,
    pub reporter: Reporter,
    pub updater: Updater,
    pub supabase: SupabaseClient,
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let config = AppConfig::load().unwrap_or_default();
            let scan_config = config.scan.clone();
            let email_config = config.email.clone();
            let updater_config = config.updater.clone();
            let supabase_config = config.supabase.clone();

            let scanner = Scanner::new(Arc::new(Mutex::new(scan_config)));
            let reporter = Reporter::new(email_config);
            let updater = Updater::new(updater_config);
            let supabase = SupabaseClient::new(supabase_config.url, supabase_config.anon_key);

            let state = AppState {
                config: Arc::new(Mutex::new(config)),
                scanner,
                reporter,
                updater,
                supabase,
            };

            app.manage(state);

            // Check for updates on startup
            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;
                if let Err(e) = check_for_updates_background(app_handle).await {
                    tracing::warn!("Background update check failed: {}", e);
                }
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::start_scan,
            commands::email_report,
            commands::save_report,
            commands::generate_report_html,
            commands::check_updates,
            commands::install_update,
            commands::get_config,
            commands::save_config,
            commands::get_scan_history,
            commands::open_log_file,
            commands::open_link,
            commands::get_version,
            // Auth
            commands::auth_sign_in,
            commands::auth_sign_up,
            commands::auth_get_user,
            commands::auth_get_profile,
            // Scans
            commands::scan_save,
            commands::scan_get_my,
            commands::scan_get_all,
            // Admin
            commands::admin_get_users,
            // Auto-fix
            commands::fix_get_fixes,
            commands::fix_apply,
            // Gmail audit
            commands::gmail_set_user,
            commands::gmail_set_client_id,
            commands::gmail_get_client_id,
            commands::gmail_status,
            commands::gmail_connect,
            commands::gmail_disconnect,
            commands::gmail_audit,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

async fn check_for_updates_background(app: tauri::AppHandle) -> Result<(), Box<dyn std::error::Error>> {
    use tauri_plugin_updater::UpdaterExt;
    if let Some(update) = app.updater()?.check().await? {
        // Show notification that update is available
        let _ = app.notification()
            .builder()
            .title("Update Available")
            .body(&format!("Version {} is available. Click to update.", update.version))
            .show();
    }
    Ok(())
}

mod commands {
    use super::*;
    use tauri::State;

    #[tauri::command]
    pub async fn start_scan(
        state: State<'_, AppState>,
        app: tauri::AppHandle,
    ) -> Result<ScanResult, String> {
        let result = state.scanner.run_full_scan(&app).await.map_err(|e| e.to_string())?;

        // Auto-send email report after scan if enabled in config
        let email_enabled = { state.config.lock().await.email.enabled };
        if email_enabled {
            let reporter = state.reporter.clone();
            let scan_for_email = result.clone();
            tauri::async_runtime::spawn(async move {
                match reporter.send_report(&scan_for_email).await {
                    Ok(_) => tracing::info!("Email report sent automatically after scan"),
                    Err(e) => tracing::warn!("Auto email report failed: {}", e),
                }
            });
        }

        Ok(result)
    }

    #[tauri::command]
    pub async fn email_report(scan_result: ScanResult, state: State<'_, AppState>) -> Result<(), String> {
        state.reporter.send_report(&scan_result).await.map_err(|e| e.to_string())
    }

    #[tauri::command]
    pub async fn save_report(scan_result: ScanResult, state: State<'_, AppState>) -> Result<String, String> {
        state.reporter
            .save_report(&scan_result)
            .await
            .map(|p| p.to_string_lossy().to_string())
            .map_err(|e| e.to_string())
    }

    /// Generate the full HTML scan report in memory (used to attach it to
    /// the developer-notification email).
    #[tauri::command]
    pub fn generate_report_html(scan_result: ScanResult) -> Result<String, String> {
        let (html, _) = reporter::template::generate_report(&scan_result);
        Ok(html)
    }

    #[tauri::command]
    pub async fn check_updates(state: State<'_, AppState>, app: tauri::AppHandle) -> Result<Option<UpdateInfo>, String> {
        state.updater.check_for_updates(&app).await.map_err(|e| e.to_string())
    }

    #[tauri::command]
    pub async fn install_update(state: State<'_, AppState>, app: tauri::AppHandle) -> Result<(), String> {
        state.updater.install_update(&app).await.map_err(|e| e.to_string())
    }

    #[tauri::command]
    pub async fn get_config(state: State<'_, AppState>) -> Result<AppConfig, String> {
        let config = state.config.lock().await;
        Ok(config.clone())
    }

    #[tauri::command]
    pub async fn save_config(config: AppConfig, state: State<'_, AppState>) -> Result<(), String> {
        config.save().map_err(|e| e.to_string())?;
        *state.config.lock().await = config.clone();
        state.scanner.update_config(config.scan).await;
        state.reporter.update_config(config.email).await;
        Ok(())
    }

    #[tauri::command]
    pub async fn get_scan_history() -> Result<Vec<ScanHistoryEntry>, String> {
        Ok(ScanHistoryEntry::load_all().await.unwrap_or_default())
    }

    #[tauri::command]
    pub async fn open_log_file() -> Result<(), String> {
        tauri_plugin_opener::open_path(std::env::temp_dir().join("security-scanner.log"), None::<&str>)
            .map_err(|e| e.to_string())
    }

    /// Open an external link in the default browser.
    /// Only whitelisted https origins are allowed (project pages / repo).
    #[tauri::command]
    pub fn open_link(url: String) -> Result<(), String> {
        let ok = url.starts_with("https://gabf48.github.io/")
            || url.starts_with("https://github.com/gabf48/");
        if !ok {
            return Err("Link not allowed".to_string());
        }
        tauri_plugin_opener::open_url(&url, None::<&str>)
            .map_err(|e| e.to_string())
    }

    #[tauri::command]
    pub fn get_version() -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    // ===== AUTH COMMANDS =====
    #[tauri::command]
    pub async fn auth_sign_in(email: String, password: String, state: State<'_, AppState>) -> std::result::Result<supabase::AuthResponse, String> {
        state.supabase.sign_in(&email, &password).await.map_err(|e| e.to_string())
    }

    #[tauri::command]
    pub async fn auth_sign_up(email: String, password: String, state: State<'_, AppState>) -> std::result::Result<supabase::AuthResponse, String> {
        state.supabase.sign_up(&email, &password).await.map_err(|e| e.to_string())
    }

    #[tauri::command]
    pub async fn auth_get_user(access_token: String, state: State<'_, AppState>) -> std::result::Result<supabase::User, String> {
        state.supabase.get_user(&access_token).await.map_err(|e| e.to_string())
    }

    #[tauri::command]
    pub async fn auth_get_profile(access_token: String, state: State<'_, AppState>) -> std::result::Result<supabase::Profile, String> {
        let user = state.supabase.get_user(&access_token).await.map_err(|e| e.to_string())?;
        state.supabase.get_profile(&access_token, &user.id).await.map_err(|e| e.to_string())
    }

    // ===== SCAN COMMANDS =====
    #[tauri::command]
    pub async fn scan_save(access_token: String, scan: ScanResult, state: State<'_, AppState>) -> std::result::Result<String, String> {
        let user = state.supabase.get_user(&access_token).await.map_err(|e| e.to_string())?;
        state.supabase.save_scan(&access_token, &scan, &user.id).await.map_err(|e| e.to_string())
    }

    #[tauri::command]
    pub async fn scan_get_my(access_token: String, state: State<'_, AppState>) -> std::result::Result<Vec<supabase::ScanRecord>, String> {
        let user = state.supabase.get_user(&access_token).await.map_err(|e| e.to_string())?;
        state.supabase.get_my_scans(&access_token, &user.id).await.map_err(|e| e.to_string())
    }

    #[tauri::command]
    pub async fn scan_get_all(access_token: String, state: State<'_, AppState>) -> std::result::Result<Vec<supabase::ScanRecord>, String> {
        // Admin check is done via RLS policy in Supabase
        state.supabase.get_all_scans(&access_token).await.map_err(|e| e.to_string())
    }

    #[tauri::command]
    pub async fn admin_get_users(access_token: String, state: State<'_, AppState>) -> std::result::Result<Vec<supabase::UserProfile>, String> {
        state.supabase.get_all_users(&access_token).await.map_err(|e| e.to_string())
    }

    // ===== AUTO-FIX COMMANDS =====
    /// List all checks that have an automatic fix (id + description + risk).
    #[tauri::command]
    pub fn fix_get_fixes() -> Vec<fixer::FixInfo> {
        fixer::fixable_fixes()
    }

    /// Apply the automatic fix for one check. May show a UAC prompt.
    #[tauri::command]
    pub async fn fix_apply(id: String) -> Result<fixer::FixOutcome, String> {
        fixer::apply_fix(&id).await.map_err(|e| e.to_string())
    }

    // ===== GMAIL AUDIT COMMANDS =====
    #[tauri::command]
    pub fn gmail_set_user(user_id: String) {
        gmail::set_current_user(&user_id);
    }

    #[tauri::command]
    pub fn gmail_set_client_id(client_id: String) -> std::result::Result<(), String> {
        gmail::set_client_id(&client_id)
    }

    #[tauri::command]
    pub fn gmail_get_client_id() -> String {
        gmail::get_client_id()
    }

    #[tauri::command]
    pub fn gmail_status() -> gmail::GmailStatus {
        gmail::status()
    }

    #[tauri::command]
    pub async fn gmail_connect() -> std::result::Result<String, String> {
        gmail::connect().await
    }

    #[tauri::command]
    pub fn gmail_disconnect() {
        gmail::disconnect();
    }

    #[tauri::command]
    pub async fn gmail_audit() -> std::result::Result<gmail::GmailAuditReport, String> {
        gmail::audit().await
    }
}

fn main() {
    run();
}
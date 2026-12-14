mod config;
mod error;
mod scanner;
mod reporter;
mod types;
mod updater;

use std::sync::Arc;
use tauri::Manager;
use tokio::sync::Mutex;
use tauri_plugin_notification::NotificationExt;

use config::AppConfig;
use scanner::Scanner;
use reporter::Reporter;
use types::{ScanResult, UpdateInfo, ScanHistoryEntry};
use updater::Updater;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Mutex<AppConfig>>,
    pub scanner: Scanner,
    pub reporter: Reporter,
    pub updater: Updater,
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

            let scanner = Scanner::new(Arc::new(Mutex::new(scan_config)));
            let reporter = Reporter::new(email_config);
            let updater = Updater::new(updater_config);

            let state = AppState {
                config: Arc::new(Mutex::new(config)),
                scanner,
                reporter,
                updater,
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
            commands::check_updates,
            commands::install_update,
            commands::get_config,
            commands::save_config,
            commands::get_scan_history,
            commands::open_log_file,
            commands::get_version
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
    pub async fn start_scan(state: State<'_, AppState>) -> Result<ScanResult, String> {
        state.scanner.run_full_scan().await.map_err(|e| e.to_string())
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
        *state.config.lock().await = config;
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

    #[tauri::command]
    pub fn get_version() -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }
}

fn main() {
    run();
}
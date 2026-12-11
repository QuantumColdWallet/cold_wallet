//! Punto de entrada de la GUI de Quantum Cold Wallet.
//!
//! Arquitectura: Tauri 2 orquesta, Yew renderiza, y `qwallet-testnet` es un
//! sidecar. La GUI no implementa criptografía ni toca claves: solo valida
//! entradas, llama al sidecar y persiste metadatos en SQLite.

mod commands;
mod error;
mod sidecar;
mod state;

use state::AppState;
use tauri::Manager;

pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,cold_wallet_gui_lib=debug".into()),
        )
        .init();

    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .setup(|app| {
            let data_dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&data_dir)?;
            let state = AppState::new(&data_dir.join("cold_wallet.db"))?;
            tracing::info!(?data_dir, "estado inicializado");
            app.manage(state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::version,
            commands::list_wallets,
            commands::create_wallet,
            commands::import_wallet,
            commands::receive_address,
            commands::balance,
            commands::run_monitor,
            commands::qr_svg,
            commands::qr::qr_static,
            commands::prepare_signature,
            commands::verify_signature,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

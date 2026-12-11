//! Ejecución del sidecar `qwallet-testnet`.
//!
//! Se usa la API de sidecars de `tauri-plugin-shell` y no `std::process`:
//! en una app empaquetada el binario vive junto al ejecutable con el sufijo del
//! target triple, y solo esta API resuelve esa ruta.

use std::time::Duration;

use tauri::AppHandle;
use tauri_plugin_shell::ShellExt;

use crate::error::AppError;

/// Tope de tiempo por invocación. `receive` y `balance` hacen red; `monitor`
/// consulta varias cadenas, así que el margen es amplio.
const TIMEOUT: Duration = Duration::from_secs(180);

pub async fn run(app: &AppHandle, program: &str, args: &[String]) -> Result<String, AppError> {
    let cmd = app
        .shell()
        .sidecar(program)
        .map_err(|e| AppError::Sidecar(format!("sidecar {program}: {e}")))?
        .args(args);

    let output = tokio::time::timeout(TIMEOUT, cmd.output())
        .await
        .map_err(|_| AppError::Sidecar(format!("{program}: tiempo de espera agotado")))?
        .map_err(|e| AppError::Sidecar(format!("{program}: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let msg = stderr.trim();
        return Err(AppError::Sidecar(format!(
            "{program}: {}",
            if msg.is_empty() { "falló sin mensaje" } else { msg }
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

//! Comandos IPC expuestos a la UI.
//!
//! Reglas: nada de `unwrap()` sobre datos de entrada, cada argumento se valida
//! antes de llegar al sidecar, y el sidecar se invoca solo con argumentos
//! construidos aquí (nunca una lista arbitraria desde el frontend).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State};
use tauri_plugin_shell::process::CommandEvent;
use tauri_plugin_shell::ShellExt;

use crate::error::{AppError, AppResult};
use crate::sidecar;
use crate::state::AppState;

pub mod qr;

const SIDECAR: &str = "qwallet-testnet";

/// Redes que la GUI ofrece. Cualquier otra se rechaza: el CLI acepta más, pero
/// la GUI solo expone las del programa de testnet.
pub const NETWORKS: [&str; 4] = [
    "bitcoin-quantum-testnet",
    "bitcoin-testnet4",
    "ethereum-sepolia",
    "solana-devnet",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletRow {
    pub id: i64,
    pub name: String,
    pub path: String,
    pub created_at: i64,
    pub network: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressView {
    pub address: String,
    pub network: String,
    pub faucet: Option<String>,
    pub explorer: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BalanceView {
    pub address: String,
    pub amount: String,
    pub raw: String,
}

/// Lo que la UI muestra tras preparar una firma (modo D: archivo + copia-pega).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingIntentView {
    pub path: String,
    pub message: String,
    pub wallet: String,
    /// Comando exacto que el usuario debe ejecutar en el dispositivo con la seed.
    pub command: String,
}

/// Contenido de `intents/pending_signature.json`. Es una intención, no una
/// autorización: no lleva firma y cualquiera puede leerla.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingIntent {
    pub version: u32,
    pub message: String,
    pub wallet: String,
    pub created_at: i64,
}

/// Resultado de verificar una firma con la clave pública.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyView {
    pub valid: bool,
    pub detail: String,
    /// Ruta del registro guardado cuando la firma es válida.
    pub saved: Option<String>,
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn validate_name(name: &str) -> AppResult<()> {
    if name.is_empty() || name.len() > 48 {
        return Err(AppError::Invalid(
            "el nombre debe tener entre 1 y 48 caracteres".into(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(AppError::Invalid(
            "solo letras, números, guion y guion bajo".into(),
        ));
    }
    Ok(())
}

fn validate_network(network: &str) -> AppResult<()> {
    if NETWORKS.contains(&network) {
        Ok(())
    } else {
        Err(AppError::Invalid(format!("red no soportada: {network}")))
    }
}

fn validate_wallet_path(path: &str) -> AppResult<()> {
    if path.is_empty() {
        return Err(AppError::Invalid("wallet vacía".into()));
    }
    if !std::path::Path::new(path).is_dir() {
        return Err(AppError::NotFound(format!("no existe la wallet {path}")));
    }
    Ok(())
}

/// Valida una seed hex: exactamente 96 caracteres (48 bytes), solo 0-9a-f.
fn validate_seed_hex(seed: &str) -> AppResult<()> {
    if seed.len() != 96 {
        return Err(AppError::Invalid(format!(
            "la seed debe tener 96 caracteres hex (48 bytes), tiene {}",
            seed.len()
        )));
    }
    if !seed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::Invalid(
            "la seed solo admite caracteres hexadecimales 0-9a-f".into(),
        ));
    }
    Ok(())
}

/// Mensaje a firmar: texto libre del usuario, no se interpreta. Se acota para
/// que quepa en un argv y en el JSON de la intención.
fn validate_message(message: &str) -> AppResult<()> {
    if message.trim().is_empty() {
        return Err(AppError::Invalid("el mensaje está vacío".into()));
    }
    if message.len() > 2048 {
        return Err(AppError::Invalid("el mensaje supera 2048 bytes".into()));
    }
    if message
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(AppError::Invalid(
            "el mensaje contiene caracteres de control".into(),
        ));
    }
    Ok(())
}

/// Valida y normaliza un argumento hex (firma o clave pública).
fn validate_hex_arg(value: &str, label: &str, max_chars: usize) -> AppResult<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(AppError::Invalid(format!("{label} vacía")));
    }
    if trimmed.len() > max_chars {
        return Err(AppError::Invalid(format!(
            "{label} demasiado larga ({} > {max_chars} caracteres)",
            trimmed.len()
        )));
    }
    if !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::Invalid(format!(
            "{label} debe ser hexadecimal 0-9a-f"
        )));
    }
    Ok(trimmed.to_string())
}

/// Comilla para un shell POSIX: el comando que se muestra al usuario incluye
/// su ruta y su mensaje, así que un `'` no puede romperlo.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// La wallet del flujo de firma tiene que estar registrada en la BD: la UI solo
/// ofrece las que ya conoce, y esto lo hace cumplir en el borde.
async fn require_registered_wallet(state: &AppState, path: &str) -> AppResult<()> {
    let db = state.db.lock().await;
    let count: i64 = db.query_row(
        "SELECT COUNT(*) FROM wallets WHERE path = ?1",
        [path],
        |row| row.get(0),
    )?;
    if count == 0 {
        return Err(AppError::Invalid(format!(
            "la wallet {path} no está registrada en la GUI"
        )));
    }
    Ok(())
}

#[tauri::command]
pub async fn version() -> AppResult<String> {
    Ok(env!("CARGO_PKG_VERSION").to_string())
}

#[tauri::command]
pub async fn list_wallets(state: State<'_, AppState>) -> AppResult<Vec<WalletRow>> {
    let db = state.db.lock().await;
    let mut stmt = db.prepare(
        "SELECT id, name, path, created_at, network FROM wallets ORDER BY created_at DESC",
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok(WalletRow {
                id: row.get(0)?,
                name: row.get(1)?,
                path: row.get(2)?,
                created_at: row.get(3)?,
                network: row.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[tauri::command]
pub async fn create_wallet(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    network: String,
) -> AppResult<WalletRow> {
    validate_name(&name)?;
    validate_network(&network)?;

    let wallet_dir = state.wallets_dir().join(&name);
    std::fs::create_dir_all(&wallet_dir)?;

    // La seed la genera el sidecar; la GUI nunca la recibe por stdout.
    let args = vec![
        "init".to_string(),
        "--out-dir".to_string(),
        wallet_dir.to_string_lossy().to_string(),
    ];
    sidecar::run(&app, SIDECAR, &args).await?;

    let created_at = now_secs();
    let path = wallet_dir.to_string_lossy().to_string();
    let db = state.db.lock().await;
    db.execute(
        "INSERT INTO wallets (name, path, created_at, network) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![name, path, created_at, network],
    )?;
    let id = db.last_insert_rowid();

    Ok(WalletRow {
        id,
        name,
        path,
        created_at,
        network,
    })
}

/// Importa una wallet desde una seed hex existente.
///
/// Contrato con el sidecar: `qwallet-testnet init --out-dir <dir> --seed-stdin`
/// y la seed (96 hex chars) por stdin, nunca por argv: no queda en `ps` ni en
/// los logs del sistema. La GUI no la persiste; el sidecar escribe
/// `pq_seed.hex` con permisos 0600.
#[tauri::command]
pub async fn import_wallet(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    seed_hex: String,
    network: String,
) -> AppResult<WalletRow> {
    validate_name(&name)?;
    validate_network(&network)?;
    validate_seed_hex(&seed_hex)?;

    let wallet_dir = state.wallets_dir().join(&name);
    if wallet_dir.exists() {
        return Err(AppError::Invalid(format!("la wallet '{name}' ya existe")));
    }
    let wallet_dir_str = wallet_dir
        .to_str()
        .ok_or_else(|| AppError::Invalid("ruta de wallet no válida".into()))?
        .to_string();

    // Spawn con stdin piped: la API de tauri-plugin-shell resuelve el binario
    // empaquetado por target triple, y la capability `shell:allow-execute`
    // limita qué binario puede ejecutarse.
    let (mut rx, mut child) = app
        .shell()
        .sidecar(SIDECAR)
        .map_err(|e| AppError::Sidecar(format!("sidecar no encontrado: {e}")))?
        .args(["init", "--out-dir", wallet_dir_str.as_str(), "--seed-stdin"])
        .spawn()
        .map_err(|e| AppError::Sidecar(format!("spawn: {e}")))?;

    // La seed viaja por stdin (con newline; el CLI acepta el final opcional).
    if let Err(e) = child.write(format!("{seed_hex}\n").as_bytes()) {
        let _ = child.kill();
        return Err(AppError::Sidecar(format!("stdin: {e}")));
    }

    // Los eventos de stderr se registran pero no abortan: solo decide el código
    // de salida. Al agotarse el plazo se mata el hijo y se limpia el directorio.
    let waited = tokio::time::timeout(Duration::from_secs(60), async {
        while let Some(event) = rx.recv().await {
            match event {
                CommandEvent::Terminated(payload) => return payload.code,
                CommandEvent::Stderr(bytes) => {
                    tracing::warn!("sidecar stderr: {}", String::from_utf8_lossy(&bytes));
                }
                CommandEvent::Error(err) => tracing::error!("sidecar error: {err}"),
                _ => {}
            }
        }
        None
    })
    .await;

    let exit_code = match waited {
        Ok(Some(code)) => code,
        Ok(None) => {
            let _ = std::fs::remove_dir_all(&wallet_dir);
            return Err(AppError::Sidecar(
                "el sidecar terminó sin código de salida".into(),
            ));
        }
        Err(_) => {
            let _ = child.kill();
            let _ = std::fs::remove_dir_all(&wallet_dir);
            return Err(AppError::Sidecar("timeout de init (60s)".into()));
        }
    };

    if exit_code != 0 {
        // No dejar wallets a medio crear en disco.
        let _ = std::fs::remove_dir_all(&wallet_dir);
        return Err(AppError::Sidecar(format!(
            "init falló con código {exit_code}"
        )));
    }

    let created_at = now_secs();
    let path = wallet_dir_str;
    let id = {
        let db = state.db.lock().await;
        db.execute(
            "INSERT INTO wallets (name, path, created_at, network) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![name, path, created_at, network],
        )
        .map_err(|e| {
            // Si el registro falla (p. ej. nombre duplicado en la BD) no debe
            // quedar la wallet en disco sin fila que la describa.
            let _ = std::fs::remove_dir_all(&wallet_dir);
            AppError::Database(e)
        })?;
        db.last_insert_rowid()
    };

    Ok(WalletRow {
        id,
        name,
        path,
        created_at,
        network,
    })
}

#[tauri::command]
pub async fn receive_address(
    app: AppHandle,
    wallet: String,
    network: String,
) -> AppResult<AddressView> {
    validate_wallet_path(&wallet)?;
    validate_network(&network)?;

    let args = vec![
        "receive".to_string(),
        "--wallet".to_string(),
        wallet,
        "--network".to_string(),
        network.clone(),
    ];
    let out = sidecar::run(&app, SIDECAR, &args).await?;

    let mut view = parse_receive(&out).ok_or_else(|| {
        AppError::Invalid(format!(
            "no se pudo extraer la dirección de la salida:\n{}",
            out.trim()
        ))
    })?;
    view.network = network;
    Ok(view)
}

/// Extrae dirección, faucet y explorer de la salida de `receive`.
///
/// Formato real (2026-12):
/// ```text
/// 📬 Receive address (bitcoin-testnet4):
///    tb1q…
///    Faucet:   https://…
///    Explorer: https://…
/// ```
fn parse_receive(out: &str) -> Option<AddressView> {
    let mut address = None;
    let mut faucet = None;
    let mut explorer = None;
    for line in out.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Faucet:") {
            faucet = Some(rest.trim().to_string());
        } else if let Some(rest) = t.strip_prefix("Explorer:") {
            explorer = Some(rest.trim().to_string());
        } else if address.is_none()
            && !t.is_empty()
            && !t.contains(char::is_whitespace)
            && !t.contains(':')
            && t.len() >= 20
        {
            address = Some(t.to_string());
        }
    }

    Some(AddressView {
        address: address?,
        network: String::new(),
        faucet,
        explorer,
    })
}

#[tauri::command]
pub async fn balance(app: AppHandle, wallet: String, network: String) -> AppResult<BalanceView> {
    validate_wallet_path(&wallet)?;
    validate_network(&network)?;

    let args = vec![
        "balance".to_string(),
        "--wallet".to_string(),
        wallet,
        "--network".to_string(),
        network,
    ];
    let out = sidecar::run(&app, SIDECAR, &args).await?;

    let (address, amount) = parse_balance(&out).ok_or_else(|| {
        AppError::Invalid(format!(
            "salida de balance inesperada:\n{}",
            out.trim()
        ))
    })?;

    Ok(BalanceView {
        address,
        amount,
        raw: out.trim().to_string(),
    })
}

/// Extrae dirección y saldo de la salida de `balance`.
///
/// Formato real (2026-12):
/// ```text
/// 💰 Querying balance on bitcoin-testnet4
///    Address: tb1q…
///    Balance: 163188 (smallest unit)
/// ```
fn parse_balance(out: &str) -> Option<(String, String)> {
    let mut address = String::new();
    let mut amount = String::new();
    for line in out.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Address:") {
            address = rest.trim().to_string();
        } else if let Some(rest) = t.strip_prefix("Balance:") {
            amount = rest
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_string();
        }
    }

    if address.is_empty() || amount.is_empty() {
        None
    } else {
        Some((address, amount))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECEIVE: &str = "📬 Receive address (bitcoin-testnet4):\n   tb1qj3wkrqhustnvpzhup0t099uwcvp2fqd5z9my7f\n   Faucet:   https://mempool.space/testnet4/faucet\n   Explorer: https://mempool.space/testnet4\n";

    const BALANCE: &str = "💰 Querying balance on bitcoin-testnet4\n   Address: tb1qj3wkrqhustnvpzhup0t099uwcvp2fqd5z9my7f\n   Balance: 163188 (smallest unit)\n";

    #[test]
    fn parses_receive_output() {
        let v = parse_receive(RECEIVE).expect("parse");
        assert_eq!(
            v.address,
            "tb1qj3wkrqhustnvpzhup0t099uwcvp2fqd5z9my7f"
        );
        assert_eq!(
            v.faucet.as_deref(),
            Some("https://mempool.space/testnet4/faucet")
        );
        assert_eq!(
            v.explorer.as_deref(),
            Some("https://mempool.space/testnet4")
        );
    }

    #[test]
    fn parses_balance_output() {
        let (addr, amount) = parse_balance(BALANCE).expect("parse");
        assert_eq!(addr, "tb1qj3wkrqhustnvpzhup0t099uwcvp2fqd5z9my7f");
        assert_eq!(amount, "163188");
    }

    #[test]
    fn rejects_unparseable_output() {
        assert!(parse_receive("sin dirección aquí").is_none());
        assert!(parse_balance("nada").is_none());
    }

    #[test]
    fn validates_wallet_names() {
        assert!(validate_name("wallet-1").is_ok());
        assert!(validate_name("../escape").is_err());
        assert!(validate_name("con espacio").is_err());
        assert!(validate_name("").is_err());
    }

    #[test]
    fn validates_networks() {
        assert!(validate_network("bitcoin-testnet4").is_ok());
        assert!(validate_network("mainnet").is_err());
    }

    #[test]
    fn validates_seed_hex() {
        assert!(validate_seed_hex(&"ab".repeat(48)).is_ok());
        assert!(validate_seed_hex(&"00".repeat(48)).is_ok());
        assert!(validate_seed_hex(&"AB".repeat(48)).is_ok());
    }

    #[test]
    fn rejects_invalid_seed_hex() {
        assert!(validate_seed_hex("").is_err());
        assert!(validate_seed_hex("abc").is_err());
        assert!(validate_seed_hex(&"zz".repeat(48)).is_err());
        assert!(validate_seed_hex(&"ab".repeat(47)).is_err());
        assert!(validate_seed_hex(&"ab".repeat(49)).is_err());
    }

    #[test]
    fn validates_messages() {
        assert!(validate_message("compra 10 puntos").is_ok());
        assert!(validate_message("línea\ncon salto").is_ok());
        assert!(validate_message("").is_err());
        assert!(validate_message("   ").is_err());
        assert!(validate_message(&"a".repeat(2049)).is_err());
        assert!(validate_message("nul\0byte").is_err());
    }

    #[test]
    fn validates_hex_args() {
        assert_eq!(validate_hex_arg(" abcd \n", "firma", 10).unwrap(), "abcd");
        assert!(validate_hex_arg("", "firma", 10).is_err());
        assert!(validate_hex_arg("zz", "firma", 10).is_err());
        assert!(validate_hex_arg(&"ab".repeat(6), "firma", 10).is_err());
    }

    #[test]
    fn quotes_shell_arguments() {
        assert_eq!(shell_quote("simple"), "'simple'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
    }
}

#[tauri::command]
pub async fn run_monitor(
    app: AppHandle,
    state: State<'_, AppState>,
    wallet: String,
    networks: Vec<String>,
) -> AppResult<serde_json::Value> {
    validate_wallet_path(&wallet)?;
    if networks.is_empty() {
        return Err(AppError::Invalid("elige al menos una red".into()));
    }
    for n in &networks {
        validate_network(n)?;
    }

    let reports_dir = state.reports_dir();
    std::fs::create_dir_all(&reports_dir)?;

    let args = vec![
        "monitor".to_string(),
        "--wallet".to_string(),
        wallet,
        "--networks".to_string(),
        networks.join(","),
        "--report-dir".to_string(),
        reports_dir.to_string_lossy().to_string(),
    ];
    let out = sidecar::run(&app, SIDECAR, &args).await?;

    let report_path = out
        .lines()
        .map(str::trim)
        .rev()
        .find(|l| l.ends_with(".json"))
        .ok_or_else(|| {
            AppError::Invalid(format!("el monitor no devolvió un reporte:\n{}", out.trim()))
        })?;

    let contents = std::fs::read_to_string(report_path)?;
    serde_json::from_str(&contents).map_err(|e| AppError::Invalid(format!("reporte: {e}")))
}

#[tauri::command]
pub async fn qr_svg(text: String) -> AppResult<String> {
    if text.is_empty() || text.len() > 2048 {
        return Err(AppError::Invalid("texto de QR inválido".into()));
    }

    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|e| AppError::Qr(e.to_string()))?;
    let svg = code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(280, 280)
        .dark_color(qrcode::render::svg::Color("#0f1115"))
        .light_color(qrcode::render::svg::Color("#ffffff"))
        .build();

    Ok(format!(
        "data:image/svg+xml;base64,{}",
        BASE64.encode(svg)
    ))
}

/// Prepara una intención de firma (modo D: air-gap manual).
///
/// Escribe `intents/pending_signature.json` con el mensaje y la wallet, y
/// devuelve el comando exacto que el usuario debe ejecutar en la máquina que
/// tiene la seed. La GUI **no** firma ni recibe la seed: ese es el invariante
/// del modelo de custodia documentado en AUDIT_SCOPE.md §10.
#[tauri::command]
pub async fn prepare_signature(
    state: State<'_, AppState>,
    wallet: String,
    message: String,
) -> AppResult<PendingIntentView> {
    validate_wallet_path(&wallet)?;
    validate_message(&message)?;
    require_registered_wallet(&state, &wallet).await?;

    let dir = state.intents_dir();
    std::fs::create_dir_all(&dir)?;

    let intent = PendingIntent {
        version: 1,
        message: message.clone(),
        wallet: wallet.clone(),
        created_at: now_secs(),
    };
    let body = serde_json::to_vec_pretty(&intent)
        .map_err(|e| AppError::Invalid(format!("no se pudo serializar la intención: {e}")))?;
    let path = dir.join("pending_signature.json");
    let tmp = dir.join("pending_signature.json.tmp");
    std::fs::write(&tmp, body)?;
    // rename atómico: nunca se ve un pending_signature.json a medias
    std::fs::rename(&tmp, &path)?;

    let command = format!(
        "qwallet-testnet sign --btq --wallet {} --message {}",
        shell_quote(&wallet),
        shell_quote(&message)
    );

    Ok(PendingIntentView {
        path: path.to_string_lossy().into_owned(),
        message,
        wallet,
        command,
    })
}

/// Verifica una firma producida fuera de la GUI (modo D) con el sidecar
/// `verify`. Si es válida, guarda el registro en `intents/signed_<ts>.json`:
/// firma y clave pública son datos públicos, no hay material secreto.
#[tauri::command]
pub async fn verify_signature(
    app: AppHandle,
    state: State<'_, AppState>,
    wallet: Option<String>,
    message: String,
    signature: String,
    public_key: String,
) -> AppResult<VerifyView> {
    validate_message(&message)?;
    let sig = validate_hex_arg(&signature, "firma", 20_000)?;
    let pk = validate_hex_arg(&public_key, "clave pública", 12_000)?;

    // La verificación se ata a la intención preparada: si el texto del
    // formulario ya no es el que se firmó, se rechaza en vez de registrar una
    // firma que valida sobre otro mensaje.
    let pending_path = state.intents_dir().join("pending_signature.json");
    let raw = std::fs::read_to_string(&pending_path).map_err(|_| {
        AppError::Invalid("no hay ninguna intención preparada: prepara el mensaje primero".into())
    })?;
    let pending: PendingIntent = serde_json::from_str(&raw)
        .map_err(|e| AppError::Invalid(format!("intención ilegible: {e}")))?;
    if pending.message != message {
        return Err(AppError::Invalid(
            "el mensaje no coincide con la intención preparada; prepárala de nuevo".into(),
        ));
    }

    let args = vec![
        "verify".to_string(),
        "--message".to_string(),
        message.clone(),
        "--signature".to_string(),
        sig.clone(),
        "--public-key".to_string(),
        pk.clone(),
    ];

    // `verify` sale con código != 0 cuando la firma no valida. Eso no es un
    // error de la app: es un resultado. El resto de fallos sí se propagan.
    match sidecar::run(&app, SIDECAR, &args).await {
        Ok(out) => {
            let dir = state.intents_dir();
            std::fs::create_dir_all(&dir)?;
            let saved = dir.join(format!("signed_{}.json", now_secs()));
            let record = serde_json::json!({
                "version": 1,
                "message": message,
                "wallet": wallet,
                "signature": sig,
                "public_key": pk,
                "verified_at": now_secs(),
            });
            let body = serde_json::to_vec_pretty(&record)
                .map_err(|e| AppError::Invalid(format!("no se pudo serializar la firma: {e}")))?;
            std::fs::write(&saved, body)?;

            Ok(VerifyView {
                valid: true,
                detail: out.trim().to_string(),
                saved: Some(saved.to_string_lossy().into_owned()),
            })
        }
        Err(AppError::Sidecar(msg)) if msg.contains("Signature invalid") => Ok(VerifyView {
            valid: false,
            detail: "la firma no corresponde a ese mensaje y esa clave pública".into(),
            saved: None,
        }),
        Err(e) => Err(e),
    }
}

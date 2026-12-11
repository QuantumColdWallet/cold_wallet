//! Estado compartido: conexión SQLite y rutas de datos.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rusqlite::Connection;
use tokio::sync::Mutex;

use crate::error::AppResult;

pub struct AppState {
    /// Conexión SQLite protegida por un mutex async.
    pub db: Arc<Mutex<Connection>>,
    /// Directorio de datos de la app (wallets, logs, reportes).
    pub data_dir: PathBuf,
}

impl AppState {
    pub fn new(db_path: &Path) -> AppResult<Self> {
        let conn = Connection::open(db_path)?;

        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS wallets (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                name        TEXT NOT NULL UNIQUE,
                path        TEXT NOT NULL,
                created_at  INTEGER NOT NULL,
                network     TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            ",
        )?;

        let data_dir = db_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));

        Ok(Self {
            db: Arc::new(Mutex::new(conn)),
            data_dir,
        })
    }

    pub fn wallets_dir(&self) -> PathBuf {
        self.data_dir.join("wallets")
    }

    pub fn reports_dir(&self) -> PathBuf {
        self.data_dir.join("reports")
    }

    /// Intenciones de firma del flujo air-gap manual (modo D): el mensaje a
    /// firmar y las firmas ya verificadas. Nada de material secreto aquí.
    pub fn intents_dir(&self) -> PathBuf {
        self.data_dir.join("intents")
    }
}

//! Errores de la aplicación.
//!
//! Tauri exige que el error de un comando sea `Serialize`; se serializa como
//! el texto del error, que es lo que la UI muestra.

use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("error de base de datos: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("error de E/S: {0}")]
    Io(#[from] std::io::Error),

    #[error("error del sidecar: {0}")]
    Sidecar(String),

    #[error("error de QR: {0}")]
    Qr(String),

    #[error("operación inválida: {0}")]
    Invalid(String),

    #[error("no encontrado: {0}")]
    NotFound(String),
}

impl Serialize for AppError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

pub type AppResult<T> = Result<T, AppError>;

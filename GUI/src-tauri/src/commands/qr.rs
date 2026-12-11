//! QR estático para el flujo de firma (modelo D).
//!
//! La GUI muestra un QR con el mensaje/intención; el usuario lo escanea con el
//! teléfono, lo lleva al cold wallet, firma offline y vuelve con la firma.
//!
//! Usa `qrcode` (ya en el proyecto). `bc-mur` entra cuando el payload no cabe
//! en un QR: la firma ML-DSA-87 (4627 B) necesita fountain coding (semana 6).

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;

use crate::error::{AppError, AppResult};

/// Límite práctico de un QR sin fountain coding (~2 KB en byte mode).
const MAX_BYTES: usize = 2000;

/// Genera un QR SVG con el texto dado, como data URL.
///
/// Síncrono y sin estado a propósito: así los tests no necesitan un runtime de
/// tokio (el `#[tokio::test]` del plan exigía features `macros`/`rt` que la GUI
/// no tiene).
fn qr_static_svg(text: &str) -> AppResult<String> {
    if text.is_empty() {
        return Err(AppError::Invalid("texto de QR vacío".into()));
    }
    if text.len() > MAX_BYTES {
        return Err(AppError::Invalid(format!(
            "texto de QR demasiado grande: {} bytes (máximo {MAX_BYTES}). \
             Para payloads mayores se usará bc-mur (fountain coding).",
            text.len()
        )));
    }

    let code = qrcode::QrCode::new(text.as_bytes())
        .map_err(|e| AppError::Qr(format!("generando QR: {e}")))?;

    let svg = code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(360, 360)
        .dark_color(qrcode::render::svg::Color("#0f1115"))
        .light_color(qrcode::render::svg::Color("#ffffff"))
        .build();

    Ok(format!("data:image/svg+xml;base64,{}", BASE64.encode(svg)))
}

#[tauri::command]
pub async fn qr_static(text: String) -> AppResult<String> {
    qr_static_svg(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty() {
        assert!(qr_static_svg("").is_err());
    }

    #[test]
    fn rejects_oversize() {
        assert!(qr_static_svg(&"a".repeat(2001)).is_err());
    }

    #[test]
    fn accepts_typical_intent() {
        let json = r#"{"message":"compra:10:puntos","wallet":"demo-import","nonce":1}"#;
        let url = qr_static_svg(json).expect("qr");
        assert!(url.starts_with("data:image/svg+xml;base64,"));
        assert!(url.len() > 100);
    }

    #[test]
    fn accepts_1900_byte_payload() {
        assert!(qr_static_svg(&"x".repeat(1900)).is_ok());
    }
}

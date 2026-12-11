//! Verificación de actividad on-chain para el anti-sybil.
//!
//! El backend no puede confiar en un `tx_count` que venga del usuario: la regla
//! "≥10 transacciones" es la defensa económica contra Sybils. Este módulo
//! consulta el indexador público de BTQ y devuelve el número de transacciones
//! de una dirección. Si el indexador no responde, la compra se rechaza
//! (fail-closed), nunca se asume un valor.

use std::fmt;
use std::time::Duration;

/// Indexador por defecto (Esplora-like, API v1).
pub const DEFAULT_EXPLORER_URL: &str = "https://explorer.bitcoinquantum.com";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifierError {
    /// Error de red / cliente HTTP.
    Http(String),
    /// El indexador respondió un status no-2xx.
    Status(u16),
    /// Respuesta sin el campo `total`.
    Parse(String),
}

impl fmt::Display for VerifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifierError::Http(e) => write!(f, "indexador BTQ: {}", e),
            VerifierError::Status(code) => write!(f, "indexador BTQ: HTTP {}", code),
            VerifierError::Parse(e) => write!(f, "indexador BTQ: respuesta inválida: {}", e),
        }
    }
}

impl std::error::Error for VerifierError {}

/// Fuente de `tx_count`. En producción solo `Explorer`.
pub trait TxCountVerifier {
    fn tx_count(&self, address: &str) -> Result<u64, VerifierError>;
}

/// Cliente del indexador público (`GET /api/v1/address/<addr>/txs?limit=1`).
pub struct ExplorerVerifier {
    base_url: String,
    client: reqwest::blocking::Client,
}

impl ExplorerVerifier {
    pub fn new(base_url: impl Into<String>) -> Result<Self, VerifierError> {
        Self::with_timeout(base_url, Duration::from_secs(8))
    }

    pub fn with_timeout(
        base_url: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, VerifierError> {
        let client = reqwest::blocking::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| VerifierError::Http(e.to_string()))?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            client,
        })
    }
}

impl TxCountVerifier for ExplorerVerifier {
    fn tx_count(&self, address: &str) -> Result<u64, VerifierError> {
        let url = format!("{}/api/v1/address/{}/txs?limit=1", self.base_url, address);
        let response = self
            .client
            .get(&url)
            .send()
            .map_err(|e| VerifierError::Http(e.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(VerifierError::Status(status.as_u16()));
        }
        let body: serde_json::Value = response
            .json()
            .map_err(|e| VerifierError::Parse(e.to_string()))?;
        body.get("total")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| VerifierError::Parse("falta el campo 'total'".into()))
    }
}

/// Variante asíncrona para el servidor HTTP (no crea un runtime propio).
pub async fn fetch_tx_count_async(base_url: &str, address: &str) -> Result<u64, VerifierError> {
    let url = format!(
        "{}/api/v1/address/{}/txs?limit=1",
        base_url.trim_end_matches('/'),
        address
    );
    let response = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|e| VerifierError::Http(e.to_string()))?
        .get(&url)
        .send()
        .await
        .map_err(|e| VerifierError::Http(e.to_string()))?;
    let status = response.status();
    if !status.is_success() {
        return Err(VerifierError::Status(status.as_u16()));
    }
    let body: serde_json::Value = response
        .json()
        .await
        .map_err(|e| VerifierError::Parse(e.to_string()))?;
    body.get("total")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| VerifierError::Parse("falta el campo 'total'".into()))
}

/// Verificador estático para tests y modo desarrollo.
pub struct StaticVerifier(pub u64);

impl TxCountVerifier for StaticVerifier {
    fn tx_count(&self, _address: &str) -> Result<u64, VerifierError> {
        Ok(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn serve_once(status_line: &str, body: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let status = status_line.to_string();
        let body = body.to_string();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status,
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).unwrap();
        });
        format!("http://{}", addr)
    }

    #[test]
    fn parses_total_from_indexer() {
        let base = serve_once("200 OK", r#"{"items":[],"total":4738,"page":1,"limit":1}"#);
        let v = ExplorerVerifier::new(base).unwrap();
        assert_eq!(v.tx_count("tbtq1z...").unwrap(), 4738);
    }

    #[test]
    fn zero_transactions_is_zero_not_error() {
        let base = serve_once("200 OK", r#"{"items":[],"total":0}"#);
        let v = ExplorerVerifier::new(base).unwrap();
        assert_eq!(v.tx_count("tbtq1z...").unwrap(), 0);
    }

    #[test]
    fn http_error_is_fail_closed() {
        let base = serve_once("500 Internal Server Error", "{}");
        let v = ExplorerVerifier::new(base).unwrap();
        assert_eq!(v.tx_count("tbtq1z..."), Err(VerifierError::Status(500)));
    }

    #[test]
    fn missing_total_is_parse_error() {
        let base = serve_once("200 OK", r#"{"items":[]}"#);
        let v = ExplorerVerifier::new(base).unwrap();
        assert!(matches!(
            v.tx_count("tbtq1z..."),
            Err(VerifierError::Parse(_))
        ));
    }

    #[test]
    fn static_verifier_returns_fixed_value() {
        assert_eq!(StaticVerifier(10).tx_count("x").unwrap(), 10);
    }
}

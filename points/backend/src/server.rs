//! Servidor HTTP mínimo del backend de puntos.
//!
//! Existe por una razón de seguridad: la IP que alimenta el anti-sybil no
//! puede venir de un flag de la CLI (cualquiera elegiría una IP residencial).
//! Aquí se toma del socket del request o, solo si se arranca con
//! `--trust-proxy`, del `X-Forwarded-For` que pone nuestro proxy.
//!
//! Rutas:
//! - `GET  /health`
//! - `POST /v1/challenge`  `{ "btq_address": "tbtq1z…" }`
//! - `POST /v1/authorize`  `{ "intent": { …PurchaseIntent… } }`

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use points_core::tiers::TierTable;
use serde::Deserialize;
use serde_json::json;
use tokio::net::TcpListener;

use crate::authorize::{authorize_purchase, PurchaseAuthorization, SybilContext, TxCountSource};
use crate::purchase_authorizer::PurchaseIntent;
use crate::store::{ChallengePurpose, Store};
use crate::sybil::{SybilRules, VpnDetector};
use crate::verifier::fetch_tx_count_async;

pub struct ServerConfig {
    pub listen: SocketAddr,
    pub store_path: PathBuf,
    pub backend_key: SigningKey,
    pub rules: SybilRules,
    pub explorer_url: String,
    pub trust_proxy: bool,
    pub challenge_ttl_secs: i64,
}

struct AppState {
    store: Mutex<Store>,
    backend_key: SigningKey,
    rules: SybilRules,
    vpn: VpnDetector,
    explorer_url: String,
    trust_proxy: bool,
    challenge_ttl_secs: i64,
}

/// Extrae la IP del cliente. Sin `trust_proxy` se ignora todo header.
pub fn client_ip(
    headers: &HeaderMap,
    peer: SocketAddr,
    trust_proxy: bool,
) -> Result<String, String> {
    if trust_proxy {
        if let Some(value) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            let first = value.split(',').next().unwrap_or("").trim();
            if !first.is_empty() {
                let ip: IpAddr = first
                    .parse()
                    .map_err(|_| format!("X-Forwarded-For inválido: {}", first))?;
                return Ok(ip.to_string());
            }
        }
        if let Some(value) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            let ip: IpAddr = value
                .trim()
                .parse()
                .map_err(|_| format!("X-Real-IP inválido: {}", value))?;
            return Ok(ip.to_string());
        }
    }
    Ok(peer.ip().to_string())
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({ "ok": true }))
}

#[derive(Deserialize)]
struct ChallengeRequest {
    btq_address: String,
}

async fn challenge(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ChallengeRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let now = chrono::Utc::now().timestamp();
    let mut store = state
        .store
        .lock()
        .map_err(|_| internal("store bloqueado"))?;
    let challenge_hex = store
        .create_challenge(
            &req.btq_address,
            ChallengePurpose::Purchase,
            state.challenge_ttl_secs,
            now,
        )
        .map_err(|e| internal(&e.to_string()))?;

    Ok(Json(json!({
        "challenge_hex": challenge_hex,
        "btq_address": req.btq_address,
        "expires_at_unix": now + state.challenge_ttl_secs,
    })))
}

#[derive(Deserialize)]
struct AuthorizeRequest {
    intent: PurchaseIntent,
}

async fn authorize(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AuthorizeRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let ip = client_ip(&headers, peer, state.trust_proxy)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))))?;

    let now = chrono::Utc::now().timestamp();
    let tx_count = match fetch_tx_count_async(&state.explorer_url, &req.intent.btq_address).await {
        Ok(count) => count,
        Err(e) => {
            return Err((
                StatusCode::FORBIDDEN,
                Json(
                    json!({ "error": "anti-sybil", "code": "TxCountUnavailable", "reason": e.to_string() }),
                ),
            ))
        }
    };

    let state = state.clone();
    let intent = req.intent;

    let result = tokio::task::spawn_blocking(move || {
        let mut store = state
            .store
            .lock()
            .map_err(|_| "store bloqueado".to_string())?;
        store
            .consume_challenge(
                &intent.challenge_hex,
                &intent.btq_address,
                ChallengePurpose::Purchase,
                now,
            )
            .map_err(|e| format!("challenge rechazado: {:?}", e))?;

        let ctx = SybilContext { ip, now };
        authorize_purchase(
            &intent,
            &TierTable::DEFAULT,
            &state.backend_key,
            &mut store,
            &state.rules,
            &state.vpn,
            &ctx,
            TxCountSource::Provided(tx_count),
        )
        .map_err(|e| format!("authorize: {}", e))
    })
    .await
    .map_err(|_| internal("tarea interna"))?
    .map_err(|e| (StatusCode::FORBIDDEN, Json(json!({ "error": e }))))?;

    match result {
        PurchaseAuthorization::Approved(auth) => serde_json::to_value(auth)
            .map(Json)
            .map_err(|_| internal("serializando la autorización")),
        PurchaseAuthorization::Rejected { code, reason } => Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "anti-sybil", "code": format!("{:?}", code), "reason": reason })),
        )),
    }
}

fn internal(message: &str) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": message })),
    )
}

/// Arranca el servidor (bloquea hasta que se cierre).
pub async fn run(config: ServerConfig) -> anyhow::Result<()> {
    let store = Store::open(&config.store_path)?;
    let state = Arc::new(AppState {
        store: Mutex::new(store),
        backend_key: config.backend_key,
        rules: config.rules,
        vpn: VpnDetector::default(),
        explorer_url: config.explorer_url,
        trust_proxy: config.trust_proxy,
        challenge_ttl_secs: config.challenge_ttl_secs,
    });

    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/challenge", post(challenge))
        .route("/v1/authorize", post(authorize))
        .with_state(state);

    let listener = TcpListener::bind(config.listen).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn peer() -> SocketAddr {
        "198.51.100.9:4444".parse().unwrap()
    }

    #[test]
    fn without_trust_proxy_headers_are_ignored() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("8.8.8.8"));
        assert_eq!(client_ip(&headers, peer(), false).unwrap(), "198.51.100.9");
    }

    #[test]
    fn with_trust_proxy_uses_first_forwarded_ip() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.7, 10.0.0.1"),
        );
        assert_eq!(client_ip(&headers, peer(), true).unwrap(), "203.0.113.7");
    }

    #[test]
    fn with_trust_proxy_falls_back_to_real_ip() {
        let mut headers = HeaderMap::new();
        headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.8"));
        assert_eq!(client_ip(&headers, peer(), true).unwrap(), "203.0.113.8");
    }

    #[test]
    fn invalid_forwarded_ip_is_rejected_fail_closed() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("not-an-ip"));
        assert!(client_ip(&headers, peer(), true).is_err());
    }

    #[test]
    fn no_headers_uses_peer_even_with_trust_proxy() {
        let headers = HeaderMap::new();
        assert_eq!(client_ip(&headers, peer(), true).unwrap(), "198.51.100.9");
    }
}

//! Solana JSON-RPC client.
//!
//! Métodos usados:
//! - `getBalance`         → balance en lamports
//! - `getLatestBlockhash` → blockhash reciente (necesario para firmar)
//! - `sendTransaction`    → broadcast (base58 del wire format)

use super::{http_client, RpcClient};
use serde_json::json;

pub struct SolanaRpc {
    pub endpoint: String,
}

impl SolanaRpc {
    pub fn get_recent_blockhash(&self) -> Result<[u8; 32], String> {
        let raw = rpc_call(
            &self.endpoint,
            "getLatestBlockhash",
            json!([{"commitment": "finalized"}]),
        )?;
        let blockhash_str = raw["value"]["blockhash"]
            .as_str()
            .ok_or_else(|| format!("getLatestBlockhash missing 'value.blockhash': {}", raw))?;
        let bytes = bs58::decode(blockhash_str)
            .into_vec()
            .map_err(|e| format!("invalid blockhash base58: {}", e))?;
        if bytes.len() != 32 {
            return Err(format!(
                "blockhash must be 32 bytes, got {}",
                bytes.len()
            ));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

impl RpcClient for SolanaRpc {
    fn get_balance(&self, address: &str) -> Result<u128, String> {
        let raw = rpc_call(&self.endpoint, "getBalance", json!([address]))?;
        raw["value"]
            .as_u64()
            .map(|v| v as u128)
            .ok_or_else(|| format!("getBalance missing 'value': {}", raw))
    }

    fn broadcast(&self, tx: &[u8]) -> Result<String, String> {
        let raw = rpc_call(
            &self.endpoint,
            "sendTransaction",
            json!([
                bs58::encode(tx).into_string(),
                {"encoding": "base58"}
            ]),
        )?;
        raw.as_str()
            .map(String::from)
            .ok_or_else(|| format!("sendTransaction result not a string: {}", raw))
    }
}

fn rpc_call(
    endpoint: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    });

    let resp = http_client()
        .post(endpoint)
        .json(&body)
        .send()
        .map_err(|e| format!("{}: HTTP error: {}", method, e))?;

    let status = resp.status();
    let text = resp
        .text()
        .map_err(|e| format!("{}: read body: {}", method, e))?;

    if !status.is_success() {
        return Err(format!(
            "{}: HTTP {} from {} (body: {})",
            method,
            status,
            endpoint,
            truncate(&text, 200)
        ));
    }

    let val: serde_json::Value = serde_json::from_str(&text).map_err(|e| {
        format!(
            "{}: invalid JSON from {}: {} (body: {})",
            method,
            endpoint,
            e,
            truncate(&text, 200)
        )
    })?;

    if let Some(err) = val.get("error") {
        return Err(format!("{}: rpc error from {}: {}", method, endpoint, err));
    }

    val.get("result")
        .cloned()
        .ok_or_else(|| format!("{}: missing 'result' in {}", method, truncate(&text, 200)))
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...", &s[..max])
    }
}

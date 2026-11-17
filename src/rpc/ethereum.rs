//! Ethereum JSON-RPC client (EIP-1559 aware).
//!
//! Incluye `estimate_gas` para calcular dinámicamente el gas necesario
//! en redes con EIP-8037 (Glamsterdam), donde una transferencia a una
//! cuenta nueva requiere ~204,600 gas en lugar de los 21,000 históricos.

use super::{http_client, RpcClient};
use serde_json::json;

pub struct EthereumRpc {
    pub endpoint: String,
}

impl RpcClient for EthereumRpc {
    fn get_balance(&self, address: &str) -> Result<u128, String> {
        let raw = rpc_call(&self.endpoint, "eth_getBalance", json!([address, "latest"]))?;
        let hex = raw
            .as_str()
            .ok_or_else(|| format!("eth_getBalance result not a string: {}", raw))?
            .trim_start_matches("0x");
        if hex.is_empty() {
            return Ok(0);
        }
        u128::from_str_radix(hex, 16).map_err(|e| format!("parse balance '{}': {}", hex, e))
    }

    fn get_nonce(&self, address: &str) -> Result<u64, String> {
        let raw = rpc_call(
            &self.endpoint,
            "eth_getTransactionCount",
            json!([address, "pending"]),
        )?;
        let hex = raw
            .as_str()
            .ok_or_else(|| format!("eth_getTransactionCount result not a string: {}", raw))?
            .trim_start_matches("0x");
        u64::from_str_radix(hex, 16).map_err(|e| format!("parse nonce '{}': {}", hex, e))
    }

    fn broadcast(&self, tx: &[u8]) -> Result<String, String> {
        let raw = rpc_call(
            &self.endpoint,
            "eth_sendRawTransaction",
            json!([format!("0x{}", hex::encode(tx))]),
        )?;
        raw.as_str()
            .map(String::from)
            .ok_or_else(|| format!("broadcast result not a string: {}", raw))
    }
}

impl EthereumRpc {
    /// Estima el gas necesario para una transacción usando `eth_estimateGas`.
    ///
    /// En redes con EIP-8037 (Sepolia post-Glamsterdam), esto devuelve
    /// ~204,600 para una transferencia a una cuenta nueva, en lugar de
    /// los 21,000 históricos. Es la única forma fiable de obtener el
    /// límite correcto antes de firmar.
    pub fn estimate_gas(
        &self,
        from: &str,
        to: &str,
        value: u128,
    ) -> Result<u64, String> {
        let raw = rpc_call(
            &self.endpoint,
            "eth_estimateGas",
            json!([{
                "from": from,
                "to": to,
                "value": format!("0x{:x}", value),
            }]),
        )?;
        let hex = raw
            .as_str()
            .ok_or_else(|| format!("eth_estimateGas result not a string: {}", raw))?
            .trim_start_matches("0x");
        u64::from_str_radix(hex, 16).map_err(|e| format!("parse gas estimate '{}': {}", hex, e))
    }
}

/// Ejecuta una llamada JSON-RPC capturando el cuerpo crudo para diagnóstico.
fn rpc_call(
    endpoint: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let body = json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "id": 1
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

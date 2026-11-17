//! RPC client para Bitcoin Quantum (BTQ) vía el explorador oficial.
//!
//! API: https://explorer.bitcoinquantum.com/api/v1
//!
//! Endpoints usados:
//! - GET  /address/:address        → balance (sats, string decimal)
//! - GET  /address/:address/utxos  → UTXOs [{txid, vout, value}]
//! - POST /tx                      → broadcast {"hex": "..."} → {"txid": "..."}
//!
//! Documentación oficial: https://explorer.bitcoinquantum.com/api-docs

use super::{http_client, RpcClient};
use serde::{Deserialize, Serialize};

pub struct BtqRpc {
    pub endpoint: String,
    pub testnet: bool,
}

impl BtqRpc {
    pub fn testnet_default() -> Self {
        BtqRpc {
            endpoint: "https://explorer.bitcoinquantum.com/api/v1".to_string(),
            testnet: true,
        }
    }
}

#[derive(Debug, Deserialize)]
struct AddressSummary {
    /// Balance en satoshis (la API lo devuelve como string decimal).
    balance: String,
    /// Presente en la respuesta pero no siempre necesario.
    #[serde(default)]
    #[allow(dead_code)]
    address: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UtxoResponse {
    items: Vec<UtxoItem>,
}

#[derive(Debug, Deserialize)]
struct UtxoItem {
    txid: String,
    vout: u32,
    value: String,
}

#[derive(Debug, Serialize)]
struct BroadcastRequest<'a> {
    hex: &'a str,
}

#[derive(Debug, Deserialize)]
struct BroadcastResponse {
    txid: String,
}

/// UTXO devuelto por el explorador.
#[derive(Debug, Clone)]
pub struct BtqUtxo {
    pub txid: [u8; 32],
    pub vout: u32,
    pub value: u64,
}

impl RpcClient for BtqRpc {
    fn get_balance(&self, address: &str) -> Result<u128, String> {
        let url = format!(
            "{}/address/{}",
            self.endpoint.trim_end_matches('/'),
            address
        );

        let resp = http_client()
            .get(&url)
            .send()
            .map_err(|e| format!("BTQ balance HTTP: {}", e))?;

        let status = resp.status();
        let text = resp
            .text()
            .map_err(|e| format!("BTQ balance read: {}", e))?;

        if !status.is_success() {
            return Err(format!(
                "BTQ balance HTTP {} from {} (body: {})",
                status,
                url,
                truncate(&text, 200)
            ));
        }

        let parsed: AddressSummary = serde_json::from_str(&text).map_err(|e| {
            format!(
                "BTQ balance JSON: {} (body: {})",
                e,
                truncate(&text, 200)
            )
        })?;

        parsed
            .balance
            .parse::<u128>()
            .map_err(|e| format!("BTQ balance parse '{}': {}", parsed.balance, e))
    }

    fn broadcast(&self, tx: &[u8]) -> Result<String, String> {
        let url = format!("{}/tx", self.endpoint.trim_end_matches('/'));
        let hex_tx = hex::encode(tx);
        let body = BroadcastRequest { hex: &hex_tx };

        let resp = http_client()
            .post(&url)
            .json(&body)
            .send()
            .map_err(|e| format!("BTQ broadcast HTTP: {}", e))?;

        let status = resp.status();
        let text = resp
            .text()
            .map_err(|e| format!("BTQ broadcast read: {}", e))?;

        if !status.is_success() {
            return Err(format!(
                "BTQ broadcast failed ({}): {}",
                status,
                truncate(&text, 300)
            ));
        }

        let parsed: BroadcastResponse = serde_json::from_str(&text).map_err(|e| {
            format!(
                "BTQ broadcast JSON: {} (body: {})",
                e,
                truncate(&text, 300)
            )
        })?;

        Ok(parsed.txid)
    }
}

impl BtqRpc {
    /// Devuelve los UTXOs de una dirección.
    pub fn get_utxos(&self, address: &str) -> Result<Vec<BtqUtxo>, String> {
        let url = format!(
            "{}/address/{}/utxos?limit=500",
            self.endpoint.trim_end_matches('/'),
            address
        );

        let resp = http_client()
            .get(&url)
            .send()
            .map_err(|e| format!("BTQ utxos HTTP: {}", e))?;

        let status = resp.status();
        let text = resp
            .text()
            .map_err(|e| format!("BTQ utxos read: {}", e))?;

        if !status.is_success() {
            return Err(format!(
                "BTQ utxos HTTP {} from {} (body: {})",
                status,
                url,
                truncate(&text, 200)
            ));
        }

        let parsed: UtxoResponse = serde_json::from_str(&text).map_err(|e| {
            format!(
                "BTQ utxos JSON: {} (body: {})",
                e,
                truncate(&text, 200)
            )
        })?;

        parsed
            .items
            .into_iter()
            .map(|u| {
                let txid_bytes = hex::decode(&u.txid)
                    .map_err(|e| format!("txid hex '{}': {}", u.txid, e))?;
                if txid_bytes.len() != 32 {
                    return Err(format!(
                        "txid must be 32 bytes, got {} ('{}')",
                        txid_bytes.len(),
                        u.txid
                    ));
                }
                let mut txid = [0u8; 32];
                txid.copy_from_slice(&txid_bytes);
                let value = u
                    .value
                    .parse::<u64>()
                    .map_err(|e| format!("utxo value parse '{}': {}", u.value, e))?;
                Ok(BtqUtxo {
                    txid,
                    vout: u.vout,
                    value,
                })
            })
            .collect()
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...", &s[..max])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_endpoint_default() {
        let rpc = BtqRpc::testnet_default();
        assert!(rpc.endpoint.contains("explorer.bitcoinquantum.com"));
        assert!(rpc.testnet);
    }

    #[test]
    fn test_truncate() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("this-is-long", 4), "this...");
    }
}

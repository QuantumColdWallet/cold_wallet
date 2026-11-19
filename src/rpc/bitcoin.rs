//! Bitcoin RPC via mempool.space API.
//!
//! Endpoints usados:
//! - `GET  /address/:address`        → balance (chain + mempool)
//! - `GET  /address/:address/utxo`   → UTXOs no gastados
//! - `POST /tx`                      → broadcast (raw hex, `Content-Type: text/plain`)
//!
//! IMPORTANTE: mempool.space espera el hex como `text/plain` raw, NO JSON.
//! Enviar JSON hace que el body se interprete como hex y el nodo responda
//! `TX decode failed. Make sure the tx has at least one input.`

use super::{http_client, RpcClient};
use serde::Deserialize;

pub struct BitcoinRpc {
    pub endpoint: String,
    pub testnet: bool,
}

#[derive(Debug, Deserialize)]
struct AddressStats {
    chain_stats: ChainStats,
    mempool_stats: MempoolStats,
}

#[derive(Debug, Deserialize)]
struct ChainStats {
    funded_txo_sum: u64,
    spent_txo_sum: u64,
}

#[derive(Debug, Deserialize)]
struct MempoolStats {
    funded_txo_sum: u64,
    spent_txo_sum: u64,
}

#[derive(Debug, Deserialize)]
struct UtxoItem {
    txid: String,
    vout: u32,
    value: u64,
    status: UtxoStatus,
}

#[derive(Debug, Deserialize)]
struct UtxoStatus {
    confirmed: bool,
}

#[derive(Debug, Clone)]
pub struct BtcUtxo {
    pub txid: [u8; 32],
    pub vout: u32,
    pub value: u64,
}

impl BitcoinRpc {
    /// Returns the **confirmed** UTXOs for `address`.
    ///
    /// Unconfirmed UTXOs are filtered out because mempool.space rejects
    /// transactions that spend mempool-only outputs (the node responds with
    /// the misleading `TX decode failed` error). Filtering here guarantees
    /// every UTXO we try to spend has at least 1 confirmation.
    pub fn get_utxos(&self, address: &str) -> Result<Vec<BtcUtxo>, String> {
        let url = format!(
            "{}/address/{}/utxo",
            self.endpoint.trim_end_matches('/'),
            address
        );
        let resp = http_client()
            .get(&url)
            .send()
            .map_err(|e| format!("UTXO HTTP: {}", e))?;
        let status = resp.status();
        let text = resp.text().map_err(|e| format!("UTXO read: {}", e))?;
        if !status.is_success() {
            return Err(format!(
                "UTXO HTTP {} from {} (body: {})",
                status,
                url,
                truncate(&text, 200)
            ));
        }
        let items: Vec<UtxoItem> = serde_json::from_str(&text)
            .map_err(|e| format!("UTXO JSON: {} (body: {})", e, truncate(&text, 200)))?;

        items
            .into_iter()
            .filter(|u| u.status.confirmed)
            .map(|u| {
                let txid_bytes =
                    hex::decode(&u.txid).map_err(|e| format!("txid hex '{}': {}", u.txid, e))?;
                if txid_bytes.len() != 32 {
                    return Err(format!(
                        "txid must be 32 bytes, got {} ('{}')",
                        txid_bytes.len(),
                        u.txid
                    ));
                }
                let mut txid = [0u8; 32];
                txid.copy_from_slice(&txid_bytes);
                Ok(BtcUtxo {
                    txid,
                    vout: u.vout,
                    value: u.value,
                })
            })
            .collect()
    }
}

impl RpcClient for BitcoinRpc {
    fn get_balance(&self, address: &str) -> Result<u128, String> {
        let url = format!(
            "{}/address/{}",
            self.endpoint.trim_end_matches('/'),
            address
        );
        let resp = http_client()
            .get(&url)
            .send()
            .map_err(|e| format!("HTTP error: {}", e))?;
        let status = resp.status();
        let text = resp.text().map_err(|e| format!("read: {}", e))?;
        if !status.is_success() {
            return Err(format!(
                "HTTP {} from {} (body: {})",
                status,
                url,
                truncate(&text, 200)
            ));
        }
        let stats: AddressStats = serde_json::from_str(&text)
            .map_err(|e| format!("JSON: {} (body: {})", e, truncate(&text, 200)))?;
        let confirmed = (stats.chain_stats.funded_txo_sum as u128)
            .saturating_sub(stats.chain_stats.spent_txo_sum as u128);
        let unconfirmed = (stats.mempool_stats.funded_txo_sum as u128)
            .saturating_sub(stats.mempool_stats.spent_txo_sum as u128);
        Ok(confirmed + unconfirmed)
    }

    fn broadcast(&self, tx: &[u8]) -> Result<String, String> {
        let url = format!("{}/tx", self.endpoint.trim_end_matches('/'));
        let hex_tx = hex::encode(tx);

        // ⚠️ mempool.space espera `text/plain` raw, NO JSON.
        let resp = http_client()
            .post(&url)
            .header("Content-Type", "text/plain")
            .body(hex_tx)
            .send()
            .map_err(|e| format!("broadcast HTTP: {}", e))?;

        let status = resp.status();
        let text = resp.text().map_err(|e| format!("broadcast read: {}", e))?;

        if !status.is_success() {
            return Err(format!(
                "broadcast HTTP {}: {}",
                status,
                truncate(&text, 300)
            ));
        }

        let txid = text.trim().to_string();
        if txid.len() != 64 || !txid.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!(
                "unexpected broadcast response (expected txid): {}",
                truncate(&text, 200)
            ));
        }
        Ok(txid)
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...", &s[..max])
    }
}

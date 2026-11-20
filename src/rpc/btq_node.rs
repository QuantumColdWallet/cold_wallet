//! Cliente JSON-RPC para un nodo **btq-core** (btq-ag/btq-core) — Fase 2 mainnet.
//!
//! A diferencia de [`super::btq::BtqRpc`] (que usa el explorer REST), este
//! cliente habla directamente con el JSON-RPC de un nodo btq-core, necesario
//! para mainnet y para los RPCs de wallet/multisig/PSBT de v0.5.0-testnet.
//!
//! ## RPCs de Dilithium P2MR (v0.5.0)
//!
//! - `getnewdilithiumaddress` — ahora devuelve **solo P2MR** (witness v2);
//!   rechaza cualquier otro `address_type` (migración P2MR-only, issue #33).
//! - `getdilithiumpubkey` — exporta la pubkey ML-DSA-44 de una address.
//! - `createdilithiummultisig` — registra un destino m-of-n P2MR. Todos los
//!   co-firmantes deben pasar el mismo `m` y las mismas pubkeys en el mismo orden.
//! - `walletcreatefundedpsbt` / `walletprocesspsbt` / `combinepsbt` /
//!   `finalizepsbt` / `decodepsbt` — workflow Dilithium PSBT.
//! - `sendrawtransaction` — broadcast.
//!
//! Puertos por defecto: mainnet RPC `8332`, testnet RPC `18332`
//! (btq-core `chainparamsbase.cpp`). El nodo P2P usa `9333` / `19333`.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Puerto RPC por defecto de btq-core mainnet.
pub const BTQ_MAINNET_RPC_PORT: u16 = 8332;
/// Puerto RPC por defecto de btq-core testnet.
pub const BTQ_TESTNET_RPC_PORT: u16 = 18332;

/// Cliente JSON-RPC para un nodo btq-core.
#[derive(Debug, Clone)]
pub struct BtqNodeRpc {
    /// Endpoint HTTP, p.ej. `http://127.0.0.1:18332`.
    pub endpoint: String,
    /// Usuario RPC (`rpcuser`).
    pub user: String,
    /// Password RPC (`rpcpassword`).
    pub password: String,
    /// Wallet objetivo (`-rpcwallet`), opcional.
    pub wallet: Option<String>,
}

impl BtqNodeRpc {
    /// Cliente testnet local por defecto (sin credenciales; configurarlas).
    pub fn testnet_local() -> Self {
        BtqNodeRpc {
            endpoint: format!("http://127.0.0.1:{}", BTQ_TESTNET_RPC_PORT),
            user: String::new(),
            password: String::new(),
            wallet: None,
        }
    }

    /// Cliente mainnet local por defecto.
    pub fn mainnet_local() -> Self {
        BtqNodeRpc {
            endpoint: format!("http://127.0.0.1:{}", BTQ_MAINNET_RPC_PORT),
            user: String::new(),
            password: String::new(),
            wallet: None,
        }
    }

    /// URL efectiva (añade `/wallet/<name>` si hay wallet objetivo).
    fn url(&self) -> String {
        match &self.wallet {
            Some(w) => format!("{}/wallet/{}", self.endpoint.trim_end_matches('/'), w),
            None => self.endpoint.trim_end_matches('/').to_string(),
        }
    }

    /// Llamada JSON-RPC genérica. Devuelve el campo `result`.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({
            "jsonrpc": "1.0",
            "id": "qwallet",
            "method": method,
            "params": params,
        });

        let mut req = super::http_client().post(self.url()).json(&body);
        if !self.user.is_empty() || !self.password.is_empty() {
            req = req.basic_auth(&self.user, Some(&self.password));
        }
        let resp = req
            .send()
            .map_err(|e| format!("BTQ node RPC HTTP ({}): {}", method, e))?;

        let status = resp.status();
        let text = resp
            .text()
            .map_err(|e| format!("BTQ node RPC read ({}): {}", method, e))?;

        let parsed: RpcResponse = serde_json::from_str(&text).map_err(|e| {
            format!(
                "BTQ node RPC JSON ({}): {} (HTTP {}, body: {})",
                method,
                e,
                status,
                truncate(&text, 200)
            )
        })?;

        if let Some(err) = parsed.error {
            return Err(format!(
                "BTQ node RPC error ({}): code={} message={}",
                method, err.code, err.message
            ));
        }
        if !status.is_success() {
            return Err(format!(
                "BTQ node RPC HTTP {} ({}): {}",
                status,
                method,
                truncate(&text, 200)
            ));
        }
        parsed
            .result
            .ok_or_else(|| format!("BTQ node RPC ({}): missing result", method))
    }

    // ---- RPCs de información de cadena ----

    /// `getblockchaininfo` — estado de la cadena (chain, blocks, headers,
    /// bestblockhash, difficulty, LWMA window, softforks).
    pub fn get_blockchain_info(&self) -> Result<Value, String> {
        self.call("getblockchaininfo", json!([]))
    }

    /// `getnetworkinfo` — versión del nodo, protocolversion, connections.
    pub fn get_network_info(&self) -> Result<Value, String> {
        self.call("getnetworkinfo", json!([]))
    }

    // ---- RPCs Dilithium P2MR (v0.5.0) ----

    /// `getnewdilithiumaddress` — genera una address P2MR (witness v2).
    ///
    /// En v0.5.0 solo se admite P2MR; el nodo rechaza otros `address_type`.
    /// Devuelve la address bech32m (`qbtc1z…`/`tbtq1z…`/`qcrt1z…`).
    /// El nodo responde un objeto `{address, p2mr_id, scriptPubKey, merkle_root}`;
    /// aquí se extrae `address`. Usar [`Self::get_new_dilithium_address_info`]
    /// si se necesita el `p2mr_id` (p.ej. para `getdilithiumpubkey`).
    pub fn get_new_dilithium_address(&self, label: Option<&str>) -> Result<String, String> {
        let result = self.get_new_dilithium_address_info(label)?;
        result
            .get("address")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "getnewdilithiumaddress: missing 'address' field".into())
    }

    /// Variante que devuelve el objeto completo de `getnewdilithiumaddress`
    /// (`address`, `p2mr_id`, `scriptPubKey`, `merkle_root`).
    pub fn get_new_dilithium_address_info(&self, label: Option<&str>) -> Result<Value, String> {
        let params = match label {
            Some(l) => json!([l, "p2mr"]),
            None => json!(["", "p2mr"]),
        };
        self.call("getnewdilithiumaddress", params)
    }

    /// `getdilithiumpubkey` — exporta las pubkeys ML-DSA-44 (hex) de un destino
    /// P2MR, identificado por su **`p2mr_id`** (no por la address).
    ///
    /// Devuelve las pubkeys en el orden de la hoja (`pubkeys[].pubkey`). Para un
    /// destino single-key hay una; para multisig, varias.
    pub fn get_dilithium_pubkeys(&self, p2mr_id: &str) -> Result<Vec<String>, String> {
        let result = self.call("getdilithiumpubkey", json!([p2mr_id]))?;
        let arr = result
            .get("pubkeys")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "getdilithiumpubkey: missing 'pubkeys' array".to_string())?;
        let mut out = Vec::new();
        for item in arr {
            let pk = item
                .get("pubkey")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "getdilithiumpubkey: entry missing 'pubkey'".to_string())?;
            out.push(pk.to_string());
        }
        if out.is_empty() {
            return Err("getdilithiumpubkey: empty pubkeys".into());
        }
        Ok(out)
    }

    /// `createdilithiummultisig` — registra un destino m-of-n P2MR.
    ///
    /// `pubkeys_hex` en el orden acordado por los co-firmantes. Devuelve el
    /// objeto con `address`, `p2mr_id`, `scriptPubKey`, `merkle_root`,
    /// **`leaf_script`** (hoja acumuladora Dilithium) y `signers_available`.
    pub fn create_dilithium_multisig(
        &self,
        threshold: u8,
        pubkeys_hex: &[String],
    ) -> Result<Value, String> {
        self.call("createdilithiummultisig", json!([threshold, pubkeys_hex]))
    }

    // ---- RPCs PSBT (workflow Dilithium) ----

    /// `walletcreatefundedpsbt` — crea un PSBT sin firmar financiado.
    ///
    /// `inputs`: `[{"txid":…,"vout":…}]`; `outputs`: `[{address: amount}]`.
    /// Devuelve el objeto con `psbt` (base64), `fee`, `changepos`.
    pub fn wallet_create_funded_psbt(
        &self,
        inputs: Value,
        outputs: Value,
        options: Value,
    ) -> Result<Value, String> {
        self.call(
            "walletcreatefundedpsbt",
            json!([inputs, outputs, 0, options]),
        )
    }

    /// `walletprocesspsbt` — añade las firmas Dilithium de este wallet al PSBT.
    /// Devuelve el objeto con `psbt` (base64) y `complete`.
    pub fn wallet_process_psbt(&self, psbt_base64: &str) -> Result<Value, String> {
        self.call(
            "walletprocesspsbt",
            json!([psbt_base64, true, "ALL", true, false]),
        )
    }

    /// `combinepsbt` — combina copias firmadas independientemente del mismo PSBT.
    pub fn combine_psbt(&self, psbts_base64: &[String]) -> Result<String, String> {
        let result = self.call("combinepsbt", json!([psbts_base64]))?;
        result
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| "combinepsbt: expected base64 string".into())
    }

    /// `finalizepsbt` — ensambla el witness y extrae la tx hex si está completa.
    /// Devuelve el objeto con `hex` (si complete) y `complete`.
    pub fn finalize_psbt(&self, psbt_base64: &str) -> Result<Value, String> {
        self.call("finalizepsbt", json!([psbt_base64, true]))
    }

    /// `decodepsbt` — decodifica un PSBT (progreso de firma por input).
    pub fn decode_psbt(&self, psbt_base64: &str) -> Result<Value, String> {
        self.call("decodepsbt", json!([psbt_base64]))
    }

    // ---- Broadcast ----

    /// `sendrawtransaction` — broadcast de una tx hex. Devuelve el txid.
    pub fn send_raw_transaction(&self, tx_hex: &str) -> Result<String, String> {
        let result = self.call("sendrawtransaction", json!([tx_hex]))?;
        result
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| "sendrawtransaction: expected txid string".into())
    }

    /// `testmempoolaccept` — valida una tx hex sin broadcast (dry-run).
    pub fn test_mempool_accept(&self, tx_hex: &str) -> Result<Value, String> {
        self.call("testmempoolaccept", json!([[tx_hex]]))
    }
}

#[derive(Debug, Deserialize)]
struct RpcResponse {
    result: Option<Value>,
    error: Option<RpcError>,
    #[allow(dead_code)]
    id: Option<Value>,
}

#[derive(Debug, Deserialize, Serialize)]
struct RpcError {
    code: i64,
    message: String,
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
    fn test_default_endpoints() {
        let t = BtqNodeRpc::testnet_local();
        assert!(t.endpoint.contains("18332"));
        let m = BtqNodeRpc::mainnet_local();
        assert!(m.endpoint.contains("8332"));
    }

    #[test]
    fn test_url_with_wallet() {
        let mut rpc = BtqNodeRpc::testnet_local();
        assert_eq!(rpc.url(), "http://127.0.0.1:18332");
        rpc.wallet = Some("signerA".into());
        assert_eq!(rpc.url(), "http://127.0.0.1:18332/wallet/signerA");
    }

    #[test]
    fn test_url_trailing_slash() {
        let mut rpc = BtqNodeRpc::testnet_local();
        rpc.endpoint = "http://127.0.0.1:18332/".into();
        assert_eq!(rpc.url(), "http://127.0.0.1:18332");
    }

    #[test]
    fn test_rpc_error_parsing() {
        let body =
            r#"{"result":null,"error":{"code":-5,"message":"Invalid address"},"id":"qwallet"}"#;
        let parsed: RpcResponse = serde_json::from_str(body).unwrap();
        assert!(parsed.error.is_some());
        assert_eq!(parsed.error.unwrap().code, -5);
    }

    #[test]
    fn test_rpc_result_parsing() {
        let body = r#"{"result":"tbtq1zabc","error":null,"id":"qwallet"}"#;
        let parsed: RpcResponse = serde_json::from_str(body).unwrap();
        assert_eq!(parsed.result.unwrap().as_str().unwrap(), "tbtq1zabc");
    }
}

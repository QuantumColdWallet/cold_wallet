//! Observabilidad on-chain del programa de puntos.
//!
//! El backend no depende de `solana-sdk`: habla JSON-RPC
//! (`getProgramAccounts`) y decodifica a mano los layouts fijos de
//! `programs/quantum-points/src/state.rs` (discriminator Anchor de 8 B +
//! campos Borsh). Sirve para responder "¿la Config on-chain tiene los tiers
//! correctos y el backend_signer esperado?" sin `solana account` + decodificar
//! a mano, que es frágil en una auditoría.
//!
//! Limitación conocida: `getProgramAccounts` debe estar permitido por el RPC
//! (el validator local y los RPC públicos de devnet lo permiten; algunos
//! proveedores gestionados lo desactivan).

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// RPC público de devnet (el programa actual vive ahí).
pub const DEFAULT_RPC_URL: &str = "https://api.devnet.solana.com";
/// Program id desplegado en devnet.
pub const DEFAULT_PROGRAM_ID: &str = "GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb";

/// Offset del string `btq_address` dentro de `PointCounter`
/// (8 discriminator + 32 authority + 4 longitud).
const COUNTER_ADDRESS_OFFSET: usize = 44;

/// Discriminator Anchor: `sha256("account:<Nombre>")[..8]`.
pub fn discriminator(account: &str) -> [u8; 8] {
    let hash = Sha256::digest(format!("account:{account}").as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&hash[..8]);
    out
}

fn b64(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

/// Vista serializable de la cuenta `Config` (193 B).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigView {
    /// Pubkey de la cuenta PDA.
    pub address: String,
    pub admin: String,
    /// Hex de la pubkey Ed25519 autorizada a firmar.
    pub backend_signer_hex: String,
    pub usdc_mint: String,
    pub treasury_usdc_ata: String,
    pub price_x3: u64,
    pub ttl_x3_secs: i64,
    pub price_x5: u64,
    pub ttl_x5_secs: i64,
    pub price_x10: u64,
    pub ttl_x10_secs: i64,
    pub price_x20: u64,
    pub ttl_x20_secs: i64,
    pub bump: u8,
}

/// Vista serializable de la cuenta `PointCounter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CounterView {
    /// Pubkey de la cuenta PDA.
    pub address: String,
    pub authority: String,
    pub btq_address: String,
    pub points: u64,
    pub tx_count: u64,
    pub last_reset_day: i64,
    pub daily_tx_count: u8,
    /// Límite diario de acreditaciones. Es una constante de `points-core`
    /// (`DAILY_LIMIT`), no un campo de la cuenta: el programa aplica el mismo
    /// valor, así que se expone aquí para que quien lea el JSON no tenga que
    /// abrir el código fuente.
    pub daily_limit: u8,
    pub last_ip_commitment_hex: String,
    pub bump: u8,
}

/// Cursor con comprobación de límites: la data viene del RPC, no se confía.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| anyhow!("offset desbordado"))?;
        if end > self.data.len() {
            bail!(
                "cuenta truncada: faltan {} B en el offset {}",
                end - self.data.len(),
                self.pos
            );
        }
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into()?))
    }

    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into()?))
    }

    fn pubkey(&mut self) -> Result<String> {
        Ok(bs58::encode(self.take(32)?).into_string())
    }

    fn string(&mut self) -> Result<String> {
        let len = self.u32()? as usize;
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).context("string no UTF-8 en la cuenta")
    }

    fn hex32(&mut self) -> Result<String> {
        Ok(hex::encode(self.take(32)?))
    }
}

/// Decodifica `Config` (discriminator incluido).
pub fn decode_config(address: &str, data: &[u8]) -> Result<ConfigView> {
    let mut r = Reader::new(data);
    let disc = r.take(8)?;
    if disc != discriminator("Config") {
        bail!("discriminator inesperado: no es una cuenta Config");
    }
    Ok(ConfigView {
        address: address.to_string(),
        admin: r.pubkey()?,
        backend_signer_hex: hex::encode(r.take(32)?),
        usdc_mint: r.pubkey()?,
        treasury_usdc_ata: r.pubkey()?,
        price_x3: r.u64()?,
        ttl_x3_secs: r.i64()?,
        price_x5: r.u64()?,
        ttl_x5_secs: r.i64()?,
        price_x10: r.u64()?,
        ttl_x10_secs: r.i64()?,
        price_x20: r.u64()?,
        ttl_x20_secs: r.i64()?,
        bump: r.u8()?,
    })
}

/// Decodifica `PointCounter` (discriminator incluido).
pub fn decode_counter(address: &str, data: &[u8]) -> Result<CounterView> {
    let mut r = Reader::new(data);
    let disc = r.take(8)?;
    if disc != discriminator("PointCounter") {
        bail!("discriminator inesperado: no es una cuenta PointCounter");
    }
    Ok(CounterView {
        address: address.to_string(),
        authority: r.pubkey()?,
        btq_address: r.string()?,
        points: r.u64()?,
        tx_count: r.u64()?,
        last_reset_day: r.i64()?,
        daily_tx_count: r.u8()?,
        daily_limit: points_core::DAILY_LIMIT,
        last_ip_commitment_hex: r.hex32()?,
        bump: r.u8()?,
    })
}

/// Llama a `getProgramAccounts` y devuelve `(pubkey, data)` en base64 decodificado.
fn program_accounts(
    rpc_url: &str,
    program_id: &str,
    filters: Value,
) -> Result<Vec<(String, Vec<u8>)>> {
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .context("construyendo el cliente HTTP")?;
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getProgramAccounts",
        "params": [
            program_id,
            {
                "encoding": "base64",
                "filters": filters,
                "dataSlice": { "offset": 0, "length": 512 }
            }
        ]
    });
    let response: Value = client
        .post(rpc_url)
        .json(&body)
        .send()
        .with_context(|| format!("RPC {rpc_url}"))?
        .error_for_status()
        .with_context(|| format!("RPC {rpc_url} devolvió un error HTTP"))?
        .json()
        .context("la respuesta del RPC no es JSON")?;

    if let Some(err) = response.get("error") {
        bail!("RPC error: {err}");
    }
    let accounts = response
        .get("result")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("respuesta del RPC sin `result`"))?;

    let mut out = Vec::with_capacity(accounts.len());
    for item in accounts {
        let pubkey = item
            .get("pubkey")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("cuenta sin `pubkey`"))?;
        let encoded = item
            .pointer("/account/data/0")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("cuenta sin `data`"))?;
        let data = BASE64
            .decode(encoded)
            .context("data de la cuenta no es base64")?;
        out.push((pubkey.to_string(), data));
    }
    Ok(out)
}

/// Lee la única cuenta `Config` del programa.
pub fn fetch_config(rpc_url: &str, program_id: &str) -> Result<ConfigView> {
    let filters = json!([
        { "memcmp": { "offset": 0, "bytes": b64(&discriminator("Config")), "encoding": "base64" } }
    ]);
    let accounts = program_accounts(rpc_url, program_id, filters)?;
    match accounts.len() {
        0 => bail!("no hay cuenta Config en el programa {program_id} ({rpc_url})"),
        1 => {
            let (address, data) = &accounts[0];
            decode_config(address, data)
        }
        n => bail!("se esperaba 1 cuenta Config y hay {n}"),
    }
}

/// Lee el `PointCounter` de una dirección BTQ.
///
/// Primero filtra por `memcmp` en el offset del string; si el RPC no devuelve
/// nada (layout cambiado, cuenta creada con otra versión), cae a filtrar solo
/// por discriminator y compara el `btq_address` decodificado.
pub fn fetch_counter(rpc_url: &str, program_id: &str, btq_address: &str) -> Result<CounterView> {
    let disc = discriminator("PointCounter");
    let filtered = json!([
        { "memcmp": { "offset": 0, "bytes": b64(&disc), "encoding": "base64" } },
        { "memcmp": { "offset": COUNTER_ADDRESS_OFFSET, "bytes": b64(btq_address.as_bytes()), "encoding": "base64" } }
    ]);
    let mut accounts = program_accounts(rpc_url, program_id, filtered)?;

    if accounts.is_empty() {
        let all = json!([
            { "memcmp": { "offset": 0, "bytes": b64(&disc), "encoding": "base64" } }
        ]);
        accounts = program_accounts(rpc_url, program_id, all)?
            .into_iter()
            .filter(|(address, data)| {
                decode_counter(address, data).is_ok_and(|c| c.btq_address == btq_address)
            })
            .collect();
    }

    match accounts.len() {
        0 => bail!("no hay PointCounter para {btq_address} en {program_id}"),
        1 => {
            let (address, data) = &accounts[0];
            decode_counter(address, data)
        }
        n => bail!("hay {n} PointCounter para {btq_address}; se esperaba 1"),
    }
}

/// Formatea unidades USDC (6 decimales) como `"10.00 USDC"`.
pub fn format_usdc(units: u64) -> String {
    format!(
        "{}.{:02} USDC",
        units / 1_000_000,
        (units % 1_000_000) / 10_000
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: &str = "tbtq1zyj8f6tz8gq6t0tvraqp676eunr067554ytwwwshff5pnwven5e9qznknxj";

    #[test]
    fn discriminators_match_anchor_convention() {
        assert_eq!(hex::encode(discriminator("Config")), "9b0caae01efacc82");
        assert_eq!(
            hex::encode(discriminator("PointCounter")),
            "021a1774c9b6b4f5"
        );
    }

    fn config_bytes() -> Vec<u8> {
        let mut data = discriminator("Config").to_vec();
        data.extend_from_slice(&[1u8; 32]); // admin
        data.extend_from_slice(&[2u8; 32]); // backend_signer
        data.extend_from_slice(&[3u8; 32]); // usdc_mint
        data.extend_from_slice(&[4u8; 32]); // treasury
        for (price, ttl) in [
            (3_000_000u64, 604_800i64),
            (5_000_000, 1_296_000),
            (10_000_000, 2_592_000),
            (20_000_000, 2_592_000),
        ] {
            data.extend_from_slice(&price.to_le_bytes());
            data.extend_from_slice(&ttl.to_le_bytes());
        }
        data.push(255);
        data
    }

    #[test]
    fn decodes_config() {
        let data = config_bytes();
        // 8 (discriminator Anchor) + 193 (Config::LEN) = 201 B on-chain.
        assert_eq!(data.len(), 201);
        let view = decode_config("Cfg111", &data).unwrap();
        assert_eq!(view.address, "Cfg111");
        assert_eq!(view.backend_signer_hex, "02".repeat(32));
        assert_eq!(view.price_x3, 3_000_000);
        assert_eq!(view.ttl_x3_secs, 604_800);
        assert_eq!(view.price_x20, 20_000_000);
        assert_eq!(view.bump, 255);
    }

    fn counter_bytes(address: &str) -> Vec<u8> {
        let mut data = discriminator("PointCounter").to_vec();
        data.extend_from_slice(&[7u8; 32]); // authority
        data.extend_from_slice(&(address.len() as u32).to_le_bytes());
        data.extend_from_slice(address.as_bytes());
        data.extend_from_slice(&1_000u64.to_le_bytes());
        data.extend_from_slice(&10u64.to_le_bytes());
        data.extend_from_slice(&20_000i64.to_le_bytes());
        data.push(3);
        data.extend_from_slice(&[9u8; 32]);
        data.push(254);
        data
    }

    #[test]
    fn decodes_counter_with_variable_string() {
        let data = counter_bytes(ADDRESS);
        let view = decode_counter("Cnt111", &data).unwrap();
        assert_eq!(view.btq_address, ADDRESS);
        assert_eq!(view.points, 1_000);
        assert_eq!(view.tx_count, 10);
        assert_eq!(view.last_reset_day, 20_000);
        assert_eq!(view.daily_tx_count, 3);
        assert_eq!(view.daily_limit, 10);
        assert_eq!(view.daily_limit, points_core::DAILY_LIMIT);
        assert_eq!(view.last_ip_commitment_hex, "09".repeat(32));
        assert_eq!(view.bump, 254);
    }

    #[test]
    fn rejects_wrong_discriminator() {
        let mut data = config_bytes();
        data[0] ^= 0xff;
        assert!(decode_config("x", &data).is_err());
    }

    #[test]
    fn rejects_truncated_account() {
        let data = config_bytes();
        assert!(decode_config("x", &data[..100]).is_err());
    }

    #[test]
    fn formats_usdc() {
        assert_eq!(format_usdc(10_000_000), "10.00 USDC");
        assert_eq!(format_usdc(3_000_000), "3.00 USDC");
        assert_eq!(format_usdc(1), "0.00 USDC");
    }
}

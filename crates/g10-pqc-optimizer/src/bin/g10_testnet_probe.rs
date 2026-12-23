//! `g10_testnet_probe` — verificación en vivo de los modelos del crate contra
//! las testnets públicas de Bitcoin (testnet4), Ethereum (Sepolia) y Solana
//! (devnet).
//!
//! No firma ni envía transacciones: consulta RPC/exploradores públicos y
//! contrasta los parámetros reales de cada red con las constantes del modelo
//! (límites de bloque, suelo de calldata, gas intrínseco, tiempo de slot,
//! límite de tamaño de tx, presupuesto de CU, y estructura de una tx Bitcoin
//! real cuando se pasa `--btc-tx <txid>`).
//!
//! Uso:
//!   `g10_testnet_probe [--chain all|bitcoin|ethereum|solana] [--json ruta]`
//!   `[--btc-tx <txid>] [--sol-tx <sig>] [--sol-slots-sec <segundos>]`

use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use g10_pqc_optimizer::pqc::bitcoin::{
    base_tx_bytes, compact_size_len, serialized_weight, vsize_from_weight, MAX_BLOCK_VSIZE_VB,
    MAX_BLOCK_WEIGHT_WU,
};
use g10_pqc_optimizer::pqc::ethereum::{
    CALLDATA_GAS_PER_BYTE, TRANSFER_GAS_EXISTING, TRANSFER_GAS_EXISTING_NO_VALUE,
    TRANSFER_GAS_NEW_ACCOUNT, TRANSFER_GAS_SELF,
};
use g10_pqc_optimizer::pqc::solana::{
    BLOCK_CU_BUDGET, MAX_CU_PER_TX, SLOT_SECS, TX_LIMIT_BASE_BYTES,
};
use g10_pqc_optimizer::sim::{ETH_BLOCK_GAS, ETH_SLOT_SECS};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const BTC_API: &str = "https://mempool.space/testnet4/api";
const ETH_RPC: &str = "https://ethereum-sepolia-rpc.publicnode.com";
const SOL_RPC: &str = "https://api.devnet.solana.com";
const ETH_CHAIN_ID: u64 = 11_155_111;
/// Dirección con fondos usada SOLO como `from` en `eth_estimateGas` (no se
/// firma nada). Su saldo no se modifica.
const ETH_FUNDED_FOR_ESTIMATE: &str = "0x6Cc9397c3B38739daCbfaA68EaD5F5D77Ba5F455";
const ETH_BURN: &str = "0x000000000000000000000000000000000000dEaD";
const BTC_SAMPLE_TXS: usize = 20;

/// Estado de una comprobación.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProbeStatus {
    Pass,
    Fail,
    Info,
}

/// Una comprobación modelo vs red.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeCheck {
    pub id: String,
    pub description: String,
    pub model: String,
    pub observed: String,
    pub status: ProbeStatus,
}

impl ProbeCheck {
    fn new(
        id: &str,
        description: &str,
        model: String,
        observed: String,
        status: ProbeStatus,
    ) -> Self {
        Self {
            id: id.to_string(),
            description: description.to_string(),
            model,
            observed,
            status,
        }
    }
}

/// Resultado de una cadena.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainProbe {
    pub chain: String,
    pub endpoint: String,
    pub checks: Vec<ProbeCheck>,
    pub evidence: Value,
}

/// Informe completo.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeReport {
    pub timestamp_unix: u64,
    pub chains: Vec<ChainProbe>,
}

impl ProbeReport {
    fn count(&self, status: ProbeStatus) -> usize {
        self.chains
            .iter()
            .flat_map(|c| c.checks.iter())
            .filter(|c| c.status == status)
            .count()
    }
}

fn make_client() -> Result<Client, String> {
    Client::builder()
        .timeout(Duration::from_secs(40))
        .user_agent("g10-testnet-probe/0.1")
        .build()
        .map_err(|e| format!("cliente HTTP: {e}"))
}

fn get_text(client: &Client, url: &str) -> Result<String, String> {
    let resp = client
        .get(url)
        .send()
        .map_err(|e| format!("GET {url}: {e}"))?;
    let status = resp.status();
    let text = resp.text().map_err(|e| format!("GET {url} cuerpo: {e}"))?;
    if !status.is_success() {
        let head: String = text.chars().take(200).collect();
        return Err(format!("GET {url}: HTTP {status}: {head}"));
    }
    Ok(text)
}

fn get_json(client: &Client, url: &str) -> Result<Value, String> {
    let text = get_text(client, url)?;
    serde_json::from_str(&text).map_err(|e| format!("GET {url}: JSON inválido: {e}"))
}

fn rpc_raw(client: &Client, url: &str, method: &str, params: Value) -> Result<Value, String> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let resp = client
        .post(url)
        .json(&body)
        .send()
        .map_err(|e| format!("{method}: {e}"))?;
    resp.json::<Value>()
        .map_err(|e| format!("{method}: respuesta no JSON: {e}"))
}

fn rpc(client: &Client, url: &str, method: &str, params: Value) -> Result<Value, String> {
    let value = rpc_raw(client, url, method, params)?;
    if let Some(error) = value.get("error") {
        return Err(format!("{method}: {error}"));
    }
    value
        .get("result")
        .cloned()
        .ok_or_else(|| format!("{method}: respuesta sin result"))
}

fn hex_u64(value: &Value) -> Result<u64, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("se esperaba hex string, llegó {value}"))?;
    let trimmed = s.strip_prefix("0x").unwrap_or(s);
    u64::from_str_radix(trimmed, 16).map_err(|e| format!("hex inválido {s}: {e}"))
}

// ───────────────────────────── Bitcoin ─────────────────────────────

fn probe_bitcoin(client: &Client, btc_tx: Option<&str>) -> ChainProbe {
    let mut checks = Vec::new();
    let mut evidence = json!({});

    // 1. Límite de peso por bloque con los últimos bloques.
    match get_json(client, &format!("{BTC_API}/v1/blocks")) {
        Ok(blocks) => {
            let weights: Vec<u64> = blocks
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|b| b.get("weight").and_then(Value::as_u64))
                .collect();
            let max_weight = weights.iter().copied().max().unwrap_or(0);
            let ok = !weights.is_empty() && max_weight <= MAX_BLOCK_WEIGHT_WU;
            checks.push(ProbeCheck::new(
                "btc_block_weight",
                "peso máximo de los últimos bloques ≤ límite de consenso",
                format!("{MAX_BLOCK_WEIGHT_WU} WU ({MAX_BLOCK_VSIZE_VB} vB)"),
                format!(
                    "{} bloques, max {} WU ({} vB)",
                    weights.len(),
                    max_weight,
                    vsize_from_weight(max_weight)
                ),
                if ok {
                    ProbeStatus::Pass
                } else {
                    ProbeStatus::Fail
                },
            ));
            evidence["blocks"] = json!({
                "sampled": weights.len(),
                "max_weight_wu": max_weight,
                "max_vsize_vb": vsize_from_weight(max_weight),
            });
        }
        Err(e) => checks.push(ProbeCheck::new(
            "btc_block_weight",
            "peso máximo de los últimos bloques ≤ límite de consenso",
            format!("{MAX_BLOCK_WEIGHT_WU} WU"),
            e,
            ProbeStatus::Fail,
        )),
    }

    // 2. Tarifas recomendadas (contexto).
    if let Ok(fees) = get_json(client, &format!("{BTC_API}/v1/fees/recommended")) {
        evidence["fees_recommended"] = fees;
    }

    // 3. Muestreo de salidas P2MR (witness v2: OP_2 OP_PUSHBYTES_32 <32 B>) en
    //    el último bloque: BIP-360 sigue en draft, se espera 0.
    match scan_last_block_outputs(client) {
        Ok((sampled, p2mr_outputs, total_outputs)) => {
            let ok = p2mr_outputs == 0;
            checks.push(ProbeCheck::new(
                "btc_p2mr_draft",
                "salidas P2MR (witness v2) en el último bloque: BIP-360 en draft",
                "0 salidas P2MR esperadas en testnet4".to_string(),
                format!(
                    "{p2mr_outputs} P2MR en {} salidas de {} tx muestreadas",
                    total_outputs, sampled
                ),
                if ok {
                    ProbeStatus::Pass
                } else {
                    ProbeStatus::Info
                },
            ));
            evidence["p2mr_scan"] = json!({
                "tx_sampled": sampled,
                "outputs": total_outputs,
                "p2mr_outputs": p2mr_outputs,
            });
        }
        Err(e) => checks.push(ProbeCheck::new(
            "btc_p2mr_draft",
            "salidas P2MR en el último bloque",
            "0 salidas P2MR esperadas".to_string(),
            e,
            ProbeStatus::Info,
        )),
    }

    // 4. Tx real opcional: valida la fórmula base/witness/vsize del modelo.
    if let Some(txid) = btc_tx {
        probe_bitcoin_tx(client, txid, &mut checks, &mut evidence);
    }

    ChainProbe {
        chain: "bitcoin".to_string(),
        endpoint: BTC_API.to_string(),
        checks,
        evidence,
    }
}

fn scan_last_block_outputs(client: &Client) -> Result<(usize, usize, usize), String> {
    let hash = get_text(client, &format!("{BTC_API}/blocks/tip/hash"))?;
    let txids = get_json(client, &format!("{BTC_API}/block/{}/txids", hash.trim()))?;
    let txids = txids.as_array().ok_or("txids no es array")?;
    let mut sampled = 0_usize;
    let mut p2mr = 0_usize;
    let mut outputs = 0_usize;
    for txid in txids.iter().take(BTC_SAMPLE_TXS) {
        let Some(txid) = txid.as_str() else { continue };
        let tx = get_json(client, &format!("{BTC_API}/tx/{txid}"))?;
        sampled += 1;
        if let Some(vouts) = tx.get("vout").and_then(Value::as_array) {
            for vout in vouts {
                outputs += 1;
                if let Some(spk) = vout.get("scriptpubkey").and_then(Value::as_str) {
                    // 34 B = 68 hex; OP_2 (0x52) OP_PUSHBYTES_32 (0x20).
                    if spk.len() == 68 && spk.starts_with("5220") {
                        p2mr += 1;
                    }
                }
            }
        }
    }
    Ok((sampled, p2mr, outputs))
}

/// Transacción Bitcoin parseada de su serialización wire.
#[derive(Debug, Clone)]
struct ParsedTx {
    version: u32,
    segwit: bool,
    input_script_sig_lens: Vec<u32>,
    output_script_lens: Vec<u32>,
    witness_bytes: u64,
    base_bytes: u64,
    weight: u64,
    vsize: u64,
    total_bytes: u64,
}

fn take<'a>(bytes: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], String> {
    let end = pos
        .checked_add(n)
        .ok_or_else(|| "desbordamiento de offset".to_string())?;
    if end > bytes.len() {
        return Err(format!("tx truncada en offset {} (faltan {} B)", *pos, n));
    }
    let out = &bytes[*pos..end];
    *pos = end;
    Ok(out)
}

fn read_u32_le(bytes: &[u8], pos: &mut usize) -> Result<u32, String> {
    let b = take(bytes, pos, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_compact(bytes: &[u8], pos: &mut usize) -> Result<u64, String> {
    let first = take(bytes, pos, 1)?[0];
    match first {
        0x00..=0xfc => Ok(u64::from(first)),
        0xfd => {
            let b = take(bytes, pos, 2)?;
            Ok(u64::from(u16::from_le_bytes([b[0], b[1]])))
        }
        0xfe => {
            let b = take(bytes, pos, 4)?;
            Ok(u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
        }
        0xff => {
            let b = take(bytes, pos, 8)?;
            Ok(u64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }
    }
}

fn cs_len(v: u64) -> u64 {
    u64::from(compact_size_len(v))
}

fn parse_tx_hex(hex_str: &str) -> Result<ParsedTx, String> {
    let bytes = hex::decode(hex_str.trim()).map_err(|e| format!("hex inválido: {e}"))?;
    let mut pos = 0_usize;
    let version = read_u32_le(&bytes, &mut pos)?;
    let mut segwit = false;
    if pos + 2 <= bytes.len() && bytes[pos] == 0x00 && bytes[pos + 1] == 0x01 {
        segwit = true;
        pos += 2;
    }
    let n_in = read_compact(&bytes, &mut pos)? as usize;
    let mut input_script_sig_lens = Vec::with_capacity(n_in);
    for _ in 0..n_in {
        take(&bytes, &mut pos, 36)?; // txid (32) + vout (4)
        let script_len = read_compact(&bytes, &mut pos)? as usize;
        take(&bytes, &mut pos, script_len)?;
        take(&bytes, &mut pos, 4)?; // sequence
        input_script_sig_lens.push(script_len as u32);
    }
    let n_out = read_compact(&bytes, &mut pos)? as usize;
    let mut output_script_lens = Vec::with_capacity(n_out);
    for _ in 0..n_out {
        take(&bytes, &mut pos, 8)?; // value
        let script_len = read_compact(&bytes, &mut pos)? as usize;
        take(&bytes, &mut pos, script_len)?;
        output_script_lens.push(script_len as u32);
    }
    let mut witness_bytes = 0_u64;
    if segwit {
        for _ in 0..n_in {
            let items = read_compact(&bytes, &mut pos)?;
            witness_bytes += cs_len(items);
            for _ in 0..items {
                let item_len = read_compact(&bytes, &mut pos)?;
                take(&bytes, &mut pos, item_len as usize)?;
                witness_bytes += cs_len(item_len) + item_len;
            }
        }
    }
    take(&bytes, &mut pos, 4)?; // locktime
    let total_bytes = bytes.len() as u64;
    let model_base = base_tx_bytes(&input_script_sig_lens, &output_script_lens);
    let parsed_base = total_bytes - u64::from(segwit) * 2 - witness_bytes;
    let weight = serialized_weight(model_base, witness_bytes);
    Ok(ParsedTx {
        version,
        segwit,
        input_script_sig_lens,
        output_script_lens,
        witness_bytes,
        base_bytes: parsed_base,
        weight,
        vsize: vsize_from_weight(weight),
        total_bytes,
    })
}

fn probe_bitcoin_tx(
    client: &Client,
    txid: &str,
    checks: &mut Vec<ProbeCheck>,
    evidence: &mut Value,
) {
    let hex_str = match get_text(client, &format!("{BTC_API}/tx/{txid}/hex")) {
        Ok(h) => h,
        Err(e) => {
            checks.push(ProbeCheck::new(
                "btc_tx_structure",
                "estructura de tx Bitcoin real vs modelo base/witness",
                "base_tx_bytes + weight + vsize".to_string(),
                e,
                ProbeStatus::Fail,
            ));
            return;
        }
    };
    let parsed = match parse_tx_hex(&hex_str) {
        Ok(p) => p,
        Err(e) => {
            checks.push(ProbeCheck::new(
                "btc_tx_structure",
                "estructura de tx Bitcoin real vs modelo base/witness",
                "base_tx_bytes + weight + vsize".to_string(),
                e,
                ProbeStatus::Fail,
            ));
            return;
        }
    };
    let model_base = base_tx_bytes(&parsed.input_script_sig_lens, &parsed.output_script_lens);
    let base_ok = model_base == parsed.base_bytes;
    let model_weight = serialized_weight(parsed.base_bytes, parsed.witness_bytes);
    let weight_ok = parsed.weight == model_weight;
    let vsize_ok = parsed.vsize == parsed.weight.div_ceil(4);
    checks.push(ProbeCheck::new(
        "btc_tx_base_formula",
        "base sin witness = 8 + compact(in) + Σ(36+4+1+ss) + compact(out) + Σ(8+len+compact)",
        format!("{} B (modelo)", model_base),
        format!("{} B (parseada)", parsed.base_bytes),
        if base_ok {
            ProbeStatus::Pass
        } else {
            ProbeStatus::Fail
        },
    ));
    checks.push(ProbeCheck::new(
        "btc_tx_weight_vsize",
        "weight = 4·base + witness + 2 (marker/flag); vsize = ⌈weight/4⌉",
        format!("{} WU / {} vB", parsed.weight, parsed.vsize),
        format!(
            "{} WU / {} vB (witness {} B, {} B totales)",
            parsed.weight,
            vsize_from_weight(parsed.weight),
            parsed.witness_bytes,
            parsed.total_bytes
        ),
        if weight_ok && vsize_ok {
            ProbeStatus::Pass
        } else {
            ProbeStatus::Fail
        },
    ));
    if let Ok(tx) = get_json(client, &format!("{BTC_API}/tx/{txid}")) {
        evidence["tx"] = tx;
    }
    evidence["tx_parsed"] = json!({
        "txid": txid,
        "version": parsed.version,
        "segwit": parsed.segwit,
        "inputs": parsed.input_script_sig_lens.len(),
        "outputs": parsed.output_script_lens.len(),
        "base_bytes": parsed.base_bytes,
        "witness_bytes": parsed.witness_bytes,
        "weight": parsed.weight,
        "vsize": parsed.vsize,
    });
}

// ───────────────────────────── Ethereum ─────────────────────────────

fn estimate_gas(client: &Client, tx: &Value) -> Result<u64, String> {
    let result = rpc(client, ETH_RPC, "eth_estimateGas", json!([tx]))?;
    hex_u64(&result)
}

fn fresh_address() -> String {
    // Dirección determinista por reloj (no necesita ser única: solo se estima).
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut state = (nanos as u64) ^ 0x9e37_79b9_7f4a_7c15;
    let mut hex_addr = String::with_capacity(40);
    for _ in 0..5 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        state = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        state = (state ^ (state >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        state ^= state >> 31;
        hex_addr.push_str(&format!("{:08x}", (state as u32) ^ ((state >> 32) as u32)));
    }
    format!("0x{hex_addr}")
}

fn probe_ethereum(client: &Client) -> ChainProbe {
    let mut checks = Vec::new();
    let mut evidence = json!({});

    // 1. chainId.
    match rpc(client, ETH_RPC, "eth_chainId", json!([])).and_then(|v| hex_u64(&v)) {
        Ok(chain_id) => checks.push(ProbeCheck::new(
            "eth_chain_id",
            "chainId de Sepolia",
            format!("{ETH_CHAIN_ID}"),
            format!("{chain_id}"),
            if chain_id == ETH_CHAIN_ID {
                ProbeStatus::Pass
            } else {
                ProbeStatus::Fail
            },
        )),
        Err(e) => {
            let client_version = rpc(client, ETH_RPC, "web3_clientVersion", json!([])).ok();
            checks.push(ProbeCheck::new(
                "eth_chain_id",
                "chainId de Sepolia",
                format!("{ETH_CHAIN_ID}"),
                format!("{e} (cliente: {client_version:?})"),
                ProbeStatus::Fail,
            ));
        }
    }

    // 2. Gas limit del bloque frente al modelo.
    let mut latest_block: Option<Value> = None;
    match rpc(
        client,
        ETH_RPC,
        "eth_getBlockByNumber",
        json!(["latest", false]),
    ) {
        Ok(block) => {
            let gas_limit = block
                .get("gasLimit")
                .ok_or_else(|| "bloque sin gasLimit".to_string())
                .and_then(hex_u64);
            match gas_limit {
                Ok(limit) => {
                    let rel = (limit as f64 - ETH_BLOCK_GAS).abs() / ETH_BLOCK_GAS;
                    checks.push(ProbeCheck::new(
                        "eth_block_gas_limit",
                        "gas limit del último bloque vs capacidad del simulador",
                        format!("{:.0} gas", ETH_BLOCK_GAS),
                        format!(
                            "{limit} gas ({:+.2} %)",
                            100.0 * (limit as f64 - ETH_BLOCK_GAS) / ETH_BLOCK_GAS
                        ),
                        if rel <= 0.25 {
                            ProbeStatus::Pass
                        } else {
                            ProbeStatus::Fail
                        },
                    ));
                    evidence["gasLimit"] = json!(limit);
                }
                Err(e) => checks.push(ProbeCheck::new(
                    "eth_block_gas_limit",
                    "gas limit del último bloque vs capacidad del simulador",
                    format!("{:.0} gas", ETH_BLOCK_GAS),
                    e,
                    ProbeStatus::Fail,
                )),
            }
            for key in ["number", "gasUsed", "baseFeePerGas", "timestamp"] {
                if let Some(v) = block.get(key) {
                    evidence[key] = v.clone();
                }
            }
            latest_block = Some(block);
        }
        Err(e) => checks.push(ProbeCheck::new(
            "eth_block_gas_limit",
            "gas limit del último bloque vs capacidad del simulador",
            format!("{:.0} gas", ETH_BLOCK_GAS),
            e,
            ProbeStatus::Fail,
        )),
    }

    // 3. Intervalo entre bloques (mediana de 16 bloques).
    match block_interval_median(client, latest_block.as_ref()) {
        Ok((median, samples)) => {
            let ok = (median - ETH_SLOT_SECS).abs() <= 1.0;
            checks.push(ProbeCheck::new(
                "eth_block_interval",
                "intervalo entre bloques (mediana de 16 bloques)",
                format!("{ETH_SLOT_SECS:.1} s"),
                format!(
                    "{median:.1} s ({})",
                    samples
                        .iter()
                        .map(u64::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                if ok {
                    ProbeStatus::Pass
                } else {
                    ProbeStatus::Fail
                },
            ));
            evidence["block_intervals_s"] = json!(samples);
        }
        Err(e) => checks.push(ProbeCheck::new(
            "eth_block_interval",
            "intervalo entre bloques",
            format!("{ETH_SLOT_SECS:.1} s"),
            e,
            ProbeStatus::Fail,
        )),
    }

    // 4. Suelo de calldata: 0 B vs 10 000 B (y bytes cero vs no cero).
    let to = ETH_BURN;
    let from = ETH_FUNDED_FOR_ESTIMATE;
    let data_nonzero = format!("0x{}", "01".repeat(10_000));
    let data_zero = format!("0x{}", "00".repeat(10_000));
    let g0 = estimate_gas(client, &json!({"from": from, "to": to, "value": "0x1"}));
    let g_nz = estimate_gas(
        client,
        &json!({"from": from, "to": to, "data": data_nonzero}),
    );
    let g_z = estimate_gas(client, &json!({"from": from, "to": to, "data": data_zero}));
    match (g0, g_nz, g_z) {
        (Ok(base), Ok(nz), Ok(z)) => {
            let slope_nz = (nz.saturating_sub(base)) as f64 / 10_000.0;
            let slope_z = (z.saturating_sub(base)) as f64 / 10_000.0;
            let ok = (slope_nz - CALLDATA_GAS_PER_BYTE as f64).abs()
                <= 0.05 * CALLDATA_GAS_PER_BYTE as f64;
            checks.push(ProbeCheck::new(
                "eth_calldata_floor",
                "coste por byte de calldata (cero y no cero iguales, EIP-7976)",
                format!("{CALLDATA_GAS_PER_BYTE} gas/B"),
                format!(
                    "{slope_nz:.3} gas/B no-cero, {slope_z:.3} gas/B cero (Δ{} gas)",
                    nz.saturating_sub(z)
                ),
                if ok {
                    ProbeStatus::Pass
                } else {
                    ProbeStatus::Fail
                },
            ));
            evidence["calldata"] = json!({
                "gas_0B": base,
                "gas_10k_nonzero": nz,
                "gas_10k_zero": z,
                "slope_nonzero": slope_nz,
                "slope_zero": slope_z,
            });
        }
        (a, b, c) => checks.push(ProbeCheck::new(
            "eth_calldata_floor",
            "coste por byte de calldata",
            format!("{CALLDATA_GAS_PER_BYTE} gas/B"),
            format!("error en eth_estimateGas: {a:?} / {b:?} / {c:?}"),
            ProbeStatus::Fail,
        )),
    }

    // 5. Gas intrínseco de transferencias (EIP-8037/2780): existente sin
    //    valor, existente con valor, propia y cuenta nueva con valor.
    let fresh = fresh_address();
    let g_no_value = estimate_gas(client, &json!({"from": from, "to": to}));
    let g_existing = estimate_gas(client, &json!({"from": from, "to": to, "value": "0x1"}));
    let g_self = estimate_gas(client, &json!({"from": from, "to": from, "value": "0x1"}));
    let g_new = estimate_gas(client, &json!({"from": from, "to": fresh, "value": "0x1"}));
    for (id, desc, model, result) in [
        (
            "eth_transfer_existing_no_value",
            "gas de transferencia a cuenta existente sin valor",
            TRANSFER_GAS_EXISTING_NO_VALUE,
            g_no_value,
        ),
        (
            "eth_transfer_existing",
            "gas de transferencia a cuenta existente con valor",
            TRANSFER_GAS_EXISTING,
            g_existing,
        ),
        (
            "eth_transfer_self",
            "gas de transferencia a la propia cuenta",
            TRANSFER_GAS_SELF,
            g_self,
        ),
        (
            "eth_transfer_new_account",
            "gas de transferencia con valor a cuenta nueva (EIP-8037)",
            TRANSFER_GAS_NEW_ACCOUNT,
            g_new,
        ),
    ] {
        match result {
            Ok(g) => {
                let rel = (g as f64 - model as f64).abs() / model as f64;
                checks.push(ProbeCheck::new(
                    id,
                    desc,
                    format!("{model} gas"),
                    format!(
                        "{g} gas ({:+.2} %)",
                        100.0 * (g as f64 - model as f64) / model as f64
                    ),
                    if rel <= 0.05 {
                        ProbeStatus::Pass
                    } else {
                        ProbeStatus::Fail
                    },
                ));
            }
            Err(e) => checks.push(ProbeCheck::new(
                id,
                desc,
                format!("{model} gas"),
                e,
                ProbeStatus::Fail,
            )),
        }
    }

    // 6. Sin fondos para firmar: se documenta como INFO.
    checks.push(ProbeCheck::new(
        "eth_signed_tx",
        "envío de tx firmada en Sepolia (requiere saldo)",
        "tx EIP-1559 firmada y minada".to_string(),
        "no ejecutado: la wallet de prueba tiene 0 ETH; Alchemy exige ≥0,001 ETH en mainnet y el faucet PoW rinde ~70 H/s"
            .to_string(),
        ProbeStatus::Info,
    ));

    ChainProbe {
        chain: "ethereum".to_string(),
        endpoint: ETH_RPC.to_string(),
        checks,
        evidence,
    }
}

fn block_interval_median(
    client: &Client,
    latest: Option<&Value>,
) -> Result<(f64, Vec<u64>), String> {
    let Some(latest) = latest else {
        return Err("sin bloque latest".to_string());
    };
    let latest_number = hex_u64(latest.get("number").unwrap_or(&Value::Null))?;
    let start = latest_number.saturating_sub(15);
    let batch: Vec<Value> = (start..=latest_number)
        .map(|n| {
            json!({
                "jsonrpc": "2.0",
                "id": n,
                "method": "eth_getBlockByNumber",
                "params": [format!("0x{n:x}"), false],
            })
        })
        .collect();
    let resp: Value = client
        .post(ETH_RPC)
        .json(&batch)
        .send()
        .map_err(|e| format!("eth_getBlockByNumber batch: {e}"))?
        .json()
        .map_err(|e| format!("eth_getBlockByNumber batch JSON: {e}"))?;
    let items = resp.as_array().ok_or("batch no es array")?;
    let mut blocks: Vec<(u64, u64)> = Vec::new();
    for item in items {
        if let Some(result) = item.get("result") {
            if result.is_null() {
                continue;
            }
            if let (Ok(number), Ok(ts)) = (
                hex_u64(result.get("number").unwrap_or(&Value::Null)),
                hex_u64(result.get("timestamp").unwrap_or(&Value::Null)),
            ) {
                blocks.push((number, ts));
            }
        }
    }
    blocks.sort_by_key(|(n, _)| *n);
    let intervals: Vec<u64> = blocks
        .windows(2)
        .filter_map(|w| w[1].1.checked_sub(w[0].1))
        .collect();
    if intervals.is_empty() {
        return Err("sin intervalos calculables".to_string());
    }
    let mut sorted = intervals.clone();
    sorted.sort_unstable();
    let median = sorted[sorted.len() / 2] as f64;
    Ok((median, intervals))
}

// ───────────────────────────── Solana ─────────────────────────────

fn probe_solana(client: &Client, sol_tx: Option<&str>, slots_secs: f64) -> ChainProbe {
    let mut checks = Vec::new();
    let mut evidence = json!({});

    // 1. Salud y versión.
    match rpc(client, SOL_RPC, "getHealth", json!([])) {
        Ok(v) => {
            let ok = v.as_str() == Some("ok");
            checks.push(ProbeCheck::new(
                "sol_health",
                "getHealth de devnet",
                "\"ok\"".to_string(),
                v.to_string(),
                if ok {
                    ProbeStatus::Pass
                } else {
                    ProbeStatus::Fail
                },
            ));
        }
        Err(e) => checks.push(ProbeCheck::new(
            "sol_health",
            "getHealth de devnet",
            "\"ok\"".to_string(),
            e,
            ProbeStatus::Fail,
        )),
    }
    if let Ok(v) = rpc(client, SOL_RPC, "getVersion", json!([])) {
        evidence["version"] = v;
    }
    if let Ok(v) = rpc(client, SOL_RPC, "getEpochInfo", json!([])) {
        evidence["epoch_info"] = v;
    }

    // 2. Tiempo de slot medido.
    let start = Instant::now();
    let s0 = rpc(client, SOL_RPC, "getSlot", json!([]))
        .ok()
        .and_then(|v| v.as_u64());
    std::thread::sleep(Duration::from_secs_f64(slots_secs.max(1.0)));
    let s1 = rpc(client, SOL_RPC, "getSlot", json!([]))
        .ok()
        .and_then(|v| v.as_u64());
    let elapsed = start.elapsed().as_secs_f64();
    match (s0, s1) {
        (Some(a), Some(b)) if b > a => {
            let slot_secs = elapsed / (b - a) as f64;
            checks.push(ProbeCheck::new(
                "sol_slot_time",
                "tiempo de slot medido (modelo = slot nominal de mainnet)",
                format!("{SLOT_SECS:.3} s"),
                format!("{slot_secs:.4} s ({} slots en {elapsed:.2} s)", b - a),
                ProbeStatus::Info,
            ));
            evidence["slot_secs_measured"] = json!(slot_secs);
            evidence["slots_sampled"] = json!(b - a);
        }
        (a, b) => checks.push(ProbeCheck::new(
            "sol_slot_time",
            "tiempo de slot medido",
            format!("{SLOT_SECS:.3} s"),
            format!("getSlot no avanzó: {a:?} → {b:?}"),
            ProbeStatus::Fail,
        )),
    }

    // 3. Límite de tamaño: sonda de frontera con sendTransaction (1232 vs 1233).
    let blob_ok = base64_encode(&vec![0_u8; 1232]);
    let blob_big = base64_encode(&vec![0_u8; 1233]);
    let res_ok = rpc_raw(
        client,
        SOL_RPC,
        "sendTransaction",
        json!([blob_ok, {"encoding": "base64", "skipPreflight": true}]),
    );
    let res_big = rpc_raw(
        client,
        SOL_RPC,
        "sendTransaction",
        json!([blob_big, {"encoding": "base64", "skipPreflight": true}]),
    );
    let msg_ok = res_ok
        .as_ref()
        .ok()
        .and_then(|v| v.get("error"))
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let msg_big = res_big
        .as_ref()
        .ok()
        .and_then(|v| v.get("error"))
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let boundary_ok = msg_ok.contains("deserialize") && msg_big.contains("1232");
    checks.push(ProbeCheck::new(
        "sol_legacy_tx_size_boundary",
        "frontera del paquete legacy: 1232 B acepta (falla deserializar), 1233 B rechaza",
        "1232 B (paquete legacy); v1 4096 B".to_string(),
        format!("1232: \"{msg_ok}\"; 1233: \"{msg_big}\""),
        if boundary_ok {
            ProbeStatus::Pass
        } else {
            ProbeStatus::Fail
        },
    ));
    evidence["tx_size_probe"] = json!({
        "legacy_limit_bytes": 1232,
        "model_v1_limit_bytes": TX_LIMIT_BASE_BYTES,
        "msg_1232": msg_ok,
        "msg_1233": msg_big,
    });

    // 4. Presupuesto de CU por bloque y tope por tx en bloques recientes.
    match solana_block_cu(client) {
        Ok((blocks, max_sum, max_tx)) => {
            let ok = max_sum <= BLOCK_CU_BUDGET && max_tx <= MAX_CU_PER_TX;
            checks.push(ProbeCheck::new(
                "sol_block_cu_budget",
                "CU consumidos por bloque y por tx en bloques recientes",
                format!("≤ {BLOCK_CU_BUDGET} CU/bloque, ≤ {MAX_CU_PER_TX} CU/tx"),
                format!("{blocks} bloques, max suma {max_sum} CU, max tx {max_tx} CU"),
                if ok {
                    ProbeStatus::Pass
                } else {
                    ProbeStatus::Fail
                },
            ));
            evidence["block_cu"] = json!({
                "blocks": blocks,
                "max_sum_cu": max_sum,
                "max_tx_cu": max_tx,
            });
        }
        Err(e) => checks.push(ProbeCheck::new(
            "sol_block_cu_budget",
            "CU consumidos por bloque y por tx",
            format!("≤ {BLOCK_CU_BUDGET} CU/bloque, ≤ {MAX_CU_PER_TX} CU/tx"),
            e,
            ProbeStatus::Fail,
        )),
    }

    // 5. Tx real opcional: tamaño, CU y fee.
    if let Some(sig) = sol_tx {
        match rpc(
            client,
            SOL_RPC,
            "getTransaction",
            json!([
                sig,
                {"encoding": "base64", "maxSupportedTransactionVersion": 1, "commitment": "confirmed"}
            ]),
        ) {
            Ok(tx) => {
                let size = tx
                    .get("transaction")
                    .and_then(|t| t.get(0))
                    .and_then(Value::as_str)
                    .and_then(base64_decoded_len)
                    .unwrap_or(0);
                let cu = tx
                    .pointer("/meta/computeUnitsConsumed")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let fee = tx.pointer("/meta/fee").and_then(Value::as_u64).unwrap_or(0);
                let slot = tx.get("slot").and_then(Value::as_u64).unwrap_or(0);
                let err = tx.pointer("/meta/err").map(|e| e.is_null()).unwrap_or(true);
                let size_ok = size > 0 && size as u32 <= TX_LIMIT_BASE_BYTES;
                checks.push(ProbeCheck::new(
                    "sol_tx_evidence",
                    "tx real en devnet: tamaño ≤ límite v1 y estado ok",
                    format!("≤ {TX_LIMIT_BASE_BYTES} B (v1), err = null"),
                    format!("{size} B, {cu} CU, fee {fee} lamports, slot {slot}, ok={err}"),
                    if size_ok && err {
                        ProbeStatus::Pass
                    } else {
                        ProbeStatus::Fail
                    },
                ));
                evidence["tx"] = json!({
                    "signature": sig,
                    "size_bytes": size,
                    "compute_units_consumed": cu,
                    "fee_lamports": fee,
                    "slot": slot,
                    "err": tx.pointer("/meta/err").cloned().unwrap_or(Value::Null),
                });
            }
            Err(e) => checks.push(ProbeCheck::new(
                "sol_tx_evidence",
                "tx real en devnet",
                format!("≤ {TX_LIMIT_BASE_BYTES} B (v1)"),
                e,
                ProbeStatus::Fail,
            )),
        }
    }

    // 6. Limitación conocida: no hay programa verificador PQC en devnet.
    checks.push(ProbeCheck::new(
        "sol_pqc_verifier",
        "medición de CU de Falcon-512/ML-DSA en devnet",
        "183 000 / 21 394 CU (Falcon-512) y 260 000 CU (ML-DSA-44) publicados".to_string(),
        "no medible: no hay verifier PQC desplegado en devnet; se usan los valores publicados"
            .to_string(),
        ProbeStatus::Info,
    ));

    ChainProbe {
        chain: "solana".to_string(),
        endpoint: SOL_RPC.to_string(),
        checks,
        evidence,
    }
}

fn solana_block_cu(client: &Client) -> Result<(usize, u64, u64), String> {
    let slot = rpc(client, SOL_RPC, "getSlot", json!([]))?
        .as_u64()
        .ok_or("getSlot sin número")?;
    let mut blocks = 0_usize;
    let mut max_sum = 0_u64;
    let mut max_tx = 0_u64;
    for offset in 1..=3 {
        let target = slot.saturating_sub(offset);
        let Ok(block) = rpc(
            client,
            SOL_RPC,
            "getBlock",
            json!([
                target,
                {
                    "encoding": "jsonParsed",
                    "transactionDetails": "full",
                    "rewards": false,
                    "maxSupportedTransactionVersion": 1
                }
            ]),
        ) else {
            continue;
        };
        blocks += 1;
        let mut sum = 0_u64;
        if let Some(txs) = block.get("transactions").and_then(Value::as_array) {
            for tx in txs {
                let cu = tx
                    .pointer("/meta/computeUnitsConsumed")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                sum += cu;
                max_tx = max_tx.max(cu);
            }
        }
        max_sum = max_sum.max(sum);
    }
    if blocks == 0 {
        return Err("sin bloques disponibles".to_string());
    }
    Ok((blocks, max_sum, max_tx))
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b2 & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decoded_len(encoded: &str) -> Option<usize> {
    let trimmed = encoded.trim();
    if !trimmed.len().is_multiple_of(4) {
        return None;
    }
    let padding = trimmed.bytes().rev().take_while(|&b| b == b'=').count();
    Some(trimmed.len() / 4 * 3 - padding)
}

// ───────────────────────────── CLI ─────────────────────────────

const USAGE: &str = "\
g10_testnet_probe — verificación en vivo contra testnets públicas

Uso:
  g10_testnet_probe [opciones]

Opciones:
  --chain <nombre>       all | bitcoin | ethereum | solana (defecto: all)
  --btc-tx <txid>        analiza una tx real de testnet4 contra el modelo de peso
  --sol-tx <firma>       incluye una tx real de devnet (tamaño, CU, fee)
  --sol-slots-sec <s>    ventana de medición del slot de Solana (defecto: 6)
  --json <ruta>          escribe el informe completo en JSON
  --help                 muestra esta ayuda
";

struct Args {
    chain: String,
    btc_tx: Option<String>,
    sol_tx: Option<String>,
    sol_slots_sec: f64,
    json_path: Option<String>,
}

fn parse_args() -> Result<Option<Args>, String> {
    let mut args = Args {
        chain: "all".to_string(),
        btc_tx: None,
        sol_tx: None,
        sol_slots_sec: 6.0,
        json_path: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(None);
            }
            "--chain" => {
                args.chain = it.next().ok_or("falta valor para --chain")?;
                if !["all", "bitcoin", "ethereum", "solana"].contains(&args.chain.as_str()) {
                    return Err(format!("cadena desconocida: {}", args.chain));
                }
            }
            "--btc-tx" => args.btc_tx = Some(it.next().ok_or("falta txid para --btc-tx")?),
            "--sol-tx" => args.sol_tx = Some(it.next().ok_or("falta firma para --sol-tx")?),
            "--sol-slots-sec" => {
                let raw = it.next().ok_or("falta valor para --sol-slots-sec")?;
                args.sol_slots_sec = raw
                    .parse::<f64>()
                    .map_err(|e| format!("--sol-slots-sec: {e}"))?;
                if !(args.sol_slots_sec > 0.0 && args.sol_slots_sec <= 120.0) {
                    return Err("--sol-slots-sec debe estar en (0, 120]".to_string());
                }
            }
            "--json" => args.json_path = Some(it.next().ok_or("falta ruta para --json")?),
            other => return Err(format!("argumento desconocido: {other}")),
        }
    }
    Ok(Some(args))
}

fn print_report(report: &ProbeReport) {
    println!("G10 testnet probe — verificación en vivo");
    println!();
    for chain in &report.chains {
        println!("── {} ({})", chain.chain, chain.endpoint);
        for check in &chain.checks {
            let tag = match check.status {
                ProbeStatus::Pass => "PASA ",
                ProbeStatus::Fail => "FALLA",
                ProbeStatus::Info => "INFO ",
            };
            println!("  [{tag}] {}", check.id);
            println!("          {}", check.description);
            println!("          modelo:    {}", check.model);
            println!("          observado: {}", check.observed);
        }
        println!();
    }
    println!(
        "Resumen: {} PASA, {} FALLA, {} INFO",
        report.count(ProbeStatus::Pass),
        report.count(ProbeStatus::Fail),
        report.count(ProbeStatus::Info)
    );
}

fn run() -> Result<u8, String> {
    let Some(args) = parse_args()? else {
        return Ok(0);
    };
    let client = make_client()?;
    let mut chains = Vec::new();
    if args.chain == "all" || args.chain == "bitcoin" {
        chains.push(probe_bitcoin(&client, args.btc_tx.as_deref()));
    }
    if args.chain == "all" || args.chain == "ethereum" {
        chains.push(probe_ethereum(&client));
    }
    if args.chain == "all" || args.chain == "solana" {
        chains.push(probe_solana(
            &client,
            args.sol_tx.as_deref(),
            args.sol_slots_sec,
        ));
    }
    let timestamp_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let report = ProbeReport {
        timestamp_unix,
        chains,
    };
    print_report(&report);
    if let Some(path) = &args.json_path {
        let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        std::fs::write(path, json).map_err(|e| format!("no se pudo escribir {path}: {e}"))?;
        println!("JSON escrito en {path}");
    }
    Ok(if report.count(ProbeStatus::Fail) == 0 {
        0
    } else {
        1
    })
}

fn main() -> ExitCode {
    match run() {
        Ok(0) => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(message) => {
            eprintln!("error: {message}");
            eprintln!();
            eprintln!("{USAGE}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip_lengths() {
        for n in [0_usize, 1, 2, 3, 4, 100, 1232] {
            let encoded = base64_encode(&vec![0xabu8; n]);
            assert_eq!(encoded.len(), n.div_ceil(3) * 4);
            assert_eq!(base64_decoded_len(&encoded), Some(n));
        }
        assert_eq!(base64_encode(b"Man"), "TWFu");
        assert_eq!(base64_encode(b"Ma"), "TWE=");
        assert_eq!(base64_encode(b"M"), "TQ==");
        assert_eq!(base64_decoded_len("bad"), None);
    }

    #[test]
    fn tx_parser_extracts_model_fields() {
        // Tx SegWit mínima: 1 entrada P2WPKH (scriptSig vacío, witness 2 items
        // de 72 y 33 B), 1 salida P2WPKH de 31 B.
        let mut raw: Vec<u8> = Vec::new();
        raw.extend_from_slice(&2_u32.to_le_bytes()); // version
        raw.extend_from_slice(&[0x00, 0x01]); // marker/flag
        raw.push(1); // vin count
        raw.extend_from_slice(&[0u8; 36]); // outpoint
        raw.push(0); // scriptSig len
        raw.extend_from_slice(&0xffff_ffff_u32.to_le_bytes());
        raw.push(1); // vout count
        raw.extend_from_slice(&1000_u64.to_le_bytes());
        raw.push(31); // scriptPubKey len
        raw.extend_from_slice(&[0u8; 31]);
        raw.push(2); // witness items
        raw.push(72);
        raw.extend_from_slice(&[0u8; 72]);
        raw.push(33);
        raw.extend_from_slice(&[0u8; 33]);
        raw.extend_from_slice(&0_u32.to_le_bytes()); // locktime
        let parsed = parse_tx_hex(&hex::encode(raw)).expect("parsea");
        assert!(parsed.segwit);
        assert_eq!(parsed.version, 2);
        assert_eq!(parsed.input_script_sig_lens, vec![0]);
        assert_eq!(parsed.output_script_lens, vec![31]);
        // base = 8 + 1 + 40 + 1 + (8+1+31) = 91 B; witness = 1 + (1+72) + (1+33) = 108 B.
        assert_eq!(parsed.base_bytes, 91);
        assert_eq!(parsed.witness_bytes, 108);
        // weight = 91·4 + 108 + 2 (marker/flag) = 474 WU.
        assert_eq!(parsed.weight, 474);
        assert_eq!(parsed.vsize, 474_u64.div_ceil(4));
        assert_eq!(
            base_tx_bytes(&parsed.input_script_sig_lens, &parsed.output_script_lens),
            91
        );
    }

    #[test]
    fn fresh_address_format() {
        let a = fresh_address();
        assert_eq!(a.len(), 42);
        assert!(a.starts_with("0x"));
        assert!(a[2..].chars().all(|c| c.is_ascii_hexdigit()));
    }
}

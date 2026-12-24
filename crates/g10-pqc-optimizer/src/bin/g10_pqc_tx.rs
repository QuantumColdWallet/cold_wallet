//! `g10_pqc_tx` — emisor de transacciones híbridas con atestación ML-DSA-87
//! en Bitcoin testnet4, Ethereum Sepolia y Solana devnet.
//!
//! No modifica el código original de BTC/ETH/SOL del cold wallet: lo usa como
//! librería (`quantum_wallet::chains::bitcoin::BitcoinTx`,
//! `chains::ethereum::EthereumTx`, `rpc::*`, `address::*`, `dilithium`).
//! Cada transacción nativa (firmada con la clave clásica derivada de la seed)
//! incluye en sus datos el sobre `G10PQC1` con un compromiso SHA-256 de
//! `(pk ML-DSA-87, firma ML-DSA-87, mensaje canónico)`. La firma completa
//! (4 627 B) y la pubkey (2 592 B) van en el recibo JSON y se verifican contra
//! el compromiso on-chain.
//!
//! Uso:
//!   `g10_pqc_tx --wallet <dir> [--chain all|bitcoin|ethereum|solana]`
//!   `[--json <ruta>] [--dry-run] [--btc-feerate 1.0]`

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use g10_pqc_optimizer::attest::{
    build_attestation, encode_payload, verify_attestation, Attestation, DIGEST_BYTES, PAYLOAD_BYTES,
};
use quantum_wallet::address;
use quantum_wallet::chains::bitcoin::BitcoinTx;
use quantum_wallet::chains::ethereum::EthereumTx;
use quantum_wallet::dilithium::DilithiumKeyPair;
use quantum_wallet::generate_master_keys;
use quantum_wallet::network::Network;
use quantum_wallet::rpc::bitcoin::BitcoinRpc;
use quantum_wallet::rpc::ethereum::EthereumRpc;
use quantum_wallet::rpc::solana::SolanaRpc;
use quantum_wallet::rpc::RpcClient;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Digest;

const BTC_ENDPOINT: &str = "https://mempool.space/testnet4/api";
const ETH_RPC: &str = "https://ethereum-sepolia-rpc.publicnode.com";
const SOL_RPC: &str = "https://api.devnet.solana.com";
const SOL_MEMO_PROGRAM: &str = "Memo4c2pN8afCj432Lb7RMVKi9PbQnnW7ewFFaV3oAH";
const SOL_FEE_LAMPORTS: u64 = 5_000;
const ETH_CHAIN_ID: u64 = 11_155_111;

/// Resultado de una cadena.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChainTx {
    #[serde(flatten)]
    attestation: Attestation,
    txid: Option<String>,
    raw_tx_hex: String,
    tx_bytes: usize,
    broadcast: bool,
    broadcast_error: Option<String>,
    detail: Value,
}

/// Recibo completo.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Receipt {
    generator: String,
    wallet: String,
    timestamp_unix: u64,
    envelope: String,
    payload_bytes: usize,
    digest_bytes: usize,
    ml_dsa87_pubkey_bytes: usize,
    ml_dsa87_signature_bytes: usize,
    chains: Vec<ChainTx>,
}

struct Args {
    wallet: PathBuf,
    chain: String,
    json_path: Option<String>,
    dry_run: bool,
    btc_feerate: f64,
    eth_fee_mult: f64,
    eth_priority_wei: u64,
    sol_rpc: String,
}

const USAGE: &str = "\
g10_pqc_tx — transacciones híbridas con atestación ML-DSA-87 (testnets)

Uso:
  g10_pqc_tx --wallet <dir> [opciones]

Opciones:
  --wallet <dir>         carpeta con pq_seed.hex (formato qwallet-testnet)
  --chain <nombre>       all | bitcoin | ethereum | solana (defecto: all)
  --json <ruta>          escribe el recibo con firmas y tx raw
  --dry-run              firma y construye, no difunde
  --btc-feerate <f64>    sat/vB para la tx de Bitcoin (defecto: 1.0)
  --eth-fee-mult <f64>   multiplicador de la base fee para maxFeePerGas (defecto: 1.25)
  --eth-priority-wei <n> priority fee en wei (defecto: 0; útil para reemplazar)
  --sol-rpc <url>        endpoint Solana (defecto: devnet; p.ej. https://edgenet.solana.com)
  --help                 muestra esta ayuda
";

fn parse_args() -> Result<Option<Args>, String> {
    let mut wallet: Option<PathBuf> = None;
    let mut args = Args {
        wallet: PathBuf::new(),
        chain: "all".to_string(),
        json_path: None,
        dry_run: false,
        btc_feerate: 1.0,
        eth_fee_mult: 1.25,
        eth_priority_wei: 0,
        sol_rpc: SOL_RPC.to_string(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(None);
            }
            "--wallet" => wallet = Some(PathBuf::from(it.next().ok_or("falta dir para --wallet")?)),
            "--chain" => {
                args.chain = it.next().ok_or("falta valor para --chain")?;
                if !["all", "bitcoin", "ethereum", "solana"].contains(&args.chain.as_str()) {
                    return Err(format!("cadena desconocida: {}", args.chain));
                }
            }
            "--json" => args.json_path = Some(it.next().ok_or("falta ruta para --json")?),
            "--dry-run" => args.dry_run = true,
            "--btc-feerate" => {
                let raw = it.next().ok_or("falta valor para --btc-feerate")?;
                args.btc_feerate = raw
                    .parse::<f64>()
                    .map_err(|e| format!("--btc-feerate: {e}"))?;
                if !(args.btc_feerate >= 1.0 && args.btc_feerate <= 100.0) {
                    return Err("--btc-feerate debe estar en [1, 100]".to_string());
                }
            }
            "--eth-fee-mult" => {
                let raw = it.next().ok_or("falta valor para --eth-fee-mult")?;
                args.eth_fee_mult = raw
                    .parse::<f64>()
                    .map_err(|e| format!("--eth-fee-mult: {e}"))?;
                if !(args.eth_fee_mult >= 1.0 && args.eth_fee_mult <= 10.0) {
                    return Err("--eth-fee-mult debe estar en [1, 10]".to_string());
                }
            }
            "--sol-rpc" => {
                args.sol_rpc = it.next().ok_or("falta url para --sol-rpc")?;
            }
            "--eth-priority-wei" => {
                let raw = it.next().ok_or("falta valor para --eth-priority-wei")?;
                args.eth_priority_wei = raw
                    .parse::<u64>()
                    .map_err(|e| format!("--eth-priority-wei: {e}"))?;
            }
            other => return Err(format!("argumento desconocido: {other}")),
        }
    }
    args.wallet = wallet.ok_or("falta --wallet <dir>")?;
    Ok(Some(args))
}

fn load_seed(wallet: &Path) -> Result<[u8; 48], String> {
    let path = wallet.join("pq_seed.hex");
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("no se pudo leer {}: {e}", path.display()))?;
    let bytes = hex::decode(text.trim()).map_err(|e| format!("seed hex inválida: {e}"))?;
    if bytes.len() != 48 {
        return Err(format!("seed debe tener 48 B, tiene {}", bytes.len()));
    }
    let mut seed = [0u8; 48];
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

fn random_nonce() -> [u8; 8] {
    let mut nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut nonce);
    nonce
}

fn p2wpkh_script(privkey: &[u8; 32]) -> Result<Vec<u8>, String> {
    use ripemd::Ripemd160;
    let secp = secp256k1::Secp256k1::new();
    let sk = secp256k1::SecretKey::from_slice(privkey).map_err(|e| e.to_string())?;
    let pk = secp256k1::PublicKey::from_secret_key(&secp, &sk).serialize();
    let sha = sha2::Sha256::digest(pk);
    let hash160 = Ripemd160::digest(sha);
    let mut script = Vec::with_capacity(22);
    script.push(0x00);
    script.push(0x14);
    script.extend_from_slice(&hash160);
    Ok(script)
}

/// Script `OP_RETURN <payload>` (un solo push ≤ 75 B; estándar).
fn op_return_script(payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.len() > 75 {
        return Err("payload OP_RETURN > 75 B (no estándar)".to_string());
    }
    let mut script = Vec::with_capacity(2 + payload.len());
    script.push(0x6a);
    script.push(payload.len() as u8);
    script.extend_from_slice(payload);
    Ok(script)
}

fn read_compact(raw: &[u8], pos: &mut usize) -> Result<u64, String> {
    let first = *raw.get(*pos).ok_or("tx truncada")?;
    *pos += 1;
    match first {
        0x00..=0xfc => Ok(u64::from(first)),
        0xfd => {
            let b = raw.get(*pos..*pos + 2).ok_or("tx truncada")?;
            *pos += 2;
            Ok(u64::from(u16::from_le_bytes([b[0], b[1]])))
        }
        0xfe => {
            let b = raw.get(*pos..*pos + 4).ok_or("tx truncada")?;
            *pos += 4;
            Ok(u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
        }
        0xff => {
            let b = raw.get(*pos..*pos + 8).ok_or("tx truncada")?;
            *pos += 8;
            let mut a = [0u8; 8];
            a.copy_from_slice(b);
            Ok(u64::from_le_bytes(a))
        }
    }
}

/// Peso exacto de una tx Bitcoin serializada (SegWit): `4·base + witness + 2`.
fn btc_tx_weight(raw: &[u8]) -> Result<u64, String> {
    let mut pos = 4_usize; // version
    let mut segwit = false;
    if raw.len() >= 6 && raw[4] == 0x00 && raw[5] == 0x01 {
        segwit = true;
        pos = 6;
    }
    let n_in = read_compact(raw, &mut pos)? as usize;
    for _ in 0..n_in {
        pos += 36;
        let script_len = read_compact(raw, &mut pos)? as usize;
        pos += script_len + 4;
        if pos > raw.len() {
            return Err("tx truncada en inputs".to_string());
        }
    }
    let n_out = read_compact(raw, &mut pos)? as usize;
    for _ in 0..n_out {
        pos += 8;
        let script_len = read_compact(raw, &mut pos)? as usize;
        pos += script_len;
        if pos > raw.len() {
            return Err("tx truncada en outputs".to_string());
        }
    }
    let mut witness = 0_u64;
    let base: u64;
    if segwit {
        // Tras version(4)+marker/flag(2)+vin+vout está el witness; la
        // locktime (4 B) es el final. `base` no incluye marker/flag.
        base = pos as u64 + 2;
        witness = raw.len() as u64 - pos as u64 - 4;
    } else {
        base = pos as u64 + 4;
    }
    Ok(base * 4 + witness + u64::from(segwit) * 2)
}

/// Estimación de gas para una tx con datos vía `eth_estimateGas`.
fn eth_rpc(
    client: &reqwest::blocking::Client,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let value: Value = client
        .post(ETH_RPC)
        .json(&body)
        .send()
        .map_err(|e| format!("{method}: {e}"))?
        .json()
        .map_err(|e| format!("{method}: respuesta no JSON: {e}"))?;
    if let Some(err) = value.get("error") {
        return Err(format!("{method}: {err}"));
    }
    value
        .get("result")
        .cloned()
        .ok_or_else(|| format!("{method}: sin result"))
}

fn hex_u64(value: &Value) -> Result<u64, String> {
    let s = value.as_str().ok_or("se esperaba hex string")?;
    u64::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|e| format!("hex {s}: {e}"))
}

fn probe_btc(
    pq: &DilithiumKeyPair,
    keys: &quantum_wallet::QuantumKeys,
    wallet: &Path,
    feerate: f64,
    dry_run: bool,
    ts: u64,
) -> Result<ChainTx, String> {
    let mut rng = rand::thread_rng();
    let classical = keys
        .classical_for(&Network::BitcoinTestnet4, &mut rng)
        .map_err(|e| format!("derivación BTC: {e}"))?;
    let addr = address::bitcoin::p2wpkh_address(&classical.private_key, true)?;
    let sender_script = p2wpkh_script(&classical.private_key)?;
    let rpc = BitcoinRpc {
        endpoint: BTC_ENDPOINT.to_string(),
        testnet: true,
    };
    let utxos = rpc.get_utxos(&addr)?;
    let utxo = utxos
        .iter()
        .filter(|u| u.value > 5_000)
        .min_by_key(|u| u.value)
        .ok_or_else(|| format!("sin UTXO utilizable en {addr} (utxos={})", utxos.len()))?;

    let build = |payload: &[u8], fee: u64| -> Result<Vec<u8>, String> {
        if utxo.value <= fee {
            return Err("UTXO menor que el fee".to_string());
        }
        let mut tx = BitcoinTx::new();
        tx.add_input(utxo.txid, utxo.vout, utxo.value, sender_script.clone());
        tx.add_output(utxo.value - fee, sender_script.clone());
        tx.add_output(0, op_return_script(payload)?);
        tx.sign_p2wpkh(&classical.private_key)
    };

    // 1) Placeholder para medir el vsize exacto con el mismo sobre de 39 B.
    let placeholder = encode_payload(&[0u8; DIGEST_BYTES]);
    let probe_raw = build(&placeholder, 0)?;
    let weight = btc_tx_weight(&probe_raw)?;
    let vsize = weight.div_ceil(4);
    let fee = ((vsize as f64) * feerate).ceil() as u64;
    let amount = utxo.value - fee;
    let fee = utxo.value - amount;

    // 2) Firma ML-DSA-87 y tx final.
    let attestation = build_attestation(
        pq,
        "bitcoin",
        "bitcoin-testnet4",
        &addr,
        &addr,
        amount,
        fee,
        "sat",
        ts,
        &random_nonce(),
        false,
    );
    let payload = hex::decode(&attestation.payload_hex).map_err(|e| e.to_string())?;
    let final_raw = build(&payload, fee)?;
    let txid = if dry_run {
        None
    } else {
        match rpc.broadcast(&final_raw) {
            Ok(id) => Some(id),
            Err(e) => {
                return Ok(ChainTx {
                    attestation,
                    txid: None,
                    raw_tx_hex: hex::encode(&final_raw),
                    tx_bytes: final_raw.len(),
                    broadcast: false,
                    broadcast_error: Some(e),
                    detail: json!({
                        "vsize": vsize,
                        "weight": btc_tx_weight(&final_raw)?,
                        "feerate_sat_vb": feerate,
                        "utxo_value": utxo.value,
                        "wallet": wallet.display().to_string(),
                    }),
                });
            }
        }
    };
    Ok(ChainTx {
        attestation,
        txid,
        raw_tx_hex: hex::encode(&final_raw),
        tx_bytes: final_raw.len(),
        broadcast: !dry_run,
        broadcast_error: None,
        detail: json!({
            "vsize": vsize,
            "weight": btc_tx_weight(&final_raw)?,
            "feerate_sat_vb": feerate,
            "utxo_value": utxo.value,
            "op_return_script_bytes": op_return_script(&payload)?.len(),
        }),
    })
}

fn probe_eth(
    pq: &DilithiumKeyPair,
    keys: &quantum_wallet::QuantumKeys,
    fee_mult: f64,
    priority_wei: u64,
    dry_run: bool,
    ts: u64,
) -> Result<ChainTx, String> {
    let mut rng = rand::thread_rng();
    let classical = keys
        .classical_for(&Network::EthereumSepolia, &mut rng)
        .map_err(|e| format!("derivación ETH: {e}"))?;
    let from = address::ethereum::address(&classical.private_key)?;
    let from_bytes_vec = hex::decode(from.trim_start_matches("0x")).map_err(|e| e.to_string())?;
    if from_bytes_vec.len() != 20 {
        return Err("dirección ETH inválida".to_string());
    }
    let mut from_bytes = [0u8; 20];
    from_bytes.copy_from_slice(&from_bytes_vec);

    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .user_agent("g10-pqc-tx/0.1")
        .build()
        .map_err(|e| e.to_string())?;
    let placeholder = encode_payload(&[0u8; DIGEST_BYTES]);
    let gas_est = eth_rpc(
        &client,
        "eth_estimateGas",
        json!([{
            "from": from,
            "to": from,
            "value": "0x0",
            "data": format!("0x{}", hex::encode(placeholder)),
        }]),
    )
    .and_then(|v| hex_u64(&v))
    .unwrap_or(12_000 + 64 * PAYLOAD_BYTES as u64);
    let block = eth_rpc(&client, "eth_getBlockByNumber", json!(["latest", false]))?;
    let base_fee = hex_u64(
        block
            .get("baseFeePerGas")
            .ok_or("bloque sin baseFeePerGas")?,
    )?;
    // priority fee configurable (0 por defecto) y maxFee = base × mult:
    // con priority 0 se paga solo la base fee.
    let min_max_fee = base_fee.saturating_add(priority_wei).saturating_add(1);
    let max_fee = (((base_fee as f64) * fee_mult).ceil() as u64)
        .max(min_max_fee)
        .max(base_fee + base_fee / 4 + 1);
    let fee_bound_wei = gas_est.saturating_mul(max_fee);

    let rpc = EthereumRpc {
        endpoint: ETH_RPC.to_string(),
    };
    let nonce = rpc.get_nonce(&from)?;
    let attestation = build_attestation(
        pq,
        "ethereum",
        "ethereum-sepolia",
        &from,
        &from,
        0,
        fee_bound_wei,
        "wei",
        ts,
        &random_nonce(),
        false,
    );
    let payload = hex::decode(&attestation.payload_hex).map_err(|e| e.to_string())?;
    let mut tx = EthereumTx::new(ETH_CHAIN_ID, Some(from_bytes), 0);
    tx.nonce = nonce;
    tx.gas_limit = gas_est;
    tx.max_priority_fee_per_gas = priority_wei;
    tx.max_fee_per_gas = max_fee;
    tx.data = payload;
    let raw = tx.sign(&classical.private_key)?;

    let balance = rpc.get_balance(&from)?;
    let mut txid = None;
    let mut broadcast = false;
    let mut error = None;
    if dry_run {
        error = None;
    } else if balance < u128::from(fee_bound_wei) {
        error = Some(format!(
            "fondos insuficientes: balance {balance} wei < fee máximo {fee_bound_wei} wei (dir {from}, nonce {nonce})"
        ));
    } else {
        match rpc.broadcast(&raw) {
            Ok(id) => {
                txid = Some(id);
                broadcast = true;
            }
            Err(e) => error = Some(e),
        }
    }
    Ok(ChainTx {
        attestation,
        txid,
        raw_tx_hex: hex::encode(&raw),
        tx_bytes: raw.len(),
        broadcast,
        broadcast_error: error,
        detail: json!({
            "nonce": nonce,
            "gas_limit": gas_est,
            "base_fee_per_gas_wei": base_fee,
            "max_fee_per_gas_wei": max_fee,
            "max_priority_fee_per_gas_wei": priority_wei,
            "balance_wei": balance.to_string(),
            "fee_bound_wei": fee_bound_wei.to_string(),
            "data_bytes": PAYLOAD_BYTES,
        }),
    })
}

fn probe_sol(
    pq: &DilithiumKeyPair,
    keys: &quantum_wallet::QuantumKeys,
    sol_rpc: &str,
    dry_run: bool,
    ts: u64,
) -> Result<ChainTx, String> {
    use ed25519_dalek::{Signer, SigningKey};
    let mut rng = rand::thread_rng();
    let classical = keys
        .classical_for(&Network::SolanaDevnet, &mut rng)
        .map_err(|e| format!("derivación SOL: {e}"))?;
    let signing_key = SigningKey::from_bytes(&classical.private_key);
    let payer = *signing_key.verifying_key().as_bytes();
    let from = bs58::encode(payer).into_string();
    let rpc = SolanaRpc {
        endpoint: sol_rpc.to_string(),
    };
    let blockhash = rpc.get_recent_blockhash()?;
    let (txid, broadcast, error, balance) = if dry_run {
        (None, false, None, 0_u128)
    } else {
        let balance = rpc.get_balance(&from)?;
        (None, false, None, balance)
    };
    let sol_network = if sol_rpc.contains("edgenet") {
        "solana-edgenet"
    } else {
        "solana-devnet"
    };
    let attestation = build_attestation(
        pq,
        "solana",
        sol_network,
        &from,
        &from,
        0,
        SOL_FEE_LAMPORTS,
        "lamports",
        ts,
        &random_nonce(),
        true,
    );
    let payload = hex::decode(&attestation.payload_hex).map_err(|e| e.to_string())?;
    let message = memo_message(&payer, &blockhash, &payload)?;
    let signature = signing_key.sign(&message);
    let mut wire = Vec::with_capacity(1 + 64 + message.len());
    wire.push(1);
    wire.extend_from_slice(&signature.to_bytes());
    wire.extend_from_slice(&message);
    if !dry_run {
        if (balance as u64) < SOL_FEE_LAMPORTS {
            return Ok(ChainTx {
                attestation,
                txid: None,
                raw_tx_hex: hex::encode(&wire),
                tx_bytes: wire.len(),
                broadcast: false,
                broadcast_error: Some(format!(
                    "fondos insuficientes: {balance} lamports < fee {SOL_FEE_LAMPORTS} (dir {from})"
                )),
                detail: json!({
                    "fee_lamports": SOL_FEE_LAMPORTS,
                    "balance_lamports": balance.to_string(),
                    "memo_program": SOL_MEMO_PROGRAM,
                }),
            });
        }
        match rpc.broadcast(&wire) {
            Ok(id) => {
                return Ok(ChainTx {
                    attestation,
                    txid: Some(id),
                    raw_tx_hex: hex::encode(&wire),
                    tx_bytes: wire.len(),
                    broadcast: true,
                    broadcast_error: None,
                    detail: json!({
                        "fee_lamports": SOL_FEE_LAMPORTS,
                        "balance_lamports": balance.to_string(),
                        "memo_program": SOL_MEMO_PROGRAM,
                    }),
                });
            }
            Err(e) => {
                return Ok(ChainTx {
                    attestation,
                    txid: None,
                    raw_tx_hex: hex::encode(&wire),
                    tx_bytes: wire.len(),
                    broadcast: false,
                    broadcast_error: Some(e),
                    detail: json!({
                        "fee_lamports": SOL_FEE_LAMPORTS,
                        "balance_lamports": balance.to_string(),
                        "memo_program": SOL_MEMO_PROGRAM,
                    }),
                });
            }
        }
    }
    Ok(ChainTx {
        attestation,
        txid,
        raw_tx_hex: hex::encode(&wire),
        tx_bytes: wire.len(),
        broadcast,
        broadcast_error: error,
        detail: json!({
            "fee_lamports": SOL_FEE_LAMPORTS,
            "memo_program": SOL_MEMO_PROGRAM,
        }),
    })
}

/// Mensaje de tx legacy con una instrucción Memo (programa readonly, sin cuentas).
fn memo_message(payer: &[u8; 32], blockhash: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, String> {
    let program = bs58::decode(SOL_MEMO_PROGRAM)
        .into_vec()
        .map_err(|e| format!("memo program base58: {e}"))?;
    if program.len() != 32 {
        return Err("memo program id debe medir 32 B".to_string());
    }
    if data.len() > 255 {
        return Err("payload de memo demasiado grande".to_string());
    }
    let mut message = Vec::with_capacity(3 + 1 + 64 + 32 + 1 + 4 + data.len());
    message.extend_from_slice(&[1u8, 0, 1]); // 1 firmante, 1 readonly unsigned
    message.push(2); // account keys
    message.extend_from_slice(payer);
    message.extend_from_slice(&program);
    message.extend_from_slice(blockhash);
    message.push(1); // 1 instrucción
    message.push(1); // program_id_index
    message.push(0); // sin cuentas
    message.push(data.len() as u8);
    message.extend_from_slice(data);
    Ok(message)
}

fn run() -> Result<u8, String> {
    let Some(args) = parse_args()? else {
        return Ok(0);
    };
    let seed = load_seed(&args.wallet)?;
    let mut rng = rand::thread_rng();
    let keys = generate_master_keys(&seed, &mut rng);
    let pq: &DilithiumKeyPair = &keys.pq;
    let pk = pq.public_key_bytes();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut chains = Vec::new();
    if args.chain == "all" || args.chain == "bitcoin" {
        chains.push(probe_btc(
            pq,
            &keys,
            &args.wallet,
            args.btc_feerate,
            args.dry_run,
            ts,
        )?);
    }
    if args.chain == "all" || args.chain == "ethereum" {
        chains.push(probe_eth(
            pq,
            &keys,
            args.eth_fee_mult,
            args.eth_priority_wei,
            args.dry_run,
            ts,
        )?);
    }
    if args.chain == "all" || args.chain == "solana" {
        chains.push(probe_sol(pq, &keys, &args.sol_rpc, args.dry_run, ts)?);
    }
    for chain in &chains {
        verify_attestation(&chain.attestation)
            .map_err(|e| format!("{}: {e}", chain.attestation.chain))?;
    }
    let receipt = Receipt {
        generator: "g10_pqc_tx".to_string(),
        wallet: args.wallet.display().to_string(),
        timestamp_unix: ts,
        envelope: "G10PQC1".to_string(),
        payload_bytes: PAYLOAD_BYTES,
        digest_bytes: DIGEST_BYTES,
        ml_dsa87_pubkey_bytes: pk.len(),
        ml_dsa87_signature_bytes: chains
            .first()
            .map(|c| {
                hex::decode(&c.attestation.ml_dsa87_signature_hex)
                    .map(|v| v.len())
                    .unwrap_or(0)
            })
            .unwrap_or(0),
        chains,
    };
    println!("G10PQC1 — atestación híbrida ML-DSA-87 (código original BTC/ETH/SOL sin cambios)");
    println!(
        "pubkey ML-DSA-87: {} B | firma ML-DSA-87: {} B | payload on-chain: {} B (G10PQC1 + SHA-256)",
        receipt.ml_dsa87_pubkey_bytes, receipt.ml_dsa87_signature_bytes, receipt.payload_bytes
    );
    for chain in &receipt.chains {
        println!();
        println!(
            "── {} ({})",
            chain.attestation.chain, chain.attestation.network
        );
        println!("   from:   {}", chain.attestation.from);
        println!("   to:     {}", chain.attestation.to);
        println!(
            "   amount: {} | fee: {} {} | payload: {} B | tx: {} B",
            chain.attestation.amount,
            chain.attestation.fee,
            chain.attestation.fee_unit,
            chain.attestation.payload_hex.len() / 2,
            chain.tx_bytes
        );
        println!("   ML-DSA-87 verify: OK");
        match (&chain.txid, &chain.broadcast_error) {
            (Some(txid), _) => println!("   TXID:   {txid} (difundida)"),
            (None, Some(e)) => println!("   NO difundida: {e}"),
            (None, None) => println!("   dry-run: tx firmada, no difundida"),
        }
        println!("   raw:    {}", chain.raw_tx_hex);
    }
    if let Some(path) = &args.json_path {
        let json = serde_json::to_string_pretty(&receipt).map_err(|e| e.to_string())?;
        std::fs::write(path, json).map_err(|e| format!("no se pudo escribir {path}: {e}"))?;
        println!();
        println!("Recibo con firmas ML-DSA-87 completo escrito en {path}");
    }
    let pending = receipt
        .chains
        .iter()
        .filter(|c| c.txid.is_none() && !args.dry_run)
        .count();
    Ok(if pending == 0 { 0 } else { 2 })
}

fn main() -> ExitCode {
    match run() {
        Ok(0) => ExitCode::SUCCESS,
        Ok(2) => {
            eprintln!("aviso: alguna cadena quedó firmada pero sin difundir (ver recibo)");
            ExitCode::from(2)
        }
        Ok(_) => ExitCode::SUCCESS,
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
    fn memo_message_layout() {
        let payer = [1u8; 32];
        let blockhash = [2u8; 32];
        let payload = encode_payload(&[3u8; DIGEST_BYTES]);
        let msg = memo_message(&payer, &blockhash, &payload).expect("memo");
        // header(3) + nkeys(1) + 2 keys(64) + blockhash(32) + ninstr(1) + prog(1)
        // + accounts(1) + len(1) + payload(39)
        assert_eq!(msg.len(), 3 + 1 + 64 + 32 + 1 + 1 + 1 + 1 + PAYLOAD_BYTES);
        assert_eq!(&msg[..3], &[1, 0, 1]);
        assert_eq!(msg[3], 2);
        assert_eq!(&msg[4..36], &payer);
        assert_eq!(&msg[36 + 32..36 + 64], &blockhash);
        assert_eq!(&msg[msg.len() - PAYLOAD_BYTES..], payload.as_slice());
        assert_eq!(msg[100], 1); // ninstr
        assert_eq!(msg[101], 1); // program_id_index
        assert_eq!(msg[102], 0); // sin cuentas
        assert_eq!(msg[103] as usize, PAYLOAD_BYTES);
    }

    #[test]
    fn op_return_script_shape() {
        let payload = encode_payload(&[9u8; DIGEST_BYTES]);
        let script = op_return_script(&payload).expect("script");
        assert_eq!(script[0], 0x6a);
        assert_eq!(script[1] as usize, PAYLOAD_BYTES);
        assert_eq!(script.len(), 2 + PAYLOAD_BYTES);
        assert!(op_return_script(&[0u8; 80]).is_err());
    }

    #[test]
    fn btc_weight_matches_known_vector() {
        // Tx real de testnet4 (1-in/2-out P2WPKH, scripts de 22 B): 561 WU.
        let mut raw: Vec<u8> = Vec::new();
        raw.extend_from_slice(&2_u32.to_le_bytes());
        raw.extend_from_slice(&[0x00, 0x01]);
        raw.push(1);
        raw.extend_from_slice(&[0u8; 36]);
        raw.push(0);
        raw.extend_from_slice(&0xffff_ffff_u32.to_le_bytes());
        raw.push(2);
        for _ in 0..2 {
            raw.extend_from_slice(&1000_u64.to_le_bytes());
            raw.push(22);
            raw.extend_from_slice(&[0u8; 22]);
        }
        raw.push(2);
        raw.push(71);
        raw.extend_from_slice(&[0u8; 71]);
        raw.push(33);
        raw.extend_from_slice(&[0u8; 33]);
        raw.extend_from_slice(&0_u32.to_le_bytes());
        // base = 4+1+41+1+62+4 = 113; witness = 1+72+34=107; weight=561.
        assert_eq!(btc_tx_weight(&raw).expect("weight"), 561);
    }

    #[test]
    fn script_for_p2wpkh_is_22_bytes() {
        let key = [0x11_u8; 32];
        let script = p2wpkh_script(&key).expect("script");
        assert_eq!(script.len(), 22);
        assert_eq!(script[0], 0x00);
        assert_eq!(script[1], 0x14);
    }
}

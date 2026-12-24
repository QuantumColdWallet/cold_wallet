//! `g10_btc_rbf_replace` — falsador end-to-end de BIP125 en Bitcoin testnet4.
//!
//! Emite una batch2 ML-DSA-87 (2 digests en OP_RETURN de 71 B) con
//! `sequence=0xfffffffd` (RBF opt-in) y, acto seguido, emite un reemplazo
//! usando el mismo UTXO con fee rate mayor (por defecto 1 → 2 sat/vB).
//! Ambas transacciones son P2WPKH estándar; la segunda debe expulsar de la
//! mempool a la primera y, cuando confirme, cerrar el falsador BIP125.
//!
//! Uso:
//!   g10_btc_rbf_replace --wallet <dir> [--json ruta] \
//!       [--fee-rate-old 1.0] [--fee-rate-new 2.0] \
//!       [--utxo-txid <hex> --utxo-vout <n> --utxo-value <sat>]

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use g10_pqc_optimizer::attest::{build_attestation, verify_attestation, Attestation};
use quantum_wallet::address;
use quantum_wallet::chains::bitcoin::BitcoinTx;
use quantum_wallet::dilithium::DilithiumKeyPair;
use quantum_wallet::generate_master_keys;
use quantum_wallet::network::Network;
use quantum_wallet::rpc::bitcoin::BitcoinRpc;
use quantum_wallet::rpc::RpcClient;
use rand::RngCore;
use serde_json::json;
use sha2::Digest;

const BTC_ENDPOINT: &str = "https://mempool.space/testnet4/api";
const RBF_SEQUENCE: u32 = 0xffff_fffd;
const INCREMENTAL_RELAY_SAT_VB: f64 = 1.0;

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

fn op_return_script(payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.len() > 80 {
        return Err("payload OP_RETURN > 80 B (no estándar)".to_string());
    }
    let mut script = Vec::with_capacity(4 + payload.len());
    script.push(0x6a);
    if payload.len() <= 75 {
        script.push(payload.len() as u8);
    } else {
        script.push(0x4c);
        script.push(payload.len() as u8);
    }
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

fn btc_tx_weight(raw: &[u8]) -> Result<u64, String> {
    let mut pos = 4_usize;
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
    let (base, witness) = if segwit {
        (pos as u64 + 2, raw.len() as u64 - pos as u64 - 4)
    } else {
        (pos as u64 + 4, 0)
    };
    Ok(base * 4 + witness + u64::from(segwit) * 2)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Ctx {
    pq: DilithiumKeyPair,
    privkey: [u8; 32],
    script: Vec<u8>,
    addr: String,
    ts: u64,
}

fn make_attestations(
    ctx: &Ctx,
    amount: u64,
    fee: u64,
) -> Result<(Attestation, Attestation, Vec<u8>), String> {
    let a1 = build_attestation(
        &ctx.pq,
        "bitcoin",
        "bitcoin-testnet4",
        &ctx.addr,
        &ctx.addr,
        amount,
        fee,
        "sat",
        ctx.ts,
        &random_nonce(),
        false,
    );
    let a2 = build_attestation(
        &ctx.pq,
        "bitcoin",
        "bitcoin-testnet4",
        &ctx.addr,
        &ctx.addr,
        amount,
        fee,
        "sat",
        ctx.ts,
        &random_nonce(),
        false,
    );
    verify_attestation(&a1).map_err(|e| format!("att1: {e}"))?;
    verify_attestation(&a2).map_err(|e| format!("att2: {e}"))?;
    let p1 = hex::decode(&a1.payload_hex).map_err(|e| e.to_string())?;
    let p2 = hex::decode(&a2.payload_hex).map_err(|e| e.to_string())?;
    if p1.len() != 39 || p2.len() != 39 {
        return Err("payload de atestación != 39 B".to_string());
    }
    let mut payload = Vec::with_capacity(71);
    payload.extend_from_slice(&p1[..7]);
    payload.extend_from_slice(&p1[7..39]);
    payload.extend_from_slice(&p2[7..39]);
    Ok((a1, a2, payload))
}

fn build_batch2_tx(
    ctx: &Ctx,
    txid: [u8; 32],
    vout: u32,
    value: u64,
    payload: &[u8],
    fee: u64,
) -> Result<Vec<u8>, String> {
    let amount = value.checked_sub(fee).ok_or("valor < fee")?;
    let mut tx = BitcoinTx::new();
    tx.add_input(txid, vout, value, ctx.script.clone());
    tx.set_sequence(RBF_SEQUENCE);
    if amount > 546 {
        tx.add_output(amount, ctx.script.clone());
    }
    tx.add_output(0, op_return_script(payload)?);
    tx.sign_p2wpkh(&ctx.privkey)
}

struct BuiltTx {
    raw: Vec<u8>,
    fee: u64,
    vsize: u64,
    weight: u64,
    a1: Attestation,
    a2: Attestation,
}

fn make_tx_with_rate(
    ctx: &Ctx,
    txid: [u8; 32],
    vout: u32,
    value: u64,
    rate: f64,
) -> Result<BuiltTx, String> {
    let placeholder = vec![0u8; 71];
    let probe = build_batch2_tx(ctx, txid, vout, value, &placeholder, 0)?;
    let weight = btc_tx_weight(&probe)?;
    let vsize = weight.div_ceil(4);
    let mut fee = (vsize as f64 * rate).ceil() as u64;
    // Itera por si la firma DER cambia 1-2 vB al reconstruir con el fee final.
    for _ in 0..4 {
        let (a1, a2, payload) = make_attestations(ctx, value - fee, fee)?;
        let raw = build_batch2_tx(ctx, txid, vout, value, &payload, fee)?;
        let weight = btc_tx_weight(&raw)?;
        let vsize = weight.div_ceil(4);
        let want = (vsize as f64 * rate).ceil() as u64;
        if want <= fee {
            return Ok(BuiltTx {
                raw,
                fee,
                vsize,
                weight,
                a1,
                a2,
            });
        }
        fee = std::cmp::max(want, fee);
    }
    Err("no converge el cálculo de vsize/fee".to_string())
}

fn run() -> Result<u8, String> {
    let mut wallet: Option<PathBuf> = None;
    let mut json_path: Option<String> = None;
    let mut rate_old = 1.0_f64;
    let mut rate_new = 2.0_f64;
    let mut utxo_txid: Option<String> = None;
    let mut utxo_vout: Option<u32> = None;
    let mut utxo_value: Option<u64> = None;
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--wallet" => wallet = Some(PathBuf::from(it.next().ok_or("falta --wallet")?)),
            "--json" => json_path = Some(it.next().ok_or("falta --json")?),
            "--fee-rate-old" => {
                rate_old = it
                    .next()
                    .ok_or("falta --fee-rate-old")?
                    .parse()
                    .map_err(|e| format!("{e}"))?
            }
            "--fee-rate-new" => {
                rate_new = it
                    .next()
                    .ok_or("falta --fee-rate-new")?
                    .parse()
                    .map_err(|e| format!("{e}"))?
            }
            "--utxo-txid" => utxo_txid = Some(it.next().ok_or("falta --utxo-txid")?),
            "--utxo-vout" => {
                utxo_vout = Some(
                    it.next()
                        .ok_or("falta --utxo-vout")?
                        .parse()
                        .map_err(|e| format!("{e}"))?,
                )
            }
            "--utxo-value" => {
                utxo_value = Some(
                    it.next()
                        .ok_or("falta --utxo-value")?
                        .parse()
                        .map_err(|e| format!("{e}"))?,
                )
            }
            "--help" | "-h" => {
                println!(
                    "g10_btc_rbf_replace --wallet <dir> [--json ruta] \
                     [--fee-rate-old 1.0] [--fee-rate-new 2.0] \
                     [--utxo-txid <hex> --utxo-vout <n> --utxo-value <sat>]"
                );
                return Ok(0);
            }
            other => return Err(format!("argumento desconocido: {other}")),
        }
    }
    let wallet = wallet.ok_or("falta --wallet <dir>")?;
    let seed = load_seed(&wallet)?;
    let mut rng = rand::thread_rng();
    let keys = generate_master_keys(&seed, &mut rng);
    let pq = keys.pq.clone();
    let classical = keys
        .classical_for(&Network::BitcoinTestnet4, &mut rng)
        .map_err(|e| format!("derivación BTC: {e}"))?;
    let addr = address::bitcoin::p2wpkh_address(&classical.private_key, true)?;
    let script = p2wpkh_script(&classical.private_key)?;
    let rpc = BitcoinRpc {
        endpoint: BTC_ENDPOINT.to_string(),
        testnet: true,
    };
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let ctx = Ctx {
        pq,
        privkey: classical.private_key,
        script,
        addr: addr.clone(),
        ts,
    };

    let (txid, vout, value) = match (utxo_txid, utxo_vout, utxo_value) {
        (Some(t), Some(v), Some(val)) => {
            let bytes = hex::decode(&t).map_err(|e| format!("utxo-txid hex: {e}"))?;
            if bytes.len() != 32 {
                return Err("utxo-txid debe tener 32 B".into());
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            (arr, v, val)
        }
        _ => {
            let utxos = rpc.get_utxos(&addr)?;
            let u = utxos
                .iter()
                .filter(|u| u.value > 5_000)
                .max_by_key(|u| u.value)
                .ok_or_else(|| format!("sin UTXO en {addr}"))?
                .clone();
            (u.txid, u.vout, u.value)
        }
    };

    if rate_new <= rate_old {
        return Err("fee-rate-new debe ser mayor que fee-rate-old".into());
    }
    let old = make_tx_with_rate(&ctx, txid, vout, value, rate_old)?;
    let new = make_tx_with_rate(&ctx, txid, vout, value, rate_new)?;
    // BIP125: el reemplazo debe pagar al menos fee_old + incremental relay fee
    // sobre su propio vsize (1 sat/vB por defecto).
    let min_new = old.fee + (new.vsize as f64 * INCREMENTAL_RELAY_SAT_VB).ceil() as u64;
    if new.fee < min_new {
        return Err(format!(
            "fee de reemplazo {} < mínimo BIP125 {}",
            new.fee, min_new
        ));
    }

    let orig_broadcast = rpc.broadcast(&old.raw);
    let orig_txid = match &orig_broadcast {
        Ok(id) => id.clone(),
        Err(e) => {
            let report = json!({
                "generator": "g10_btc_rbf_replace",
                "utxo": {"txid": hex_encode(&txid), "vout": vout, "value_sat": value},
                "fee_rate_old": rate_old, "fee_rate_new": rate_new,
                "error": format!("broadcast original: {e}"),
            });
            let s = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
            println!("{s}");
            if let Some(p) = json_path {
                std::fs::write(p, &s).map_err(|e| e.to_string())?;
            }
            return Err(format!("broadcast original: {e}"));
        }
    };
    let repl_broadcast = rpc.broadcast(&new.raw);
    let report = json!({
        "generator": "g10_btc_rbf_replace",
        "wallet": wallet.display().to_string(),
        "endpoint": BTC_ENDPOINT,
        "timestamp_unix": ts,
        "rbf_sequence_hex": "0xfffffffd",
        "utxo": {"txid": hex_encode(&txid), "vout": vout, "value_sat": value},
        "fee_rate_old": rate_old,
        "fee_rate_new": rate_new,
        "bip125_min_fee_new_sat": min_new,
        "original": {
            "txid": orig_txid,
            "fee_sat": old.fee, "vsize_vb": old.vsize, "weight_wu": old.weight,
            "fee_per_signature_sat": old.fee as f64 / 2.0,
            "raw_tx_hex": hex_encode(&old.raw),
            "attestation_1": old.a1, "attestation_2": old.a2,
            "broadcast_result": orig_broadcast.as_ref().map(|_| "ok").unwrap_or("error"),
        },
        "replacement": {
            "txid": repl_broadcast.as_ref().ok(),
            "fee_sat": new.fee, "vsize_vb": new.vsize, "weight_wu": new.weight,
            "fee_per_signature_sat": new.fee as f64 / 2.0,
            "raw_tx_hex": hex_encode(&new.raw),
            "attestation_1": new.a1, "attestation_2": new.a2,
            "broadcast_result": match &repl_broadcast { Ok(id) => id.clone(), Err(e) => e.clone() },
            "broadcast_ok": repl_broadcast.is_ok(),
        },
    });
    let s = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    println!("{s}");
    if let Some(p) = json_path {
        std::fs::write(p, &s).map_err(|e| e.to_string())?;
    }
    match repl_broadcast {
        Ok(_) => Ok(0),
        Err(e) => Err(format!("broadcast replacement: {e}")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

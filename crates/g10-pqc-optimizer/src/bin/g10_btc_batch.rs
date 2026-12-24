//! `g10_btc_batch` — pruebas reales en Bitcoin testnet4 del plan v10:
//! `batch2` (2 digests ML-DSA-87 en un OP_RETURN), `split20` (crear 20 UTXO
//! P2WPKH) y `consolidate` (20-in-1-out). Usa P2WPKH estándar y OP_RETURN
//! estándar (sin P2MR/Bitcoin2x).
//!
//! Uso: `g10_btc_batch --wallet <dir> [--action all|batch2|split20|consolidate] [--json ruta]`

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use g10_pqc_optimizer::attest::{build_attestation, verify_attestation};
use quantum_wallet::address;
use quantum_wallet::chains::bitcoin::BitcoinTx;
use quantum_wallet::dilithium::DilithiumKeyPair;
use quantum_wallet::generate_master_keys;
use quantum_wallet::network::Network;
use quantum_wallet::rpc::bitcoin::BitcoinRpc;
use quantum_wallet::rpc::RpcClient;
use rand::RngCore;
use serde_json::{json, Value};
use sha2::Digest;

const BTC_ENDPOINT: &str = "https://mempool.space/testnet4/api";
const FEE_RATE: f64 = 1.0;
/// BIP125 opt-in RBF: permite acelerar/reemplazar la tx si la mempool se atasca.
const RBF_SEQUENCE: u32 = 0xffff_fffd;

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
        script.push(0x4c); // OP_PUSHDATA1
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
    let base: u64;
    let witness: u64;
    if segwit {
        base = pos as u64 + 2;
        witness = raw.len() as u64 - pos as u64 - 4;
    } else {
        base = pos as u64 + 4;
        witness = 0;
    }
    Ok(base * 4 + witness + u64::from(segwit) * 2)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Ctx {
    keys: quantum_wallet::QuantumKeys,
    script: Vec<u8>,
    addr: String,
    rpc: BitcoinRpc,
    pq: DilithiumKeyPair,
    ts: u64,
}

fn broadcast(rpc: &BitcoinRpc, raw: &[u8]) -> Result<String, String> {
    rpc.broadcast(raw)
}

fn split20(ctx: &mut Ctx) -> Result<Value, String> {
    let mut rng = rand::thread_rng();
    let classical = ctx
        .keys
        .classical_for(&Network::BitcoinTestnet4, &mut rng)
        .map_err(|e| format!("derivación BTC: {e}"))?;
    let utxos = ctx.rpc.get_utxos(&ctx.addr)?;
    let utxo = utxos
        .iter()
        .filter(|u| u.value > 65_000)
        .max_by_key(|u| u.value)
        .ok_or_else(|| {
            format!(
                "sin UTXO > 65 000 sat en {} (utxos={})",
                ctx.addr,
                utxos.len()
            )
        })?
        .clone();
    let n = 20usize;
    let each = 3_000u64;
    let total_out = each * n as u64;
    if utxo.value <= total_out + 1_000 {
        return Err(format!("UTXO {} insuficiente para 20×{}", utxo.value, each));
    }
    // Placeholder para medir vsize exacto (mismos outputs, fee=0).
    let build = |fee: u64| -> Result<Vec<u8>, String> {
        let change = utxo.value - total_out - fee;
        let mut tx = BitcoinTx::new();
        tx.add_input(utxo.txid, utxo.vout, utxo.value, ctx.script.clone());
        tx.set_sequence(RBF_SEQUENCE);
        for _ in 0..n {
            tx.add_output(each, ctx.script.clone());
        }
        tx.add_output(change, ctx.script.clone());
        tx.sign_p2wpkh(&classical.private_key)
    };
    let probe = build(0)?;
    let weight = btc_tx_weight(&probe)?;
    let vsize = weight.div_ceil(4);
    let fee = ((vsize as f64) * FEE_RATE).ceil() as u64;
    let change = utxo.value - total_out - fee;
    let raw = build(fee)?;
    let txid = broadcast(&ctx.rpc, &raw)?;
    Ok(json!({
        "txid": txid,
        "utxo_spent": {"txid": hex_encode(&utxo.txid.iter().rev().cloned().collect::<Vec<_>>()), "vout": utxo.vout, "value": utxo.value},
        "outputs": 21, "each_sat": each, "change_sat": change,
        "fee_sat": fee, "vsize_vb": vsize, "weight_wu": btc_tx_weight(&raw)?,
        "tx_bytes": raw.len(), "raw_tx_hex": hex_encode(&raw),
    }))
}

fn consolidate20(
    ctx: &mut Ctx,
    split_txid: &str,
    split_fee: u64,
    split_vsize: u64,
) -> Result<Value, String> {
    let mut rng = rand::thread_rng();
    let classical = ctx
        .keys
        .classical_for(&Network::BitcoinTestnet4, &mut rng)
        .map_err(|e| format!("derivación BTC: {e}"))?;
    // txids del API vienen en orden de visualización (big-endian); add_input espera bytes internos.
    let tid = hex::decode(split_txid).map_err(|e| e.to_string())?;
    let mut txid_internal = [0u8; 32];
    txid_internal.copy_from_slice(&tid);
    let each = 3_000u64;
    let total_in = each * 20;
    let build = |fee: u64| -> Result<Vec<u8>, String> {
        let mut tx = BitcoinTx::new();
        for vout in 0..20u32 {
            tx.add_input(txid_internal, vout, each, ctx.script.clone());
        }
        tx.set_sequence(RBF_SEQUENCE);
        tx.add_output(total_in - fee, ctx.script.clone());
        tx.sign_p2wpkh(&classical.private_key)
    };
    let probe = build(0)?;
    let weight = btc_tx_weight(&probe)?;
    let vsize = weight.div_ceil(4);
    let fee = ((vsize as f64) * FEE_RATE).ceil() as u64;
    let raw = build(fee)?;
    let txid = broadcast(&ctx.rpc, &raw)?;
    Ok(json!({
        "txid": txid,
        "inputs": 20, "input_each_sat": each, "output_sat": total_in - fee,
        "fee_sat": fee, "vsize_vb": vsize, "weight_wu": btc_tx_weight(&raw)?,
        "tx_bytes": raw.len(),
        "split_txid": split_txid, "split_fee_sat": split_fee, "split_vsize_vb": split_vsize,
        "raw_tx_hex": hex_encode(&raw),
    }))
}

fn batch2(
    ctx: &mut Ctx,
    cons_txid: Option<&str>,
    cons_value: Option<u64>,
    cons_fee: Option<u64>,
) -> Result<Value, String> {
    let mut rng = rand::thread_rng();
    let classical = ctx
        .keys
        .classical_for(&Network::BitcoinTestnet4, &mut rng)
        .map_err(|e| format!("derivación BTC: {e}"))?;
    // Entrada: la consolidada (vout 0) si se pasa; si no, el mayor UTXO disponible.
    let (txid_internal, vout, value): ([u8; 32], u32, u64) =
        if let (Some(ct), Some(v)) = (cons_txid, cons_value) {
            let tid = hex::decode(ct).map_err(|e| e.to_string())?;
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&tid);
            (arr, 0, v)
        } else {
            let utxos = ctx.rpc.get_utxos(&ctx.addr)?;
            let u = utxos
                .iter()
                .filter(|u| u.value > 5_000)
                .max_by_key(|u| u.value)
                .ok_or_else(|| format!("sin UTXO en {}", ctx.addr))?
                .clone();
            // get_utxos devuelve el txid en orden de visualización (big-endian);
            // BitcoinTx::serialize_without_witness ya lo invierte al serializar.
            (u.txid, u.vout, u.value)
        };
    // 1) medir vsize con payload de 71 B (tag 7 + 2 digests de 32).
    let placeholder = vec![0u8; 71];
    let build_tx = |payload: &[u8], fee: u64| -> Result<Vec<u8>, String> {
        let mut tx = BitcoinTx::new();
        tx.add_input(txid_internal, vout, value, ctx.script.clone());
        tx.set_sequence(RBF_SEQUENCE);
        let change = value.checked_sub(fee).ok_or("valor < fee")?;
        if change > 546 {
            tx.add_output(change, ctx.script.clone());
        }
        tx.add_output(0, op_return_script(payload)?);
        tx.sign_p2wpkh(&classical.private_key)
    };
    let probe = build_tx(&placeholder, 0)?;
    let weight = btc_tx_weight(&probe)?;
    let vsize = weight.div_ceil(4);
    let fee = ((vsize as f64) * FEE_RATE).ceil() as u64;
    let amount = value - fee;
    // 2) dos atestaciones ML-DSA-87 independientes (misma tx, dos nonces).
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
    let mut batch_payload = Vec::with_capacity(71);
    batch_payload.extend_from_slice(&p1[..7]); // "G10PQC1"
    batch_payload.extend_from_slice(&p1[7..39]);
    batch_payload.extend_from_slice(&p2[7..39]);
    let raw = build_tx(&batch_payload, fee)?;
    let txid = broadcast(&ctx.rpc, &raw)?;
    Ok(json!({
        "txid": txid,
        "inputs": 1, "value_in_sat": value, "value_out_sat": amount,
        "fee_sat": fee, "vsize_vb": vsize, "weight_wu": btc_tx_weight(&raw)?,
        "tx_bytes": raw.len(),
        "op_return_bytes": batch_payload.len(),
        "op_return_script_bytes": op_return_script(&batch_payload)?.len(),
        "fee_per_signature_sat": fee as f64 / 2.0,
        "falsifier_batch_lt_120": (fee as f64 / 2.0) < 120.0,
        "attestation_1": a1,
        "attestation_2": a2,
        "consolidation_txid": cons_txid,
        "consolidation_fee_sat": cons_fee,
        "raw_tx_hex": hex_encode(&raw),
    }))
}

fn run() -> Result<u8, String> {
    let mut wallet: Option<PathBuf> = None;
    let mut action = "all".to_string();
    let mut json_path: Option<String> = None;
    let mut resume_txid: Option<String> = None;
    let mut resume_fee: u64 = 0;
    let mut resume_vsize: u64 = 0;
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--wallet" => wallet = Some(PathBuf::from(it.next().ok_or("falta --wallet")?)),
            "--action" => action = it.next().ok_or("falta --action")?,
            "--json" => json_path = Some(it.next().ok_or("falta --json")?),
            "--split-txid" => resume_txid = Some(it.next().ok_or("falta --split-txid")?),
            "--split-fee" => {
                resume_fee = it
                    .next()
                    .ok_or("falta --split-fee")?
                    .parse()
                    .map_err(|e| format!("{e}"))?
            }
            "--split-vsize" => {
                resume_vsize = it
                    .next()
                    .ok_or("falta --split-vsize")?
                    .parse()
                    .map_err(|e| format!("{e}"))?
            }
            "--help" | "-h" => {
                println!("g10_btc_batch --wallet <dir> [--action all|split20|consolidate|batch2] [--json ruta]");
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
    let mut ctx = Ctx {
        keys,
        script,
        addr,
        rpc,
        pq,
        ts,
    };
    let mut report = json!({"generator": "g10_btc_batch", "wallet": wallet.display().to_string(), "timestamp_unix": ts, "endpoint": BTC_ENDPOINT});
    if action == "resume" {
        report["split20"] = json!({"txid": resume_txid.clone().ok_or("falta --split-txid")?, "fee_sat": resume_fee, "vsize_vb": resume_vsize});
    }
    if action == "all" || action == "split20" {
        let s = split20(&mut ctx)?;
        report["split20"] = s.clone();
    }
    if action == "all" || action == "consolidate" || action == "resume" {
        let split = report["split20"].clone();
        let split_txid = split["txid"]
            .as_str()
            .ok_or("falta txid de split20 (usa --action all)")?;
        let split_fee = split["fee_sat"].as_u64().unwrap_or(0);
        let split_vsize = split["vsize_vb"].as_u64().unwrap_or(0);
        let c = consolidate20(&mut ctx, split_txid, split_fee, split_vsize)?;
        report["consolidate20"] = c;
    }
    if action == "all" || action == "batch2" || action == "resume" {
        let cons_txid = report["consolidate20"]["txid"].as_str().map(str::to_string);
        let cons_value = report["consolidate20"]["output_sat"].as_u64();
        let cons_fee = report["consolidate20"]["fee_sat"].as_u64();
        let b = batch2(&mut ctx, cons_txid.as_deref(), cons_value, cons_fee)?;
        report["batch2"] = b;
    }
    if let (Some(cf), Some(bf)) = (
        report["consolidate20"]["fee_sat"].as_u64(),
        report["batch2"]["fee_sat"].as_u64(),
    ) {
        let per = (cf + bf) as f64 / 2.0;
        report["consolidation_plus_batch2_per_signature_sat"] = json!(per);
        report["falsifier_total_gt_200"] = json!(per > 200.0);
    }
    let s = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    println!("{s}");
    if let Some(path) = json_path {
        std::fs::write(path, s).map_err(|e| e.to_string())?;
    }
    Ok(0)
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

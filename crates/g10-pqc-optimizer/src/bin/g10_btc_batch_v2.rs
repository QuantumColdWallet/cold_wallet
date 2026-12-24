//! `g10_btc_batch_v2` — batch2 G10PQC2 en Bitcoin testnet4.
//!
//! Emite 2 atestaciones ML-DSA-87 G10PQC2 (2 digests en un OP_RETURN de 71 B;
//! script de 73 B) con P2WPKH estándar y sequence `0xfffffffd` (RBF), usando
//! el UTXO confirmado de mayor valor. No importa ni modifica el emisor v1.
//!
//! Uso: `g10_btc_batch_v2 --wallet <dir> [--fee-rate 1.0] [--json ruta]`

#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use g10_pqc_optimizer::attest_v2::{
    build_attestation_v2, verify_attestation_v2, AttestationV2, CHAIN_BITCOIN, NONCE_BYTES,
    UNIT_SAT,
};
use quantum_wallet::address;
use quantum_wallet::chains::bitcoin::BitcoinTx;
use quantum_wallet::dilithium::DilithiumKeyPair;
use quantum_wallet::generate_master_keys;
use quantum_wallet::network::Network;
use quantum_wallet::rpc::bitcoin::BitcoinRpc;
use quantum_wallet::rpc::RpcClient;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::json;
use sha2::Digest;

const BTC_ENDPOINT: &str = "https://mempool.space/testnet4/api";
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

fn random_nonce() -> [u8; NONCE_BYTES] {
    let mut nonce = [0u8; NONCE_BYTES];
    OsRng.fill_bytes(&mut nonce);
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
    if payload.len() > 75 {
        return Err("payload OP_RETURN > 75 B (no estándar)".into());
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
            return Err("tx truncada en inputs".into());
        }
    }
    let n_out = read_compact(raw, &mut pos)? as usize;
    for _ in 0..n_out {
        pos += 8;
        let script_len = read_compact(raw, &mut pos)? as usize;
        pos += script_len;
        if pos > raw.len() {
            return Err("tx truncada en outputs".into());
        }
    }
    let (base, witness) = if segwit {
        (pos as u64 + 2, raw.len() as u64 - pos as u64 - 4)
    } else {
        (pos as u64 + 4, 0)
    };
    Ok(base * 4 + witness + u64::from(segwit) * 2)
}

struct Ctx {
    pq: DilithiumKeyPair,
    privkey: [u8; 32],
    script: Vec<u8>,
    rpc: BitcoinRpc,
    ts: u64,
}

fn make_batch2(
    ctx: &Ctx,
    txid: [u8; 32],
    vout: u32,
    value: u64,
    fee: u64,
) -> Result<(Vec<u8>, AttestationV2, AttestationV2), String> {
    let amount = value.checked_sub(fee).ok_or("valor < fee")?;
    let a1 = build_attestation_v2(
        &ctx.pq,
        CHAIN_BITCOIN,
        2,
        UNIT_SAT,
        &ctx.script,
        &ctx.script,
        u128::from(amount),
        u128::from(fee),
        ctx.ts,
        random_nonce(),
        false,
    )?;
    let a2 = build_attestation_v2(
        &ctx.pq,
        CHAIN_BITCOIN,
        2,
        UNIT_SAT,
        &ctx.script,
        &ctx.script,
        u128::from(amount),
        u128::from(fee),
        ctx.ts,
        random_nonce(),
        false,
    )?;
    verify_attestation_v2(&a1).map_err(|e| format!("att1: {e:?}"))?;
    verify_attestation_v2(&a2).map_err(|e| format!("att2: {e:?}"))?;
    let p1 = hex::decode(&a1.payload_hex).map_err(|e| e.to_string())?;
    let p2 = hex::decode(&a2.payload_hex).map_err(|e| e.to_string())?;
    if p1.len() != 39 || p2.len() != 39 {
        return Err("payload de atestación != 39 B".into());
    }
    let mut payload = Vec::with_capacity(71);
    payload.extend_from_slice(&p1[..7]);
    payload.extend_from_slice(&p1[7..39]);
    payload.extend_from_slice(&p2[7..39]);
    let mut tx = BitcoinTx::new();
    tx.add_input(txid, vout, value, ctx.script.clone());
    tx.set_sequence(RBF_SEQUENCE);
    if amount > 546 {
        tx.add_output(amount, ctx.script.clone());
    }
    tx.add_output(0, op_return_script(&payload)?);
    let raw = tx.sign_p2wpkh(&ctx.privkey)?;
    Ok((raw, a1, a2))
}

fn run() -> Result<u8, String> {
    let mut wallet: Option<PathBuf> = None;
    let mut json_path: Option<String> = None;
    let mut rate = 1.0_f64;
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--wallet" => wallet = Some(PathBuf::from(it.next().ok_or("falta --wallet")?)),
            "--json" => json_path = Some(it.next().ok_or("falta --json")?),
            "--fee-rate" => {
                rate = it
                    .next()
                    .ok_or("falta --fee-rate")?
                    .parse()
                    .map_err(|e| format!("--fee-rate: {e}"))?;
                if !(1.0..=100.0).contains(&rate) {
                    return Err("--fee-rate debe estar en [1, 100]".into());
                }
            }
            "--help" | "-h" => {
                println!("g10_btc_batch_v2 --wallet <dir> [--fee-rate 1.0] [--json ruta]");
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
        rpc,
        ts,
    };

    let utxos = ctx.rpc.get_utxos(&addr)?;
    let utxo = utxos
        .iter()
        .filter(|u| u.value > 5_000)
        .max_by_key(|u| u.value)
        .ok_or_else(|| format!("sin UTXO en {addr} (utxos={})", utxos.len()))?
        .clone();

    // Probe con payload placeholder de 71 B para medir vsize exacto.
    let placeholder = vec![0u8; 71];
    let probe = {
        let mut tx = BitcoinTx::new();
        tx.add_input(utxo.txid, utxo.vout, utxo.value, ctx.script.clone());
        tx.set_sequence(RBF_SEQUENCE);
        let change = utxo.value;
        tx.add_output(change, ctx.script.clone());
        tx.add_output(0, op_return_script(&placeholder)?);
        tx.sign_p2wpkh(&ctx.privkey)?
    };
    let mut fee = ((btc_tx_weight(&probe)?.div_ceil(4) as f64) * rate).ceil() as u64;

    // Itera para que la firma DER no deje el fee por debajo de rate * vsize.
    let (raw, a1, a2) = loop {
        let (raw, a1, a2) = make_batch2(&ctx, utxo.txid, utxo.vout, utxo.value, fee)?;
        let vsize = btc_tx_weight(&raw)?.div_ceil(4);
        let want = ((vsize as f64) * rate).ceil() as u64;
        if want <= fee {
            break (raw, a1, a2);
        }
        fee = want;
    };
    let weight = btc_tx_weight(&raw)?;
    let vsize = weight.div_ceil(4);
    let amount = utxo.value - fee;
    let txid = ctx.rpc.broadcast(&raw)?;
    let report = json!({
        "schema": "G10PQC2",
        "generator": "g10_btc_batch_v2",
        "wallet": wallet.display().to_string(),
        "endpoint": BTC_ENDPOINT,
        "timestamp_unix": ts,
        "rbf_sequence_hex": "0xfffffffd",
        "utxo_spent": {
            "txid": hex::encode(utxo.txid.iter().rev().cloned().collect::<Vec<_>>()),
            "vout": utxo.vout,
            "value_sat": utxo.value,
        },
        "txid": txid,
        "fee_sat": fee,
        "vsize_vb": vsize,
        "weight_wu": weight,
        "value_out_sat": amount,
        "tx_bytes": raw.len(),
        "fee_per_signature_sat": fee as f64 / 2.0,
        "op_return_bytes": 71,
        "op_return_script_bytes": op_return_script(&[0u8; 71])?.len(),
        "attestation_1": a1,
        "attestation_2": a2,
        "raw_tx_hex": hex::encode(&raw),
    });
    let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    println!("{text}");
    if let Some(path) = json_path {
        std::fs::write(&path, &text).map_err(|e| format!("no se pudo escribir {path}: {e}"))?;
    }
    Ok(0)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

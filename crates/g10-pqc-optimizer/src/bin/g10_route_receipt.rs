//! `g10_route_receipt` — router G10 (Fase 2) sobre las transacciones híbridas
//! ML-DSA-87 ya emitidas: clasifica FastPath / AggregateBatch /
//! AggregateAsync cada tx del recibo `G10PQC1` y calcula el ratio
//! Aggregate/FastPath por cadena sobre un lote determinista.
//!
//! Observable del plan §2.1: si en Solana el ratio Aggregate/FastPath supera
//! 0,8, la agregación domina el camino crítico y debe desacoplarse del slot.

use std::path::PathBuf;
use std::process::ExitCode;

use g10_pqc_optimizer::laplacian::SpectralState;
use g10_pqc_optimizer::metrics::SOL_AGG_RATIO_LIMIT;
use g10_pqc_optimizer::router::{route, schedule_key, Chain, PqcRoute, Thresholds, Tx};
use g10_pqc_optimizer::sim::SplitMix64;
use g10_pqc_optimizer::topology::{EDGES, N_EDGES};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const USAGE: &str = "\
g10_route_receipt — clasifica tx híbridas G10PQC1 con el router G10

Uso:
  g10_route_receipt --receipt <evidencia.json> [--batch <n>] [--seed <u64>] [--json <ruta>]

Opciones:
  --receipt <ruta>  recibo JSON con el array `chains`
  --batch <n>       tx por cadena para el ratio Aggregate/FastPath (defecto: 1000)
  --seed <u64>      semilla determinista del lote (defecto: 0x6731305051433236)
  --json <ruta>     escribe el informe JSON
  --help            muestra esta ayuda
";

struct Args {
    receipt: PathBuf,
    batch: usize,
    seed: u64,
    json_path: Option<String>,
}

fn parse_args() -> Result<Option<Args>, String> {
    let mut receipt: Option<PathBuf> = None;
    let mut args = Args {
        receipt: PathBuf::new(),
        batch: 1_000,
        seed: 0x6731_3050_5143_3236,
        json_path: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(None);
            }
            "--receipt" => {
                receipt = Some(PathBuf::from(it.next().ok_or("falta ruta para --receipt")?))
            }
            "--batch" => {
                args.batch = it
                    .next()
                    .ok_or("falta valor para --batch")?
                    .parse::<usize>()
                    .map_err(|e| format!("--batch: {e}"))?;
                if args.batch == 0 || args.batch > 1_000_000 {
                    return Err("--batch debe estar en [1, 1000000]".to_string());
                }
            }
            "--seed" => {
                let raw = it.next().ok_or("falta valor para --seed")?;
                args.seed = if let Some(hex) = raw.strip_prefix("0x") {
                    u64::from_str_radix(hex, 16).map_err(|e| format!("--seed: {e}"))?
                } else {
                    raw.parse::<u64>().map_err(|e| format!("--seed: {e}"))?
                };
            }
            "--json" => args.json_path = Some(it.next().ok_or("falta ruta para --json")?),
            other => return Err(format!("argumento desconocido: {other}")),
        }
    }
    args.receipt = receipt.ok_or("falta --receipt <ruta>")?;
    Ok(Some(args))
}

fn chain_from_name(name: &str) -> Result<Chain, String> {
    match name {
        "bitcoin" => Ok(Chain::Bitcoin),
        "ethereum" => Ok(Chain::Ethereum),
        "solana" => Ok(Chain::Solana),
        other => Err(format!("cadena desconocida en el recibo: {other}")),
    }
}

/// Mapea la tx real a un par de vértices de G10 por SHA-256 de su txid.
fn vertices_from_txid(txid: &str) -> (usize, usize) {
    let mut hasher = Sha256::new();
    hasher.update(txid.trim_start_matches("0x").as_bytes());
    let h = hasher.finalize();
    let src = usize::from(h[0] % 10);
    let mut dst = usize::from(h[1] % 10);
    if dst == src {
        dst = (dst + 1) % 10;
    }
    (src, dst)
}

fn run() -> Result<u8, String> {
    let Some(args) = parse_args()? else {
        return Ok(0);
    };
    let text = std::fs::read_to_string(&args.receipt)
        .map_err(|e| format!("no se pudo leer {}: {e}", args.receipt.display()))?;
    let doc: Value = serde_json::from_str(&text).map_err(|e| format!("JSON inválido: {e}"))?;
    let chains = doc
        .get("chains")
        .and_then(Value::as_array)
        .ok_or("el recibo no tiene el array `chains`")?;
    let state = SpectralState::uniform();
    let th = Thresholds::default();
    let mut routed = Vec::new();
    let mut batch_reports = Vec::new();
    println!("Router G10 sobre recibo {}", args.receipt.display());
    println!(
        "(estado espectral uniforme; umbrales R_SOL={}, R_THRESH={})",
        th.r_sol, th.r_thresh
    );
    println!();
    println!(
        "  {:9} {:9} {:4} {:4} {:>7} {:16} txid",
        "cadena", "ruta", "src", "dst", "R_ij", "prioridad"
    );
    for entry in chains {
        let chain_name = entry
            .get("chain")
            .and_then(Value::as_str)
            .ok_or("tx del recibo sin `chain`")?;
        let chain = chain_from_name(chain_name)?;
        let txid = entry
            .get("txid")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{chain_name}: tx sin txid"))?;
        let payload_hex = entry
            .get("payload_hex")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let amount = entry.get("amount").and_then(Value::as_u64).unwrap_or(0);
        let fee = entry.get("fee").and_then(Value::as_u64).unwrap_or(0);
        let (src, dst) = vertices_from_txid(txid);
        let tx = Tx {
            src,
            dst,
            value_sat: if amount > 0 { amount } else { fee },
            payload_bytes: (payload_hex.len() / 2) as u32,
            program_id: None,
        };
        let chosen = route(&tx, &state, chain, &th);
        let key = schedule_key(&tx, &state, chain, &th);
        let r = state.effective_resistance[src][dst];
        let short: String = txid.chars().take(16).collect();
        println!(
            "  {:9} {:9} {:4} {:4} {:7.4} {:?} {}…",
            chain.name(),
            chosen.name(),
            src,
            dst,
            r,
            key.priority_rank(),
            short
        );
        routed.push(json!({
            "chain": chain.name(),
            "txid": txid,
            "src": src,
            "dst": dst,
            "resistance": r,
            "route": chosen.name(),
            "priority_rank": key.priority_rank(),
            "payload_bytes": tx.payload_bytes,
        }));
    }
    // Lote determinista por cadena sobre las 24 aristas de G10.
    println!();
    for (idx, chain) in Chain::ALL.iter().enumerate() {
        let mut rng = SplitMix64::new(args.seed ^ (idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut fast = 0_usize;
        let mut agg = 0_usize;
        for _ in 0..args.batch {
            let edge = (rng.next_u64() % N_EDGES as u64) as usize;
            let (u, v) = EDGES[edge];
            let value = 10_000 + rng.next_u64() % 1_000_000;
            let tx = Tx::new(u, v, value);
            match route(&tx, &state, *chain, &th) {
                PqcRoute::FastPath => fast += 1,
                PqcRoute::AggregateBatch | PqcRoute::AggregateAsync => agg += 1,
            }
        }
        let ratio = agg as f64 / fast.max(1) as f64;
        let decouple = *chain == Chain::Solana && ratio > SOL_AGG_RATIO_LIMIT;
        println!(
            "  {:9} lote {}: FastPath {} | Aggregate {} | ratio {:.3} (límite SOL {:.1}) -> {}",
            chain.name(),
            args.batch,
            fast,
            agg,
            ratio,
            SOL_AGG_RATIO_LIMIT,
            if *chain == Chain::Solana {
                if decouple {
                    "DESACOPLAR de Solana"
                } else {
                    "OK"
                }
            } else {
                "informativo"
            }
        );
        batch_reports.push(json!({
            "chain": chain.name(),
            "batch": args.batch,
            "fast_path": fast,
            "aggregate": agg,
            "aggregate_over_fastpath": ratio,
            "sol_limit": SOL_AGG_RATIO_LIMIT,
            "decouple_from_solana": decouple,
        }));
    }
    if let Some(path) = &args.json_path {
        let report = json!({
            "generator": "g10_route_receipt",
            "receipt": args.receipt.display().to_string(),
            "thresholds": th,
            "routed_transactions": routed,
            "batch_ratios": batch_reports,
        });
        std::fs::write(
            path,
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?,
        )
        .map_err(|e| format!("no se pudo escribir {path}: {e}"))?;
        println!();
        println!("Informe JSON escrito en {path}");
    }
    Ok(0)
}

fn main() -> ExitCode {
    match run() {
        Ok(0) => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(1),
        Err(e) => {
            eprintln!("error: {e}");
            eprintln!();
            eprintln!("{USAGE}");
            ExitCode::FAILURE
        }
    }
}

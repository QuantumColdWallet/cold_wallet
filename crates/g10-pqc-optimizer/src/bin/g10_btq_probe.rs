//! `g10_btq_probe` — sonda en vivo del router G10 sobre el testnet cuántico
//! de BTQ (BTQ Core v0.6.0-testnet, cadena Dilithium5, BIP-360 P2MR).
//!
//! Se conecta al nodo local `btqd -testnet` (JSON-RPC, por defecto
//! `http://127.0.0.1:18332`) y:
//!  - mide bloques recientes: intervalo (media/mediana/p95/p99), tx por
//!    bloque y peso máximo frente al límite documentado de 8 000 000 WU;
//!  - toma los txid reales observados en esos bloques y los clasifica con el
//!    router G10 (estado espectral uniforme, umbrales por defecto) para
//!    obtener el ratio Aggregate/FastPath con carga real de la testnet;
//!  - si se pasa `--tx <txid>`, incluye el detalle de una tx P2MR real
//!    (tamaño, vsize, weight, witness, salidas).
//!
//! Las credenciales RPC no se guardan en el repo: usar `--user/--pass` o las
//! variables `BTQ_RPC_USER` / `BTQ_RPC_PASS`.

use std::process::ExitCode;
use std::time::Duration;

use g10_pqc_optimizer::laplacian::SpectralState;
use g10_pqc_optimizer::router::{route, Chain, PqcRoute, Thresholds, Tx};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Límite de peso de bloque documentado para BTQ (8 MB / 8 MW).
const BTQ_MAX_BLOCK_WEIGHT_WU: u64 = 8_000_000;

const USAGE: &str = "\
g10_btq_probe — sonda del router G10 sobre BTQ Core v0.6.0-testnet (nodo local)

Uso:
  g10_btq_probe [--rpc-url <url>] [--user <user>] [--pass <pass>]
                [--blocks <n>] [--tx <txid>] [--json <ruta>]

Opciones:
  --rpc-url <url>   JSON-RPC del nodo btqd local (defecto http://127.0.0.1:18332)
  --user <user>     usuario RPC (defecto: env BTQ_RPC_USER)
  --pass <pass>     password RPC (defecto: env BTQ_RPC_PASS)
  --blocks <n>      bloques recientes a muestrear (defecto: 200)
  --tx <txid>       tx real a inspeccionar (p.ej. un spend P2MR)
  --json <ruta>     escribe el informe JSON
  --help            muestra esta ayuda
";

struct Args {
    rpc_url: String,
    user: String,
    pass: String,
    blocks: u64,
    tx: Option<String>,
    json_path: Option<String>,
}

fn parse_args() -> Result<Option<Args>, String> {
    let mut args = Args {
        rpc_url: "http://127.0.0.1:18332".to_string(),
        user: std::env::var("BTQ_RPC_USER").unwrap_or_default(),
        pass: std::env::var("BTQ_RPC_PASS").unwrap_or_default(),
        blocks: 200,
        tx: None,
        json_path: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(None);
            }
            "--rpc-url" => args.rpc_url = it.next().ok_or("falta valor para --rpc-url")?,
            "--user" => args.user = it.next().ok_or("falta valor para --user")?,
            "--pass" => args.pass = it.next().ok_or("falta valor para --pass")?,
            "--blocks" => {
                args.blocks = it
                    .next()
                    .ok_or("falta valor para --blocks")?
                    .parse()
                    .map_err(|e| format!("--blocks: {e}"))?
            }
            "--tx" => args.tx = Some(it.next().ok_or("falta valor para --tx")?),
            "--json" => args.json_path = Some(it.next().ok_or("falta valor para --json")?),
            other => return Err(format!("argumento desconocido: {other}")),
        }
    }
    if args.blocks == 0 || args.blocks > 10_000 {
        return Err("--blocks debe estar en [1, 10000]".to_string());
    }
    if args.user.is_empty() || args.pass.is_empty() {
        return Err(
            "faltan credenciales RPC: use --user/--pass o BTQ_RPC_USER/BTQ_RPC_PASS".into(),
        );
    }
    Ok(Some(args))
}

fn rpc(
    client: &reqwest::blocking::Client,
    args: &Args,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let response = client
        .post(&args.rpc_url)
        .basic_auth(&args.user, Some(&args.pass))
        .json(&body)
        .send()
        .map_err(|e| format!("RPC {method}: {e}"))?;
    let value: Value = response
        .json()
        .map_err(|e| format!("RPC {method} JSON: {e}"))?;
    if !value["error"].is_null() {
        return Err(format!("RPC {method}: {}", value["error"]));
    }
    Ok(value["result"].clone())
}

fn vertices_from_txid(txid: &str) -> (usize, usize) {
    let mut hasher = Sha256::new();
    hasher.update(txid.as_bytes());
    let h = hasher.finalize();
    let src = usize::from(h[0] % 10);
    let mut dst = usize::from(h[1] % 10);
    if dst == src {
        dst = (dst + 1) % 10;
    }
    (src, dst)
}

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted[idx]
}

fn run() -> Result<u8, String> {
    let Some(args) = parse_args()? else {
        return Ok(0);
    };
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| format!("cliente HTTP: {e}"))?;

    let chain_info = rpc(&client, &args, "getblockchaininfo", json!([]))?;
    let net_info = rpc(&client, &args, "getnetworkinfo", json!([]))?;
    let tip = chain_info["blocks"]
        .as_u64()
        .ok_or("getblockchaininfo sin blocks")?;
    let from = tip.saturating_sub(args.blocks.saturating_sub(1));

    let mut blocks = Vec::new();
    let mut txids = Vec::new();
    for height in from..=tip {
        let hash = rpc(&client, &args, "getblockhash", json!([height]))?;
        let hash = hash.as_str().ok_or("getblockhash no string")?.to_string();
        let block = rpc(&client, &args, "getblock", json!([hash, 1]))?;
        let txs = block["tx"].as_array().cloned().unwrap_or_default();
        for tx in &txs {
            if let Some(id) = tx.as_str() {
                txids.push(id.to_string());
            }
        }
        blocks.push((height, block));
    }

    let mut intervals = Vec::new();
    let mut tx_counts = Vec::new();
    let mut max_weight = 0_u64;
    let mut total_weight = 0_u64;
    let mut prev_time: Option<u64> = None;
    for (_, block) in &blocks {
        let time = block["time"].as_u64().unwrap_or(0);
        if let Some(prev) = prev_time {
            if time >= prev {
                intervals.push((time - prev) as f64);
            }
        }
        prev_time = Some(time);
        tx_counts.push(block["tx"].as_array().map_or(0, Vec::len));
        let weight = block["weight"].as_u64().unwrap_or(0);
        max_weight = max_weight.max(weight);
        total_weight += weight;
    }
    intervals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let interval_mean = if intervals.is_empty() {
        0.0
    } else {
        intervals.iter().sum::<f64>() / intervals.len() as f64
    };
    let interval_p99 = percentile(&intervals, 0.99);
    let interval_p95 = percentile(&intervals, 0.95);

    // Router G10 sobre los txid reales observados en la ventana.
    let state = SpectralState::uniform();
    let th = Thresholds::default();
    let mut fast = 0_usize;
    let mut batch = 0_usize;
    let mut async_count = 0_usize;
    for txid in &txids {
        let (src, dst) = vertices_from_txid(txid);
        match route(&Tx::new(src, dst, 0), &state, Chain::Bitcoin, &th) {
            PqcRoute::FastPath => fast += 1,
            PqcRoute::AggregateBatch => batch += 1,
            PqcRoute::AggregateAsync => async_count += 1,
        }
    }
    let ratio = batch as f64 / fast.max(1) as f64;

    let tx_report = match &args.tx {
        Some(txid) => {
            let tx = rpc(&client, &args, "getrawtransaction", json!([txid, true]))?;
            let witness: Vec<usize> = tx["vin"]
                .as_array()
                .and_then(|v| v.first())
                .and_then(|vin| vin["txinwitness"].as_array())
                .map(|w| {
                    w.iter()
                        .map(|item| item.as_str().map_or(0, |s| s.len() / 2))
                        .collect()
                })
                .unwrap_or_default();
            let outputs: Vec<Value> = tx["vout"]
                .as_array()
                .map(|outs| {
                    outs.iter()
                        .enumerate()
                        .map(|(i, o)| {
                            json!({
                                "vout": i,
                                "value_sat": (o["value"].as_f64().unwrap_or(0.0) * 1e8).round() as u64,
                                "type": o["scriptPubKey"]["type"],
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            json!({
                "txid": txid,
                "blockhash": tx["blockhash"],
                "confirmations": tx["confirmations"],
                "size": tx["size"],
                "vsize": tx["vsize"],
                "weight": tx["weight"],
                "witness_items": witness.len(),
                "witness_hex_bytes": witness,
                "prev_txid": tx["vin"][0]["txid"],
                "prev_vout": tx["vin"][0]["vout"],
                "outputs": outputs,
            })
        }
        None => Value::Null,
    };

    let report = json!({
        "generator": "g10_btq_probe",
        "node": {
            "subversion": net_info["subversion"],
            "version": net_info["version"],
            "connections": net_info["connections"],
            "chain": chain_info["chain"],
            "blocks": chain_info["blocks"],
            "headers": chain_info["headers"],
            "bestblockhash": chain_info["bestblockhash"],
            "difficulty": chain_info["difficulty"],
            "size_on_disk": chain_info["size_on_disk"],
            "initialblockdownload": chain_info["initialblockdownload"],
        },
        "blocks_sample": {
            "count": blocks.len(),
            "from_height": from,
            "to_height": tip,
            "interval_secs": {
                "mean": interval_mean,
                "p95": interval_p95,
                "p99": interval_p99,
                "max": intervals.last().copied().unwrap_or(0.0),
            },
            "tx_count": {
                "total": tx_counts.iter().sum::<usize>(),
                "max_per_block": tx_counts.iter().copied().max().unwrap_or(0),
            },
            "max_block_weight_wu": max_weight,
            "avg_block_weight_wu": total_weight as f64 / blocks.len().max(1) as f64,
            "documented_block_weight_limit_wu": BTQ_MAX_BLOCK_WEIGHT_WU,
            "max_utilization_pct": max_weight as f64 / BTQ_MAX_BLOCK_WEIGHT_WU as f64 * 100.0,
        },
        "router_g10": {
            "chain": "bitcoin (BTQ testnet, UTXO)",
            "state": "uniform",
            "thresholds": {"r_thresh": th.r_thresh},
            "observed_txs": txids.len(),
            "fast_path": fast,
            "aggregate_batch": batch,
            "aggregate_async": async_count,
            "aggregate_to_fast_ratio": ratio,
        },
        "p2mr_tx": tx_report,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&report).unwrap_or_default()
    );
    if let Some(path) = &args.json_path {
        std::fs::write(
            path,
            serde_json::to_string_pretty(&report).unwrap_or_default(),
        )
        .map_err(|e| format!("escribiendo {path}: {e}"))?;
    }
    Ok(0)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

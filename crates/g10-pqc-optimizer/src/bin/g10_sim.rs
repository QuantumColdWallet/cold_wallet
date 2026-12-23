//! CLI de simulación G10: ejecuta las tres configuraciones de Fase 4 e
//! imprime la tabla de observables y falsadores. Exporta JSON opcional con
//! `--json <ruta>`.

use std::process::ExitCode;

use g10_pqc_optimizer::metrics::FalsifierRow;
use g10_pqc_optimizer::pqc::bitcoin::BtcScheme;
use g10_pqc_optimizer::sim::{self, SimConfig, SimulationReport};

const USAGE: &str = "\
g10_sim — simulador G10 / agregación PQC (Bitcoin, Ethereum, Solana)

Uso:
  g10_sim [opciones]

Opciones:
  --seed <u64>              semilla determinista (defecto: 0x6731305051433236)
  --n <usize>               número de transacciones simuladas (defecto: 10000)
  --utilization <f64>       utilización nominal por cadena (defecto: 0.90)
  --alpha <f64>             factor de relajación del bucle (defecto: φ⁻¹)
  --btc-scheme <esquema>    p521 | shrincs-stateful | shrincs-stateless
  --eth-batch <u32>         tamaño de lote SNARK (defecto: 64)
  --btc-batch <u32>         tamaño de lote de UTXOs (defecto: 8)
  --r-sol <f64>             umbral R_SOL de Solana (defecto: 0.36)
  --r-thresh <f64>          umbral R_THRESH de BTC/ETH (defecto: 0.38)
  --aging-slots <f64>       escala de envejecimiento del scheduler (defecto: 1.0)
  --sol-vectorized          SIMD-0714 activo en Solana
  --json <ruta>             escribe el informe completo en JSON
  --help                    muestra esta ayuda
";

fn parse_u64(value: Option<String>, flag: &str) -> Result<u64, String> {
    let raw = value.ok_or_else(|| format!("falta valor para {flag}"))?;
    if let Some(hex) = raw.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).map_err(|e| format!("{flag}: {e}"))
    } else {
        raw.parse::<u64>().map_err(|e| format!("{flag}: {e}"))
    }
}

fn parse_f64(value: Option<String>, flag: &str) -> Result<f64, String> {
    let raw = value.ok_or_else(|| format!("falta valor para {flag}"))?;
    raw.parse::<f64>()
        .map_err(|e| format!("{flag}: {e}"))
        .and_then(|v| {
            if v.is_finite() {
                Ok(v)
            } else {
                Err(format!("{flag}: valor no finito"))
            }
        })
}

fn parse_config() -> Result<Option<(SimConfig, Option<String>)>, String> {
    let mut cfg = SimConfig::default();
    let mut json_path: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(None);
            }
            "--seed" => cfg.seed = parse_u64(args.next(), "--seed")?,
            "--n" => {
                let n = parse_u64(args.next(), "--n")? as usize;
                if n == 0 {
                    return Err("--n debe ser > 0".to_string());
                }
                cfg.n_txs = n;
            }
            "--utilization" => {
                let u = parse_f64(args.next(), "--utilization")?;
                if !(0.05..1.0).contains(&u) {
                    return Err("--utilization debe estar en [0.05, 1.0)".to_string());
                }
                cfg.utilization = u;
            }
            "--alpha" => {
                let a = parse_f64(args.next(), "--alpha")?;
                if !(a > 0.0 && a < 2.0) {
                    return Err("--alpha debe estar en (0, 2)".to_string());
                }
                cfg.alpha = a;
            }
            "--btc-scheme" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "falta valor para --btc-scheme".to_string())?;
                cfg.btc_scheme = match raw.as_str() {
                    "p521" => BtcScheme::P521,
                    "shrincs-stateful" => BtcScheme::ShrincsStateful,
                    "shrincs-stateless" => BtcScheme::ShrincsStateless,
                    other => return Err(format!("esquema BTC desconocido: {other}")),
                };
            }
            "--eth-batch" => {
                cfg.eth_batch_size = parse_u64(args.next(), "--eth-batch")? as u32;
                if cfg.eth_batch_size == 0 {
                    return Err("--eth-batch debe ser > 0".to_string());
                }
            }
            "--btc-batch" => {
                cfg.btc_batch_size = parse_u64(args.next(), "--btc-batch")? as u32;
                if cfg.btc_batch_size < 2 {
                    return Err("--btc-batch debe ser >= 2".to_string());
                }
            }
            "--r-sol" => {
                let r = parse_f64(args.next(), "--r-sol")?;
                if r <= 0.0 {
                    return Err("--r-sol debe ser > 0".to_string());
                }
                cfg.thresholds.r_sol = r;
            }
            "--r-thresh" => {
                let r = parse_f64(args.next(), "--r-thresh")?;
                if r <= 0.0 {
                    return Err("--r-thresh debe ser > 0".to_string());
                }
                cfg.thresholds.r_thresh = r;
            }
            "--aging-slots" => {
                let a = parse_f64(args.next(), "--aging-slots")?;
                if a <= 0.0 {
                    return Err("--aging-slots debe ser > 0".to_string());
                }
                cfg.scheduler_aging_slots = a;
            }
            "--sol-vectorized" => cfg.sol_vectorized = true,
            "--json" => {
                json_path = Some(
                    args.next()
                        .ok_or_else(|| "falta ruta para --json".to_string())?,
                );
            }
            other => return Err(format!("argumento desconocido: {other}")),
        }
    }
    Ok(Some((cfg, json_path)))
}

fn print_report(report: &SimulationReport) {
    println!("G10 / agregación PQC — simulación determinista");
    println!(
        "semilla=0x{:016x}  n_txs={}  utilización={:.2}  alpha={:.6}  R_SOL={:.3}  R_THRESH={:.3}",
        report.seed,
        report.n_txs,
        report.utilization,
        report.alpha,
        report.thresholds.r_sol,
        report.thresholds.r_thresh
    );
    println!();
    println!(
        "G10 uniforme: λ2={:.6}  R_arista medio={:.4} [min {:.4}, max {:.4}]",
        report.uniform.lambda2,
        report.uniform.mean_edge_resistance,
        report.uniform.min_edge_resistance,
        report.uniform.max_edge_resistance
    );
    print!("R(v, Malkut):");
    for (v, r) in report.uniform.resistance_to_malkut.iter().enumerate() {
        print!(" v{v}={r:.3}");
    }
    println!();
    println!();

    for cr in &report.chains {
        println!(
            "── {} (unidades: {}) — ratio Aggregate/FastPath = {:.3}",
            cr.chain, cr.unit, cr.aggregate_to_fastpath_ratio
        );
        println!(
            "  {:<20} {:>10} {:>10} {:>10} {:>8} {:>12} {:>8}",
            "configuración", "p50 (s)", "p99 (s)", "media (s)", "ticks", "ud/tx", "λ2 min"
        );
        for (label, res) in [
            ("(a) sin G10", &cr.baseline),
            ("(b) G10 scheduling", &cr.scheduling),
            ("(c) G10 + agregación", &cr.aggregation),
        ] {
            println!(
                "  {:<20} {:>10.2} {:>10.2} {:>10.2} {:>8} {:>12.1} {:>8.3}",
                label,
                res.latency.p50_s,
                res.latency.p99_s,
                res.latency.mean_s,
                res.control_ticks,
                res.work_units_per_tx,
                res.spectral_gap_min
            );
        }
        println!(
            "  Δp99 scheduling: {:+.2} %   Δp99 agregación: {:+.2} %   (horizonte {:.1} s)",
            cr.scheduling_p99_delta_pct, cr.aggregation_p99_delta_pct, cr.aggregation.horizon_s
        );
        println!(
            "  rutas (c): FastPath={}  AggregateBatch={}  AggregateAsync={}",
            cr.aggregation.fastpath_txs,
            cr.aggregation.aggregate_batch_txs,
            cr.aggregation.aggregate_async_txs
        );
        println!();
    }

    println!("── Coste amortizado por firma/UTXO");
    println!(
        "  {:<8} {:<42} {:>14} {:>14} {:>9} {:>7}",
        "cadena", "esquema", "FastPath", "Agregado", "reducc.%", "estado"
    );
    for row in &report.cost_rows {
        println!(
            "  {:<8} {:<42} {:>14.1} {:>14.1} {:>9.2} {:>7}",
            row.chain,
            row.scheme,
            row.fastpath_cost_per_sig,
            row.aggregate_cost_per_sig,
            row.reduction_pct,
            if row.passed { "PASA" } else { "FALLA" }
        );
    }
    println!();

    println!("── Crecimiento del ledger (bytes por tx/firma)");
    println!(
        "  {:<8} {:<42} {:>14} {:>14} {:>9} {:>7}",
        "cadena", "esquema", "FastPath", "Agregado", "reducc.%", "estado"
    );
    for row in &report.ledger_rows {
        println!(
            "  {:<8} {:<42} {:>14.1} {:>14.1} {:>9.2} {:>7}",
            row.chain,
            row.scheme,
            row.fastpath_bytes_per_tx,
            row.aggregate_bytes_per_tx,
            row.reduction_pct,
            if row.passed { "PASA" } else { "FALLA" }
        );
    }
    println!();

    println!("── Matriz de falsadores");
    print_falsifiers(&report.falsifiers);
    println!();

    println!(
        "λ2 simulación: {} muestras, min {:.4}, media {:.4}, max {:.4}, bajo suelo {}",
        report.simulation_gap.samples,
        report.simulation_gap.min,
        report.simulation_gap.mean,
        report.simulation_gap.max,
        report.simulation_gap.below_floor
    );
    println!(
        "λ2 1 hora (360 ticks): min {:.4}, media {:.4}, max {:.4}, bajo suelo {}",
        report.long_horizon_gap.min,
        report.long_horizon_gap.mean,
        report.long_horizon_gap.max,
        report.long_horizon_gap.below_floor
    );
    println!(
        "Lemur+: {} B, agregación {:.2} s, verificación {:.2} s ({} firmantes); Solana slot {:.1} ms → {:.2} slots (cabe en slot: {})",
        report.lemur_plus.aggregate_bytes,
        report.lemur_plus.aggregate_secs,
        report.lemur_plus.verify_secs,
        report.lemur_plus.measured_signers,
        report.sol_async.slot_secs * 1000.0,
        report.sol_async.slots_spanned,
        report.sol_async.fits_in_slot
    );
}

fn print_falsifiers(rows: &[FalsifierRow]) {
    for row in rows {
        println!(
            "  [{}] {:<44} {:<34} obs: {}",
            if row.passed { "PASA " } else { "FALLA" },
            row.id,
            format!("umbral {}", row.threshold),
            row.observed
        );
    }
}

fn run() -> Result<(), String> {
    let Some((cfg, json_path)) = parse_config()? else {
        return Ok(());
    };
    let report = sim::run(&cfg);
    print_report(&report);
    if let Some(path) = json_path {
        let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        std::fs::write(&path, json).map_err(|e| format!("no se pudo escribir {path}: {e}"))?;
        println!();
        println!("JSON escrito en {path}");
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            eprintln!();
            eprintln!("{USAGE}");
            ExitCode::FAILURE
        }
    }
}

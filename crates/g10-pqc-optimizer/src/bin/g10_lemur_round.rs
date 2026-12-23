//! `g10_lemur_round` — ejecuta (modela) la ronda de agregación Lemur+ de la
//! Fase 3 sobre el árbol generador de G10: 2^13 = 8 192 firmantes por defecto.
//!
//! Entregable: backend de Aggregate con tamaño agregado ≤ 56 KB y tiempo de
//! agregación ≤ 7,75 s (parámetros publicados en IACR ePrint 2026/2054), sin
//! añadir aristas a G10 (árbol generador de 9 aristas dentro de las 24).

use std::process::ExitCode;

use g10_pqc_optimizer::lemur::{
    aggregate_round, distribute_signers, multi_hop_round, AGGREGATE_SIZE_LIMIT_BYTES,
    AGGREGATE_TIME_LIMIT_SECS, LEMUR_BACKEND_NAME, REFERENCE_SIGNERS,
};
use g10_pqc_optimizer::pqc::LemurPlusParams;
use serde_json::json;

const USAGE: &str = "\
g10_lemur_round — ronda Lemur+ (modelo ePrint 2026/2054) sobre el árbol de G10

Uso:
  g10_lemur_round [--n <firmantes>] [--root <0-9>] [--json <ruta>]

Opciones:
  --n <u32>       firmantes de la ronda (defecto: 8192 = 2^13)
  --root <0-9>    raíz del árbol generador (defecto: 9, Malkut)
  --json <ruta>   escribe el informe JSON
  --help          muestra esta ayuda
";

struct Args {
    n: u32,
    root: usize,
    json_path: Option<String>,
}

fn parse_args() -> Result<Option<Args>, String> {
    let mut args = Args {
        n: REFERENCE_SIGNERS,
        root: 9,
        json_path: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(None);
            }
            "--n" => {
                args.n = it
                    .next()
                    .ok_or("falta valor para --n")?
                    .parse::<u32>()
                    .map_err(|e| format!("--n: {e}"))?;
                if !(2..=1_000_000).contains(&args.n) {
                    return Err("--n debe estar en [2, 1_000_000]".to_string());
                }
            }
            "--root" => {
                args.root = it
                    .next()
                    .ok_or("falta valor para --root")?
                    .parse::<usize>()
                    .map_err(|e| format!("--root: {e}"))?;
                if args.root >= 10 {
                    return Err("--root debe estar en [0, 9]".to_string());
                }
            }
            "--json" => args.json_path = Some(it.next().ok_or("falta ruta para --json")?),
            other => return Err(format!("argumento desconocido: {other}")),
        }
    }
    Ok(Some(args))
}

fn run() -> Result<u8, String> {
    let Some(args) = parse_args()? else {
        return Ok(0);
    };
    let params = LemurPlusParams::default();
    let round = aggregate_round(args.n, &params);
    let split = distribute_signers(args.n);
    let multi = multi_hop_round(split, &params, args.root);
    let ok = round.size_ok
        && round.time_ok
        && multi.size_ok
        && multi.time_ok
        && multi.tree.uses_only_g10_edges;
    println!("Lemur+ ({LEMUR_BACKEND_NAME}) — ronda de agregación sobre árbol generador de G10");
    println!("  firmantes:            {}", round.signers);
    println!(
        "  firma agregada:       {} B (límite {} B = 56 KiB) -> {}",
        round.aggregate_bytes,
        AGGREGATE_SIZE_LIMIT_BYTES,
        if round.size_ok { "PASA" } else { "FALLA" }
    );
    println!(
        "  tiempo agregación:    {:.3} s (límite {:.2} s) -> {}",
        round.aggregation_secs,
        AGGREGATE_TIME_LIMIT_SECS,
        if round.time_ok { "PASA" } else { "FALLA" }
    );
    println!("  tiempo verificación:  {:.3} s", round.verification_secs);
    println!(
        "  árbol generador:      {} aristas, altura {}, solo aristas de G10: {}",
        multi.tree.edges.len(),
        multi.tree.height(),
        multi.tree.uses_only_g10_edges
    );
    println!(
        "  multi-hop:            {} vértices activos, {} niveles con firmantes, {} B",
        multi.active_vertices, multi.multi_hop_rounds, multi.aggregate_bytes
    );
    println!(
        "  modelo paramétrico:   {} (ePrint 2026/2054)",
        round.parametric
    );
    println!(
        "  resultado:            {}",
        if ok { "PASA" } else { "FALLA" }
    );
    if let Some(path) = &args.json_path {
        let report = json!({
            "generator": "g10_lemur_round",
            "backend": LEMUR_BACKEND_NAME,
            "lemur_plus": params,
            "round": round,
            "multi_hop": multi,
            "ok": ok,
        });
        std::fs::write(
            path,
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?,
        )
        .map_err(|e| format!("no se pudo escribir {path}: {e}"))?;
        println!();
        println!("Informe JSON escrito en {path}");
    }
    Ok(if ok { 0 } else { 1 })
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

//! `g10_tetra_bench` — benchmark tetraédrico (Fase 4): ML-DSA-87 estándar vs
//! ML-DSA-87 con embedding del grupo tetraédrico `T` en `Z^4`.
//!
//! Genera `N` claves y firmas ML-DSA-87 reales por variante (por defecto
//! N = 2^13 = 8 192), mide tiempos de keygen/firma/verificación y compara la
//! ronda Lemur+ modelada (mismos parámetros publicados). Falsador: `T` debe
//! reducir ≥10 % el tamaño agregado y reducir el tiempo de agregación.

use std::process::ExitCode;

use g10_pqc_optimizer::tetra::{run_benchmark, TETRA_MIN_REDUCTION_PCT};
use serde_json::json;

const MASTER_SEED: [u8; 32] = [
    0x67, 0x31, 0x30, 0x54, 0x45, 0x54, 0x52, 0x41, 0x2d, 0x42, 0x45, 0x4e, 0x43, 0x48, 0x2d, 0x32,
    0x36, 0x31, 0x32, 0x32, 0x33, 0x2d, 0x53, 0x45, 0x45, 0x44, 0x2d, 0x30, 0x31, 0x00, 0x00, 0x01,
];

const USAGE: &str = "\
g10_tetra_bench — ML-DSA-87 con y sin embedding tetraédrico T (Z^4)

Uso:
  g10_tetra_bench [--n <firmantes>] [--json <ruta>]

Opciones:
  --n <u32>       firmantes por variante (defecto: 8192 = 2^13)
  --json <ruta>   escribe el informe JSON
  --help          muestra esta ayuda
";

struct Args {
    n: u32,
    json_path: Option<String>,
}

fn parse_args() -> Result<Option<Args>, String> {
    let mut args = Args {
        n: 8_192,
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
                if !(2..=100_000).contains(&args.n) {
                    return Err("--n debe estar en [2, 100000]".to_string());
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
    let report = run_benchmark(args.n, &MASTER_SEED);
    println!(
        "Benchmark tetraédrico ML-DSA-87 (T ≅ A4 en Z^4) — N = {}",
        report.n
    );
    println!("  firma agregada Lemur+: modelo paramétrico ePrint 2026/2054 (no se reimplementa)");
    for v in &report.variants {
        println!();
        println!("── variante {}", v.name);
        println!(
            "   pk {} B / firma {} B (exactos: {}) | verificadas {}/{}",
            v.pubkey_bytes_per_key, v.signature_bytes_per_sig, v.sizes_exact, v.verified, v.signers
        );
        println!(
            "   keygen {:.3} ms/clave | firma {:.3} ms/firma | verificación {:.3} ms/firma",
            v.keygen_ms_per_key, v.sign_ms_per_sig, v.verify_ms_per_sig
        );
        println!(
            "   Lemur+: {} B, agregación {:.3} s, verificación {:.3} s (tamaño OK: {}, tiempo OK: {})",
            v.lemur_aggregate_bytes,
            v.lemur_aggregation_secs,
            v.lemur_verify_secs,
            v.lemur.size_ok,
            v.lemur.time_ok
        );
    }
    println!();
    println!(
        "Reducción con T: tamaño agregado {:.2} % | tiempo agregación {:.2} % | delta firma {:+.2} %",
        report.aggregate_size_reduction_pct,
        report.aggregation_time_reduction_pct,
        report.sign_time_delta_pct
    );
    println!(
        "Falsador (T debe reducir ≥{:.0} % tamaño Y tiempo): {}",
        TETRA_MIN_REDUCTION_PCT,
        if report.tetra_improves_aggregation {
            "NO falsado"
        } else {
            "FALSADO — T no aporta a agregación"
        }
    );
    println!("Veredicto: {}", report.verdict);
    if let Some(path) = &args.json_path {
        let payload = json!({
            "generator": "g10_tetra_bench",
            "report": report,
        });
        std::fs::write(
            path,
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?,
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

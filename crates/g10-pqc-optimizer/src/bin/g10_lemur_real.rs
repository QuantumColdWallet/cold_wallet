//! `g10_lemur_real` — ronda real de Lemur (lemur-rs, perfil D256_K4) con
//! N = 2^13 firmantes: mide tamaño agregado real y tiempos reales de
//! agregación/verificación, y los compara con el modelo paramétrico de Lemur+
//! (57 344 B / 7,75 s).
//!
//! Aviso de tiempo: el keygen de Lemur es O(2^τ) con τ=20 (~10^6 hojas HVC) y
//! tarda varios minutos por firmante único en 2 núcleos; por defecto se
//! generan 2 claves reales y se replican a 8192 (como el bench oficial).

use std::process::ExitCode;

use g10_pqc_optimizer::lemur_real::{run_real_round, RealRoundConfig};
use serde_json::json;

const USAGE: &str = "\
g10_lemur_real — ronda REAL de Lemur (lemur-rs, D256_K4) con N firmantes

Uso:
  g10_lemur_real [--n <firmantes>] [--unique <claves>] [--msg <texto>] [--json <ruta>]

Opciones:
  --n <usize>         firmantes de la ronda (defecto: 8192 = 2^13)
  --unique <usize>    claves reales generadas y replicadas (defecto: 2)
  --msg <texto>       mensaje firmado (defecto: \"G10 Lemur real round\")
  --json <ruta>       escribe el informe JSON
  --help              muestra esta ayuda

Nota: el keygen de Lemur es O(2^tau) (tau=20) y tarda varios minutos por
clave en 2 núcleos. Use --n 64 --unique 1 para una prueba rápida de humo.
";

struct Args {
    cfg: RealRoundConfig,
    json_path: Option<String>,
}

fn parse_args() -> Result<Option<Args>, String> {
    let mut cfg = RealRoundConfig::default();
    let mut json_path = None;
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(None);
            }
            "--n" => {
                cfg.signers = it
                    .next()
                    .ok_or("falta valor para --n")?
                    .parse::<usize>()
                    .map_err(|e| format!("--n: {e}"))?;
            }
            "--unique" => {
                cfg.unique_signers = it
                    .next()
                    .ok_or("falta valor para --unique")?
                    .parse::<usize>()
                    .map_err(|e| format!("--unique: {e}"))?;
            }
            "--msg" => cfg.message = it.next().ok_or("falta valor para --msg")?,
            "--json" => json_path = Some(it.next().ok_or("falta ruta para --json")?),
            other => return Err(format!("argumento desconocido: {other}")),
        }
    }
    if cfg.signers > 8_192 {
        return Err(
            "para N > 8192 el perfil D256_K4 queda fuera de su celda (ver README de lemur-rs)"
                .to_string(),
        );
    }
    Ok(Some(Args { cfg, json_path }))
}

fn run() -> Result<u8, String> {
    let Some(args) = parse_args()? else {
        return Ok(0);
    };
    let mut progress = |line: &str| {
        eprintln!("[lemur-real] {line}");
    };
    let report = run_real_round(&args.cfg, &mut progress)?;
    println!(
        "Lemur real (lemur-rs, perfil {}) — N = {}",
        report.profile, report.signers
    );
    println!("  implementación:        {}", report.implementation);
    println!(
        "  firmantes:             {} ({} claves reales replicadas)",
        report.signers, report.unique_signers
    );
    println!(
        "  pk:                    {} B | firma individual: {} B",
        report.pk_bytes, report.individual_sig_bytes
    );
    println!(
        "  keygen (s):            {:?}",
        report
            .keygen_secs
            .iter()
            .map(|v| (v * 100.0).round() / 100.0)
            .collect::<Vec<_>>()
    );
    println!(
        "  firma con estado (s):  {:?}",
        report
            .stateful_sign_secs
            .iter()
            .map(|v| (v * 100.0).round() / 100.0)
            .collect::<Vec<_>>()
    );
    println!(
        "  agregación REAL:       {:.3} s (attempt {})",
        report.aggregation_secs, report.attempt
    );
    println!(
        "  tamaño agregado REAL:  {} B (predicción codec: {} B)",
        report.aggregate_bytes, report.predicted_aggregate_bytes
    );
    println!(
        "  avrfy REAL:            {:.3} s (verificado: {}, roundtrip: {}, equivalencia N=16 con lemur_aggregate: {})",
        report.avrfy_secs, report.verified, report.encoding_roundtrip, report.equivalence_n16_ok
    );
    println!(
        "  modelo Lemur+ (param.): {} B / {:.2} s -> desviación {:+.2} % tamaño, {:+.2} % tiempo",
        report.lemur_plus_model_bytes,
        report.lemur_plus_model_secs,
        report.size_deviation_pct,
        report.time_deviation_pct
    );
    println!(
        "  falsador F3 (<= {} B y <= {:.2} s): tamaño {} / tiempo {}",
        report.lemur_plus_model_bytes,
        report.lemur_plus_model_secs,
        if report.size_ok_model_threshold {
            "OK"
        } else {
            "FALLA"
        },
        if report.time_ok_model_threshold {
            "OK"
        } else {
            "FALLA"
        }
    );
    println!("  veredicto: {}", report.verdict);
    if let Some(path) = &args.json_path {
        let payload = json!({
            "generator": "g10_lemur_real",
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

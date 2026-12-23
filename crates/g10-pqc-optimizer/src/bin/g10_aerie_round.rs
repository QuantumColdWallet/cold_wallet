//! `g10_aerie_round` — ronda REAL de agregación ML-DSA-87 para G10 usando
//! Dovetail (a16z/LayerZero Labs, ePrint 2026/3543, vendorizado).
//!
//! Genera N claves y firmas ML-DSA-87 reales (cold wallet, FIPS 204, modo
//! puro con contexto vacío), prueba el lote completo con Dovetail, verifica
//! la prueba y mide tamaño y tiempos. Sustituye el modelo paramétrico de
//! Lemur+ que F3 falsó (213 108 B / 167,85 s con Lemur real a N=8192).

use std::process::ExitCode;

use g10_pqc_optimizer::aerie::{run_aerie_round, AerieRoundConfig, ALLOWED_RECORDS};
use serde_json::json;

const USAGE: &str = "\
g10_aerie_round — agregación REAL ML-DSA-87 con Dovetail (backend de G10)

Uso:
  g10_aerie_round [--n <firmantes>] [--threads <hilos>] [--json <ruta>]

Opciones:
  --n <usize>       firmantes del lote (potencia de dos 256..65536; defecto 8192)
  --threads <usize> hilos rayon para generar y probar (defecto: CPUs disponibles)
  --json <ruta>     escribe el informe JSON
  --help            muestra esta ayuda

Notas:
  - Dovetail solo admite lotes de 256 a 65536 (potencias de dos).
  - Cada registro usa una clave ML-DSA-87 distinta derivada de forma
    determinista y una firma real del cold wallet; se reintenta la clave si
    el muestreo excede los límites acotados de Dovetail.
  - El estado de Dovetail es release de investigación sin auditar
    (DOVETAIL-PROOF-V1, production_admitted: false).
";

struct Args {
    cfg: AerieRoundConfig,
    json_path: Option<String>,
}

fn parse_args() -> Result<Option<Args>, String> {
    let mut cfg = AerieRoundConfig::default();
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
            "--threads" => {
                cfg.threads = it
                    .next()
                    .ok_or("falta valor para --threads")?
                    .parse::<usize>()
                    .map_err(|e| format!("--threads: {e}"))?;
            }
            "--json" => {
                json_path = Some(it.next().ok_or("falta valor para --json")?.to_string());
            }
            other => return Err(format!("flag desconocida: {other}")),
        }
    }
    if !ALLOWED_RECORDS.contains(&cfg.signers) {
        return Err(format!(
            "--n debe ser una de {:?}; recibido {}",
            ALLOWED_RECORDS, cfg.signers
        ));
    }
    if cfg.threads == 0 {
        return Err("--threads debe ser >= 1".to_string());
    }
    Ok(Some(Args { cfg, json_path }))
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(Some(args)) => args,
        Ok(None) => return ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    // Dovetail exige stacks de al menos 8 MiB por worker rayon.
    if let Err(error) = rayon::ThreadPoolBuilder::new()
        .num_threads(args.cfg.threads)
        .stack_size(8 * 1024 * 1024)
        .build_global()
    {
        eprintln!("error configurando el pool rayon: {error}");
        return ExitCode::FAILURE;
    }

    let mut progress = |msg: &str| eprintln!("[aerie] {msg}");
    let report = match run_aerie_round(&args.cfg, &mut progress) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };

    println!(
        "Dovetail real (ML-DSA-87, perfil puro) — N = {} ({} hilos)",
        report.signers, report.threads
    );
    println!("  backend:              {}", report.implementation);
    println!(
        "  claves distintas:     {} (reemplazos por límites acotados: {})",
        report.distinct_keys, report.replacements
    );
    println!(
        "  generación+firma:     {:.3} s (claves del cold wallet + preparación acotada)",
        report.keygen_sign_secs
    );
    println!("  setup verificador:    {:.3} s", report.setup_secs);
    println!("  prueba REAL:          {:.3} s", report.prove_secs);
    println!(
        "  verificación REAL:    {:.3} s (verified: {})",
        report.verify_secs, report.verified
    );
    println!(
        "  tamaño agregado REAL: {} B ({:.2} B/firma; crudo {} B; compresión {:.1}x)",
        report.proof_bytes,
        report.bytes_per_signature,
        report.raw_signature_bytes,
        report.compression_ratio
    );
    println!(
        "  paper (N=8192, 18 núcleos): {} B / {:.3} s",
        report.paper_n8192_proof_bytes, report.paper_n8192_prove_secs
    );
    println!(
        "  umbrales del plan:    <= {} B -> {} | <= {:.2} s -> {}",
        report.plan_threshold_bytes,
        if report.size_ok { "PASA" } else { "FALLA" },
        report.plan_threshold_secs,
        if report.time_ok { "PASA" } else { "FALLA" }
    );
    println!("  veredicto: {}", report.verdict);

    if let Some(path) = &args.json_path {
        let payload = json!({
            "generator": "g10_aerie_round",
            "report": report,
        });
        match std::fs::write(
            path,
            serde_json::to_string_pretty(&payload).unwrap_or_default(),
        ) {
            Ok(()) => println!("Informe JSON escrito en {path}"),
            Err(error) => {
                eprintln!("error escribiendo {path}: {error}");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}

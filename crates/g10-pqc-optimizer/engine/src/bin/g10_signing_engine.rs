//! `g10_signing_engine` — prioridad 3: una semilla BIP-39 → BTC/ETH/SOL;
//! derivación HD con qp-rusty-crystals-hdwallet y firma individual con
//! fast-ml-dsa sobre la clave expandida FIPS 204 derivada; verificación
//! independiente con ml-dsa 0.1.3 y fips204 0.5.2.
//!
//! Uso: g10_signing_engine [--mnemonic <frase>] [--json <ruta>]

use g10_signing_engine::{run_engine, TEST_MNEMONIC};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut mnemonic = TEST_MNEMONIC.to_string();
    let mut json_path: Option<String> = None;
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--mnemonic" => match it.next() {
                Some(v) => mnemonic = v,
                None => {
                    eprintln!("falta valor para --mnemonic");
                    return ExitCode::from(2);
                }
            },
            "--json" => match it.next() {
                Some(v) => json_path = Some(v),
                None => {
                    eprintln!("falta valor para --json");
                    return ExitCode::from(2);
                }
            },
            "-h" | "--help" => {
                println!("Uso: g10_signing_engine [--mnemonic <frase>] [--json <ruta>]");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("argumento desconocido: {other}");
                return ExitCode::from(2);
            }
        }
    }
    let report = match run_engine(&mnemonic) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    println!(
        "{} — {} + {}",
        report.engine, report.hd_backend, report.sign_backend
    );
    for c in &report.chains {
        println!(
            "  {:<3} {:<22} pk={} B sig={} B pk_qp==fast={} derive={:.1} ms import={:.2} ms sign_warm={:.1} us (p95 {:.1}) verify_ml-dsa={} verify_fips204={} determinista={}",
            c.chain,
            c.path,
            c.pk_len,
            c.sig_len,
            c.qp_pk_matches_fast,
            c.derive_ms,
            c.import_ms,
            c.sign_warm_mean_us,
            c.sign_warm_p95_us,
            c.verify_ml_dsa_0_1_3,
            c.verify_fips204_0_5_2,
            c.deterministic
        );
        println!("      pk_prefix={} sha256={}", c.pk_prefix_hex, c.pk_sha256);
    }
    println!("all_ok={}", report.all_ok);
    let json = serde_json::to_string_pretty(&report).expect("json");
    if let Some(path) = json_path {
        if let Err(e) = std::fs::write(&path, &json) {
            eprintln!("no se pudo escribir {path}: {e}");
            return ExitCode::from(1);
        }
        println!("Informe JSON escrito en {path}");
    } else {
        println!("{json}");
    }
    if report.all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

//! `g10_hd_integration` — Fase 1 del plan 22-12-26: una semilla maestra BIP-39
//! deriva claves ML-DSA-87 para BTC, ETH y SOL de forma determinista y
//! verificable (verificador propio + RustCrypto ml-dsa 0.1.3 independiente).
//!
//! Uso:
//!   g10_hd_integration [--mnemonic <frase>] [--json <ruta>]
//! Por defecto usa el vector público de prueba de BIP-39.

use std::process::ExitCode;

use g10_hd_layer::{run_hd_round, TEST_MNEMONIC};

const USAGE: &str = "\
g10_hd_integration — derivación HD ML-DSA-87 (BIP-39/32/44) para BTC, ETH y SOL

Uso:
  g10_hd_integration [--mnemonic \"<12/24 palabras>\"] [--json <ruta>]

Opciones:
  --mnemonic <frase>  mnemónica BIP-39 (defecto: vector público de prueba)
  --json <ruta>       escribe el informe JSON
  --help              muestra esta ayuda
";

fn main() -> ExitCode {
    let mut mnemonic = TEST_MNEMONIC.to_string();
    let mut json_path: Option<String> = None;
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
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
            other => {
                eprintln!("argumento desconocido: {other}");
                return ExitCode::from(2);
            }
        }
    }
    let report = match run_hd_round(&mnemonic) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    println!(
        "{} — {} (una semilla BIP-39 -> BTC/ETH/SOL)",
        report.scheme, report.hd_backend
    );
    for c in &report.chains {
        println!(
            "  {:<3} {:<22} pk={} B  sig={} B  verify_qp={} verify_indep={} determinista={}  {:.1} ms",
            c.chain,
            c.path,
            c.pk_len,
            c.sig_len,
            c.verify_qp,
            c.verify_independent,
            c.deterministic,
            c.derive_ms
        );
        println!(
            "      pk_prefix={} pk_sha256={}",
            c.pk_prefix_hex, c.pk_sha256
        );
    }
    println!("all_ok={}", report.all_ok);
    let json = serde_json::to_string_pretty(&report).expect("serializar informe");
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

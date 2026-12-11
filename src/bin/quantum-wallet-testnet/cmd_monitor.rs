//! `qwallet-testnet monitor` — reporte de exposición PQ en vivo (Fase 3).
//!
//! Deriva las addresses de recepción del wallet para las redes indicadas,
//! las consulta contra RPCs públicos (solo lectura) y persiste el reporte
//! en `~/.qwallet/reports/YYYY-MM-DD.{json,txt}`. Pensado para cron cada 6 h.

use std::path::PathBuf;

use quantum_wallet::address;
use quantum_wallet::btq::{BtqDilithiumAddress, BtqNetwork};
use quantum_wallet::dilithium::BtqDilithiumKeyPair;
use quantum_wallet::generate_master_keys;
use quantum_wallet::monitoring::live::Reporter;
use quantum_wallet::network::Network;

use crate::helpers::load_seed_from_wallet;

pub fn run(
    wallet: PathBuf,
    networks: String,
    report_dir: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let seed = load_seed_from_wallet(&wallet)?;
    let mut rng = rand::thread_rng();
    let keys = generate_master_keys(&seed, &mut rng);

    let mut targets = Vec::new();
    for name in networks.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let network =
            Network::from_name(name).ok_or_else(|| format!("Unknown network: {}", name))?;
        let classical = keys.classical_for(&network, &mut rng)?;
        if network.is_btq() {
            let p2wpkh =
                address::btq::p2wpkh_address(&classical.private_key, network.is_testnet())?;
            targets.push((network, p2wpkh));
            let btq_net = if network.is_testnet() {
                BtqNetwork::Testnet
            } else {
                BtqNetwork::Mainnet
            };
            let kp44 = BtqDilithiumKeyPair::from_seed(&seed);
            let p2mr =
                BtqDilithiumAddress::from_dilithium_pubkey(&kp44.public_key_bytes(), btq_net)
                    .to_bech32m()?;
            targets.push((network, p2mr));
        } else {
            let addr = address::receive_address(
                &network,
                &classical.private_key,
                &keys.pq.public_key_bytes(),
            )?;
            targets.push((network, addr));
        }
    }
    if targets.is_empty() {
        return Err("no networks given (use --networks name1,name2,...)".into());
    }

    let dir = report_dir.unwrap_or_else(|| {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(".qwallet").join("reports")
    });

    println!(
        "🔍 Monitoreo PQ en vivo (solo lectura) — {} objetivo(s)",
        targets.len()
    );
    println!("   Reportes: {}", dir.display());
    println!();

    let reporter = Reporter::new(targets, dir.clone());
    let report = reporter.run_once()?;

    for e in &report.entries {
        println!("[{}] {} ({})", e.risk, e.address, e.network);
        if let Some(b) = e.balance {
            println!("   Balance (unidad mínima): {}", b);
        }
    }
    for err in &report.errors {
        eprintln!("   ⚠️ error de consulta: {}", err);
    }
    println!();
    println!(
        "Resumen: {} dirección(es) requieren migración PQ; {} con fondos.",
        report.addresses_requiring_migration, report.vulnerable_with_funds
    );
    println!("Reporte: {}/{}.json", dir.display(), report.date_utc);
    if report.vulnerable_with_funds > 0 {
        println!("⚠️ fondos en dirección PQ-vulnerable, migrar");
    }
    Ok(())
}

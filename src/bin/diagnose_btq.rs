//! Diagnóstico BTQ: deriva direcciones con la fórmula canónica (leaf 0xc2, compact_size).

use quantum_wallet::address::btq::p2wpkh_address;
use quantum_wallet::btq::{BtqDilithiumAddress, BtqNetwork};
use quantum_wallet::dilithium::{BtqDilithiumKeyPair, DilithiumKeyPair};
use quantum_wallet::generate_master_keys;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Uso: diagnose_btq <wallet_dir> [target_address]");
        std::process::exit(1);
    }
    let wallet = PathBuf::from(&args[1]);
    let target = args.get(2).map(|s| s.as_str());

    let seed_hex = std::fs::read_to_string(wallet.join("pq_seed.hex")).expect("read seed");
    let seed_bytes = hex::decode(seed_hex.trim()).expect("decode seed");
    let mut seed = [0u8; 48];
    seed.copy_from_slice(&seed_bytes[..48]);

    let mut rng = rand::thread_rng();
    let keys = generate_master_keys(&seed, &mut rng);
    let btq_net = BtqNetwork::Testnet;

    println!("=== Direcciones canónicas (leaf 0xc2, compact_size) ===\n");

    let p2wpkh = p2wpkh_address(&keys.classical_master.private_key, true).unwrap();
    let mark = target.map(|t| t == p2wpkh).unwrap_or(false);
    println!("P2WPKH: {}", p2wpkh);
    if mark {
        println!("  ✅ MATCH");
    }
    println!();

    let kp44 = BtqDilithiumKeyPair::from_seed(&seed);
    let p2mr_44 = BtqDilithiumAddress::from_dilithium_pubkey(&kp44.public_key_bytes(), btq_net)
        .to_bech32m()
        .unwrap();
    let mark = target.map(|t| t == p2mr_44).unwrap_or(false);
    println!("P2MR ML-DSA-44: {}", p2mr_44);
    if mark {
        println!("  ✅ MATCH");
    }
    println!();

    let kp87 = DilithiumKeyPair::from_seed(&seed);
    let p2mr_87 = BtqDilithiumAddress::from_dilithium_pubkey(&kp87.public_key_bytes(), btq_net)
        .to_bech32m()
        .unwrap();
    let mark = target.map(|t| t == p2mr_87).unwrap_or(false);
    println!("P2MR ML-DSA-87: {}", p2mr_87);
    if mark {
        println!("  ✅ MATCH (legacy, no gastable)");
    }

    if let Some(t) = target {
        println!("\nTarget: {}", t);
    }
}

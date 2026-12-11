//! Prueba de no-regresión de cartera: la derivación P2MR del programa de puntos
//! debe coincidir **byte a byte** con la de `quantum-wallet`, incluida la de las
//! carteras reales guardadas en `wallets/`.
//!
//! Si alguien cambia la derivación en cualquiera de los dos lados, este test
//! falla: es el candado que garantiza que el programa de puntos no puede
//! "mover" la dirección de una cartera existente.

use std::path::{Path, PathBuf};

fn wallet_address(pubkey: &[u8]) -> String {
    parallel_wallet::btq::BtqDilithiumAddress::from_dilithium_pubkey(
        pubkey,
        parallel_wallet::btq::BtqNetwork::Testnet,
    )
    .to_bech32m()
    .expect("la derivación de la cartera no debe fallar")
}

fn assert_same_derivation(pubkey: &[u8], label: &str) {
    let points = points_core::p2mr::derive_testnet_address(pubkey)
        .unwrap_or_else(|e| panic!("{}: points-core falló: {:?}", label, e));
    let wallet = wallet_address(pubkey);
    assert_eq!(points, wallet, "{}: derivaciones divergentes", label);
}

#[test]
fn synthetic_vector_matches_wallet_derivation() {
    assert_same_derivation(&[0x42u8; 2592], "vector sintético 0x42");
    assert_same_derivation(&[0x00u8; 2592], "vector sintético 0x00");

    // Distintas pubkeys deben dar direcciones distintas (no es un no-op).
    let a = points_core::p2mr::derive_testnet_address(&[0x01u8; 2592]).unwrap();
    let b = points_core::p2mr::derive_testnet_address(&[0x02u8; 2592]).unwrap();
    assert_ne!(a, b);
}

#[test]
fn real_wallet_pubkeys_derive_the_same_address() {
    let wallets = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../wallets");
    let mut checked = 0usize;

    for entry in read_dirs(&wallets) {
        let pk_path = entry.join("pq_public_key.hex");
        if !pk_path.exists() {
            continue;
        }
        let raw = std::fs::read_to_string(&pk_path).unwrap();
        let pubkey = hex::decode(raw.trim()).expect("pq_public_key.hex debe ser hex");

        assert_eq!(
            pubkey.len(),
            2592,
            "{}: la pubkey debe ser ML-DSA-87 (2592 B)",
            entry.display()
        );
        assert_same_derivation(&pubkey, &entry.display().to_string());

        // Si la cartera guardó sus direcciones, comprobamos también contra ellas.
        let addr_path = entry.join("addresses.json");
        if let Ok(raw) = std::fs::read_to_string(&addr_path) {
            let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
            if let Some(stored) = json
                .get("btq")
                .and_then(|v| v.as_str())
                .or_else(|| json.get("btq_p2mr").and_then(|v| v.as_str()))
            {
                assert_eq!(
                    points_core::p2mr::derive_testnet_address(&pubkey).unwrap(),
                    stored,
                    "{}: addresses.json no coincide",
                    entry.display()
                );
            }
        }
        checked += 1;
    }

    eprintln!("carteras reales verificadas: {}", checked);
}

fn read_dirs(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.push(path);
            }
        }
    }
    out
}

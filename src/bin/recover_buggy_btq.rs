//! Intento de recuperación de la dirección buggy `tbtq1z7hf...`.
//!
//! Construye un witness donde `script` es un sufijo del pubkey y comprueba
//! si el merkle_root resultante coincide con el de la dirección objetivo.
//!
//! Si no coincide (probabilidad ~99.999%), la dirección es matemáticamente
//! inmovilizable.

use quantum_wallet::btq::BtqDilithiumAddress;
use quantum_wallet::dilithium::DilithiumKeyPair;
use sha2::{Digest, Sha256};
use std::path::PathBuf;

const TARGET_ADDR: &str = "tbtq1z7hfrawylyh0xjc6vuh7qcr533fqe92s2pg8atvlfakhlz29cch6qsnv6t5";

fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag);
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(data);
    hasher.finalize().into()
}

fn compact_size(n: u64) -> Vec<u8> {
    if n < 0xfd {
        vec![n as u8]
    } else if n <= 0xffff {
        let mut v = vec![0xfd];
        v.extend_from_slice(&(n as u16).to_le_bytes());
        v
    } else {
        let mut v = vec![0xfe];
        v.extend_from_slice(&(n as u32).to_le_bytes());
        v
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Uso: recover_buggy_btq <wallet_dir>");
        std::process::exit(1);
    }
    let wallet = PathBuf::from(&args[1]);

    let seed_hex = std::fs::read_to_string(wallet.join("pq_seed.hex")).expect("read seed");
    let seed_bytes = hex::decode(seed_hex.trim()).expect("decode seed");
    let mut seed = [0u8; 48];
    seed.copy_from_slice(&seed_bytes[..48]);

    let kp = DilithiumKeyPair::from_seed(&seed);
    let pubkey = kp.public_key_bytes();

    // 1. Confirmar la dirección objetivo
    let target = BtqDilithiumAddress::from_bech32m(TARGET_ADDR).expect("parse target");
    println!("Target merkle_root:  {}", hex::encode(target.merkle_root));
    println!("Pubkey length:       {} bytes", pubkey.len());
    println!("Pubkey[0..4] (hex):  {}", hex::encode(&pubkey[0..4]));
    println!();

    // 2. Reconstruir el hash original (buggy)
    let buggy_leaf_data = {
        let mut d = vec![0xc0u8];
        d.extend_from_slice(&pubkey);
        d
    };
    let buggy_hash = tagged_hash(b"TapLeaf", &buggy_leaf_data);
    println!("Buggy merkle_root:   {}", hex::encode(buggy_hash));
    println!(
        "Coincide:            {}",
        if buggy_hash == target.merkle_root {
            "✅ (la dirección es de este wallet)"
        } else {
            "❌ (la dirección NO es de este wallet)"
        }
    );
    println!();

    if buggy_hash != target.merkle_root {
        eprintln!("El seed no corresponde a esta dirección. Abortando.");
        std::process::exit(1);
    }

    // 3. Intentar la colisión: buscar `script` y `compact_size` tal que
    //    0xc0 || compact_size(len) || script == 0xc0 || pubkey
    //
    // Caso len < 253: script = pubkey[1..2592] (2591 bytes, excede 253, imposible)
    // Caso 253 <= len < 65536: script = pubkey[3..2592] (2589 bytes)
    //   Requiere: pubkey[0..3] == [0xfd, 0x1d, 0x0a] (compact_size de 2589)
    //
    // Caso len >= 65536: imposible (pubkey < 65536)

    println!("=== Análisis de colisión ===");
    println!();

    // Caso len = 2589 (compact_size de 3 bytes)
    let expected_compact_size = compact_size(2589);
    println!(
        "compact_size(2589) = {}",
        hex::encode(&expected_compact_size)
    );
    println!("pubkey[0..3]       = {}", hex::encode(&pubkey[0..3]));
    let matches = pubkey[0..3] == expected_compact_size[..];
    println!(
        "¿Prefijo coincide?  {}",
        if matches {
            "✅ SÍ — hay una posible colisión"
        } else {
            "❌ NO"
        }
    );
    println!();

    if matches {
        // Construir el "script" y verificar que produce el merkle_root correcto
        let script = pubkey[3..].to_vec();
        let recomputed = {
            let mut d = vec![0xc0u8];
            d.extend_from_slice(&compact_size(script.len() as u64));
            d.extend_from_slice(&script);
            tagged_hash(b"TapLeaf", &d)
        };
        println!("Script candidato:     {} bytes", script.len());
        println!("Recomputed root:      {}", hex::encode(recomputed));
        println!(
            "¿Match con target?    {}",
            if recomputed == target.merkle_root {
                "✅"
            } else {
                "❌"
            }
        );
        println!();
        println!("⚠️  Aunque el hash coincida, el script resultante son 2,589");
        println!("   bytes aleatorios del pubkey. NO contiene OP_CHECKSIGDILITHIUM");
        println!("   (0xbb) al final, así que la ejecución del script fallará");
        println!("   con 'script failed' antes de poder gastar los 10 BTCQ.");
    } else {
        println!("=== CONCLUSIÓN ===");
        println!("No existe witness válido. La dirección es matemáticamente");
        println!("inmovilizable en BTQ Core tal como está implementado.");
        println!();
        println!("Los 10 BTCQ solo podrán recuperarse si BTQ AG añade:");
        println!("  a) Un opcode de rescate que acepte merkle_root sin compact_size, o");
        println!("  b) Un hard fork que cambie la derivación P2MR para incluir");
        println!("     la variante sin compact_size (improbable).");
    }
}

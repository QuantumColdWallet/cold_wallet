//! `qwallet-testnet sign`
//!
//! Por defecto firma con la clave PQ maestra (dominio `QuantumWallet ML-DSA-87
//! keygen`). Con `--btq` firma con la clave BTQ (dominio `QuantumWallet BTQ
//! ML-DSA-87 keygen`), que es la que posee la dirección P2MR y la que exige el
//! programa de puntos para las intenciones de compra.

use std::path::PathBuf;

use quantum_wallet::dilithium::BtqDilithiumKeyPair;
use quantum_wallet::generate_master_keys;

use crate::helpers::load_seed_from_wallet;

pub fn run(message: String, wallet: PathBuf, btq: bool) -> Result<(), Box<dyn std::error::Error>> {
    let seed = load_seed_from_wallet(&wallet)?;

    if btq {
        let keypair = BtqDilithiumKeyPair::from_seed(&seed);
        let public_key = keypair.public_key_bytes();
        let signature = keypair.sign(message.as_bytes());

        println!("🔐 BTQ (P2MR) signature");
        println!("   Message: {}", message);
        println!(
            "   Public key ({} bytes): {}",
            public_key.len(),
            hex::encode(&public_key)
        );
        println!(
            "   Signature ({} bytes): {}",
            signature.len(),
            hex::encode(&signature)
        );
        println!(
            "   Valid: {}",
            keypair.verify(message.as_bytes(), &signature)
        );
        return Ok(());
    }

    let mut rng = rand::thread_rng();
    let keys = generate_master_keys(&seed, &mut rng);

    let signature = keys.pq.sign(message.as_bytes());
    println!("✍️  Message: {}", message);
    println!(
        "   Signature ({} bytes): {}",
        signature.len(),
        hex::encode(&signature)
    );
    println!(
        "   Valid: {}",
        keys.pq.verify(message.as_bytes(), &signature)
    );
    Ok(())
}

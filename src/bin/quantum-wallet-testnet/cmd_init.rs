//! `qwallet-testnet init`

use std::fs;
use std::path::PathBuf;

use quantum_wallet::generate_master_keys;

use crate::helpers::SEED_LEN;

pub fn run(out_dir: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("Cannot create {}: {}", out_dir.display(), e))?;

    let mut rng = rand::thread_rng();
    let mut seed = [0u8; SEED_LEN];
    rand::RngCore::fill_bytes(&mut rng, &mut seed);
    let keys = generate_master_keys(&seed, &mut rng);

    let seed_path = out_dir.join("pq_seed.hex");
    fs::write(&seed_path, hex::encode(seed))
        .map_err(|e| format!("Cannot write {}: {}", seed_path.display(), e))?;

    let pk_path = out_dir.join("pq_public_key.hex");
    fs::write(&pk_path, hex::encode(keys.pq.public_key_bytes()))
        .map_err(|e| format!("Cannot write {}: {}", pk_path.display(), e))?;

    println!("✅ Wallet initialized at {}", out_dir.display());
    println!("   Seed (hex): {}", seed_path.display());
    println!("   Public key: {}", pk_path.display());
    println!("\n⚠️  BACKUP YOUR SEED OFFLINE.");
    println!(
        "   PQ public key: {}",
        hex::encode(keys.pq.public_key_bytes())
    );
    Ok(())
}

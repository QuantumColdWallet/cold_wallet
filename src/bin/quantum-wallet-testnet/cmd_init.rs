//! `qwallet-testnet init`

use std::fs;
use std::path::PathBuf;

use quantum_wallet::generate_master_keys;

use crate::helpers::{restrict_permissions, SEED_LEN};

pub fn run(out_dir: PathBuf, force: bool) -> Result<(), Box<dyn std::error::Error>> {
    let seed_path = out_dir.join("pq_seed.hex");
    if seed_path.exists() && !force {
        return Err(format!(
            "{} already holds a wallet. Re-run with --force only if you have the old seed backed up: replacing it destroys those funds.",
            out_dir.display()
        )
        .into());
    }

    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("Cannot create {}: {}", out_dir.display(), e))?;

    let mut rng = rand::thread_rng();
    let mut seed = [0u8; SEED_LEN];
    rand::RngCore::fill_bytes(&mut rng, &mut seed);
    let keys = generate_master_keys(&seed, &mut rng);

    fs::write(&seed_path, hex::encode(seed))
        .map_err(|e| format!("Cannot write {}: {}", seed_path.display(), e))?;
    restrict_permissions(&seed_path)?;

    let pk_path = out_dir.join("pq_public_key.hex");
    fs::write(&pk_path, hex::encode(keys.pq.public_key_bytes()))
        .map_err(|e| format!("Cannot write {}: {}", pk_path.display(), e))?;

    println!("✅ Wallet created in {}", out_dir.display());
    println!();
    println!("   Secret file: {}  (never share it)", seed_path.display());
    println!("   Public file: {}", pk_path.display());
    let public_key = hex::encode(keys.pq.public_key_bytes());
    println!(
        "   PQ public key: {}...{}  (full key: `qwallet-testnet address`)",
        &public_key[..16],
        &public_key[public_key.len() - 8..]
    );
    println!();
    println!("⚠️  Back up the secret file offline. Anyone with it owns the funds.");
    println!();
    println!("Next steps:");
    println!(
        "   1. Get an address:  qwallet-testnet receive --wallet {}",
        out_dir.display()
    );
    println!("   2. Ask for test coins in the faucet listed by `qwallet-testnet networks`.");
    println!(
        "   3. Check the balance: qwallet-testnet balance --wallet {}",
        out_dir.display()
    );
    Ok(())
}

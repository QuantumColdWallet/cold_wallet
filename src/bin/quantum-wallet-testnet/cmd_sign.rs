//! `qwallet-testnet sign`

use std::path::PathBuf;

use quantum_wallet::generate_master_keys;

use crate::helpers::load_seed_from_wallet;

pub fn run(message: String, wallet: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let seed = load_seed_from_wallet(&wallet)?;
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

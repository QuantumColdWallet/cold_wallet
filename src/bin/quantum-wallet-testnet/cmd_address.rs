//! `qwallet-testnet address`

use std::path::PathBuf;

use quantum_wallet::generate_master_keys;
use quantum_wallet::network::Network;

use crate::helpers::load_seed_from_wallet;

pub fn run(network_name: String, wallet: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let network = Network::from_name(&network_name)
        .ok_or_else(|| format!("Unknown network: {}", network_name))?;

    let seed = load_seed_from_wallet(&wallet)?;
    let mut rng = rand::thread_rng();
    let keys = generate_master_keys(&seed, &mut rng);

    println!(
        "🌐 Network: {} ({})",
        network.name(),
        if network.is_testnet() {
            "testnet"
        } else {
            "mainnet"
        }
    );
    println!("   Chain: {:?}", network.chain());
    println!("   Faucet: {:?}", network.faucet_url());
    println!("   Explorer: {}", network.explorer_url());
    println!(
        "   PQ public key: {}",
        hex::encode(keys.pq.public_key_bytes())
    );
    Ok(())
}

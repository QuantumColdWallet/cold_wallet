//! `qwallet-testnet receive`

use std::path::PathBuf;

use quantum_wallet::address;
use quantum_wallet::btq::{BtqDilithiumAddress, BtqNetwork, CONTROL_BLOCK, LEAF_VERSION};
use quantum_wallet::dilithium::BtqDilithiumKeyPair;
use quantum_wallet::generate_master_keys;
use quantum_wallet::network::Network;

use crate::helpers::load_seed_from_wallet;

pub fn run(network_name: String, wallet: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let network = Network::from_name(&network_name)
        .ok_or_else(|| format!("Unknown network: {}", network_name))?;

    let seed = load_seed_from_wallet(&wallet)?;
    let mut rng = rand::thread_rng();
    let keys = generate_master_keys(&seed, &mut rng);

    // Phase 1.1: derive per-network classical key for isolation.
    let classical = keys.classical_for(&network, &mut rng)?;

    if network.is_btq() {
        let btq_net = if network.is_testnet() {
            BtqNetwork::Testnet
        } else {
            BtqNetwork::Mainnet
        };

        println!("📬 Receive addresses ({}):", network.name());
        println!();

        let p2wpkh = address::btq::p2wpkh_address(
            &classical.private_key,
            network.is_testnet(),
        )?;
        println!("   P2WPKH (ECDSA): {}", p2wpkh);
        println!("                   compatible con faucets/wallets legacy");
        println!();

        let kp44 = BtqDilithiumKeyPair::from_seed(&seed);
        let p2mr_addr = BtqDilithiumAddress::from_dilithium_pubkey(
            &kp44.public_key_bytes(),
            btq_net,
        )
        .to_bech32m()?;
        println!("   P2MR (Dilithium ML-DSA-44): {}", p2mr_addr);
        println!(
            "                   leaf version 0x{:02x}, control block 0x{:02x}",
            LEAF_VERSION, CONTROL_BLOCK
        );
    } else {
        let addr = address::receive_address(
            &network,
            &classical.private_key,
            &keys.pq.public_key_bytes(),
        )?;
        println!("📬 Receive address ({}):", network.name());
        println!("   {}", addr);
    }

    if let Some(faucet) = network.faucet_url() {
        println!("   Faucet:   {}", faucet);
    }
    if !network.explorer_url().is_empty() {
        println!("   Explorer: {}", network.explorer_url());
    }
    Ok(())
}

//! `qwallet-testnet balance`

use std::path::PathBuf;

use quantum_wallet::address;
use quantum_wallet::btq::{BtqDilithiumAddress, BtqNetwork};
use quantum_wallet::chains::Chain;
use quantum_wallet::dilithium::BtqDilithiumKeyPair;
use quantum_wallet::generate_master_keys;
use quantum_wallet::network::Network;
use quantum_wallet::rpc::{
    bitcoin::BitcoinRpc, btq::BtqRpc, ethereum::EthereumRpc, solana::SolanaRpc, RpcClient,
};

use crate::helpers::load_seed_from_wallet;

pub fn run(network_name: String, wallet: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let network = Network::from_name(&network_name)
        .ok_or_else(|| format!("Unknown network: {}", network_name))?;

    let seed = load_seed_from_wallet(&wallet)?;
    let mut rng = rand::thread_rng();
    let keys = generate_master_keys(&seed, &mut rng);

    // Phase 1.1: derive per-network classical key for isolation.
    let classical = keys.classical_for(&network, &mut rng)?;

    let endpoints = network.rpc_endpoints();
    let endpoint = endpoints
        .first()
        .ok_or_else(|| format!("No RPC endpoint for {}", network.name()))?
        .to_string();

    println!("💰 Querying balance on {}", network.name());

    if network.is_btq() {
        let btq_net = if network.is_testnet() {
            BtqNetwork::Testnet
        } else {
            BtqNetwork::Mainnet
        };

        let kp44 = BtqDilithiumKeyPair::from_seed(&seed);
        let p2mr_addr =
            BtqDilithiumAddress::from_dilithium_pubkey(&kp44.public_key_bytes(), btq_net)
                .to_bech32m()?;
        let p2wpkh_addr =
            address::btq::p2wpkh_address(&classical.private_key, network.is_testnet())?;

        let rpc = BtqRpc {
            endpoint: endpoint.clone(),
            testnet: network.is_testnet(),
        };

        println!();
        println!("   P2WPKH (ECDSA): {}", p2wpkh_addr);
        show_balance(rpc.get_balance(&p2wpkh_addr));

        println!();
        println!("   P2MR (Dilithium ML-DSA-87): {}", p2mr_addr);
        show_balance(rpc.get_balance(&p2mr_addr));
        return Ok(());
    }

    let addr = address::receive_address(
        &network,
        &classical.private_key,
        &keys.pq.public_key_bytes(),
    )?;

    let rpc: Box<dyn RpcClient> = match network.chain() {
        Chain::Bitcoin => Box::new(BitcoinRpc {
            endpoint: endpoint.clone(),
            testnet: network.is_testnet(),
        }),
        Chain::Ethereum => Box::new(EthereumRpc {
            endpoint: endpoint.clone(),
        }),
        Chain::Solana => Box::new(SolanaRpc {
            endpoint: endpoint.clone(),
        }),
        other => return Err(format!("Unsupported chain: {:?}", other).into()),
    };

    println!("   Address: {}", addr);
    match rpc.get_balance(&addr) {
        Ok(balance) => println!("   Balance: {} (smallest unit)", balance),
        Err(e) if looks_unused(&e) => {
            println!("   Balance: 0 (this address has no activity yet)")
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

/// Explorers answer 404 for an address that never received anything; that is
/// a zero balance, not an error worth scaring a new tester with.
fn looks_unused(error: &str) -> bool {
    let lower = error.to_lowercase();
    lower.contains("404") || lower.contains("address not found")
}

fn show_balance(result: Result<u128, String>) {
    match result {
        Ok(balance) => println!("     Balance: {} sat", balance),
        Err(e) if looks_unused(&e) => println!("     Balance: 0 sat (no activity yet)"),
        Err(e) => println!("     ⚠️  {}", e),
    }
}

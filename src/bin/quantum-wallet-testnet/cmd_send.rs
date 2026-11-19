//! `qwallet-testnet send`

use std::path::PathBuf;

use quantum_wallet::chains::Chain;
use quantum_wallet::generate_master_keys;
use quantum_wallet::network::Network;
use quantum_wallet::tx::{dispatch_send, BtqSource, KeyMaterial, SendParams};

use crate::helpers::load_seed_from_wallet;

pub fn run(
    network_name: String,
    wallet: PathBuf,
    to: String,
    amount: u128,
    fee: u128,
    confirm: bool,
    from: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let network = Network::from_name(&network_name)
        .ok_or_else(|| format!("Unknown network: {}", network_name))?;

    if !network.is_testnet() {
        return Err("send on mainnet requires v1.0 (post-audit). Use a testnet network.".into());
    }
    if !confirm {
        return Err("refusing to send without --confirm.".into());
    }
    if amount == 0 {
        return Err("amount must be > 0".into());
    }

    // Resolve the BTQ source (`--from` only applies to BTQ; other networks
    // use Auto, which selects P2WPKH/ECDSA).
    let btq_source = if network.is_btq() {
        match from.as_deref() {
            Some("p2mr") => BtqSource::P2mr,
            Some("p2wpkh") => BtqSource::P2wpkh,
            Some("auto") | None => BtqSource::Auto,
            Some(other) => {
                return Err(
                    format!("invalid --from '{}': use 'auto', 'p2mr' or 'p2wpkh'", other).into(),
                )
            }
        }
    } else {
        BtqSource::Auto
    };

    // Validate destination early for clearer errors.
    validate_address(&network, &to)?;

    let seed = load_seed_from_wallet(&wallet)?;
    let mut rng = rand::thread_rng();
    let keys = generate_master_keys(&seed, &mut rng);

    let classical = keys.classical_for(&network, &mut rng)?;

    let endpoint = network
        .rpc_endpoints()
        .first()
        .ok_or_else(|| format!("No RPC endpoint for {}", network.name()))?
        .to_string();

    let params = SendParams::new(to.clone(), amount, fee);
    let material = KeyMaterial {
        classical: &classical.private_key,
        pq: &keys.pq,
        master_seed: &seed,
    };

    println!("📤 Sending via {}", network.name());
    println!("   Endpoint: {}", endpoint);
    println!("   To:       {}", to);
    println!("   Amount:   {}", amount);
    println!("   Fee:      {}", fee);
    if network.is_btq() {
        println!("   From:     {:?}", btq_source);
    }
    println!();

    let result = dispatch_send(
        &network, &params, &material, &endpoint, btq_source, &mut rng,
    )?;

    println!("✅ Broadcast successful");
    println!("   TXID:  {}", result.txid);
    println!("   Bytes: {}", result.raw_tx.len());
    if !network.explorer_url().is_empty() {
        println!("   Explorer: {}/tx/{}", network.explorer_url(), result.txid);
    }
    Ok(())
}

/// Validates a destination address for the given network.
///
/// Called from `run()` before dispatching. Fails fast with a clear message
/// when the prefix or length is wrong for the network.
fn validate_address(network: &Network, to: &str) -> Result<(), Box<dyn std::error::Error>> {
    match network.chain() {
        Chain::Bitcoin if network.is_btq() => {
            let valid = to.starts_with("tbtq1q")
                || to.starts_with("tbtq1z")
                || to.starts_with("qbtc1q")
                || to.starts_with("qbtc1z");
            if !valid {
                return Err(format!(
                    "invalid BTQ address '{}': expected tbtq1q/tbtq1z (testnet) or qbtc1q/qbtc1z (mainnet)",
                    to
                )
                .into());
            }
        }
        Chain::Bitcoin => {
            if !to.starts_with("tb1q") && !to.starts_with("bc1q") {
                return Err(format!(
                    "invalid Bitcoin P2WPKH address '{}': expected tb1q... (testnet) or bc1q... (mainnet)",
                    to
                )
                .into());
            }
        }
        Chain::Ethereum => {
            if !to.starts_with("0x") || to.len() != 42 {
                return Err(format!(
                    "invalid Ethereum address '{}': expected 0x followed by 40 hex chars",
                    to
                )
                .into());
            }
        }
        Chain::Solana => {
            let decoded = bs58::decode(to)
                .into_vec()
                .map_err(|e| format!("invalid Solana address '{}': {}", to, e))?;
            if decoded.len() != 32 {
                return Err(format!(
                    "invalid Solana address '{}': expected 32 bytes, got {}",
                    to,
                    decoded.len()
                )
                .into());
            }
        }
        other => return Err(format!("unsupported chain: {:?}", other).into()),
    }
    Ok(())
}

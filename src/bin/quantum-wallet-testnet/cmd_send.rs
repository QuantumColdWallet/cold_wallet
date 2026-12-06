//! `qwallet-testnet send`

use std::path::PathBuf;

use quantum_wallet::chains::Chain;
use quantum_wallet::generate_master_keys;
use quantum_wallet::network::Network;
use quantum_wallet::tx::{dispatch_send, BtqSource, KeyMaterial, SendParams};

use crate::helpers::{ask, ask_default, confirm, is_interactive, load_seed_from_wallet};
use crate::i18n::{t, Lang};

/// Default fee used when the user does not give one. 500 sat is the value
/// validated on testnet for single-key BTQ spends and is plenty for BTC
/// testnet4 at current rates.
const DEFAULT_FEE_SAT: u128 = 500;

/// Everything `send` needs. A struct keeps the argument count sane and lets
/// the wizard and the subcommand build the same request.
pub struct SendArgs {
    pub network: String,
    pub wallet: PathBuf,
    pub to: String,
    pub amount: Option<u128>,
    pub fee: Option<u128>,
    pub confirm: bool,
    pub from: Option<String>,
    pub lang: Lang,
}

pub fn run(args: SendArgs) -> Result<(), Box<dyn std::error::Error>> {
    let SendArgs {
        network,
        wallet,
        to,
        amount,
        fee,
        confirm: confirm_flag,
        from,
        lang,
    } = args;
    let name = network;
    let network = Network::from_name(&name).ok_or_else(|| {
        format!(
            "Unknown network '{}'. Run `qwallet-testnet networks` to list valid names.",
            name
        )
    })?;

    if !network.is_testnet() {
        return Err("send on mainnet requires v1.0 (post-audit). Use a testnet network.".into());
    }

    let amount = match amount {
        Some(value) => value,
        None if is_interactive() => loop {
            let raw = ask_default(
                lang,
                "Amount in the smallest unit (sat / wei / lamports):",
                "Cantidad en la unidad mínima (sat / wei / lamports):",
                "1000",
            )?;
            match raw.replace('_', "").parse::<u128>() {
                Ok(value) if value > 0 => break value,
                _ => println!(
                    "{}",
                    t(
                        lang,
                        "Please type a whole number greater than 0.",
                        "Escribe un número entero mayor que 0."
                    )
                ),
            }
        },
        None => {
            return Err("missing --amount (required when not running interactively).".into());
        }
    };
    if amount == 0 {
        return Err("amount must be > 0".into());
    }

    let fee = match fee {
        Some(value) => value,
        None if is_interactive() => {
            let raw = ask_default(
                lang,
                "Network fee in the same unit:",
                "Comisión de red en la misma unidad:",
                &DEFAULT_FEE_SAT.to_string(),
            )?;
            raw.replace('_', "")
                .parse::<u128>()
                .map_err(|_| "fee must be a whole number")?
        }
        None => DEFAULT_FEE_SAT,
    };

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

    println!();
    println!(
        "{}",
        t(lang, "Transaction summary", "Resumen de la transacción")
    );
    println!("   Network: {}", network.name());
    println!("   To:      {}", to);
    println!("   Amount:  {}", amount);
    println!("   Fee:     {}", fee);
    if network.is_btq() {
        println!("   From:    {:?}", btq_source);
    }
    println!();

    if !confirm_flag {
        if !is_interactive() {
            return Err(
                "refusing to send without --confirm (non-interactive shell). Add --confirm to proceed."
                    .into(),
            );
        }
        let ok = confirm(
            lang,
            "Type 'yes' to broadcast this transaction:",
            "Escribe 'si' para transmitir esta transacción:",
            false,
        )?;
        if !ok {
            return Err("cancelled by user; nothing was sent.".into());
        }
    }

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

    let result = dispatch_send(
        &network, &params, &material, &endpoint, btq_source, &mut rng,
    )?;

    println!("✅ Broadcast successful");
    println!("   TXID:  {}", result.txid);
    println!("   Bytes: {}", result.raw_tx.len());
    if !network.explorer_url().is_empty() {
        println!("   Explorer: {}/tx/{}", network.explorer_url(), result.txid);
    }
    println!(
        "\n{}",
        t(
            lang,
            "Tip: wait one confirmation and run `balance` again.",
            "Consejo: espera una confirmación y vuelve a ejecutar `balance`."
        )
    );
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

/// Small helper used by the wizard: asks for a destination and re-prompts
/// until the address matches the network format.
pub fn ask_destination(lang: Lang, network: &Network) -> Result<String, String> {
    loop {
        let to = ask(lang, "Destination address:", "Dirección de destino:")?;
        match validate_address(network, &to) {
            Ok(()) => return Ok(to),
            Err(e) => println!("⚠️  {}", e),
        }
    }
}

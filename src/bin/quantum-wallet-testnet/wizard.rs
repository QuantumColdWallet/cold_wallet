//! Interactive mode: what runs when somebody double-clicks the binary.
//!
//! No flags required. Every option maps to the same code path as the
//! individual subcommands, so behaviour cannot drift between the two.

use std::path::{Path, PathBuf};

use quantum_wallet::network::Network;

use crate::helpers::{ask_default, choose, confirm, is_interactive};
use crate::i18n::{t, Lang};
use crate::{cmd_balance, cmd_init, cmd_receive, cmd_send};

/// Test networks offered to testers, with the faucet that funds them.
pub const TESTNETS: [(&str, &str, &str); 4] = [
    (
        "bitcoin-quantum-testnet",
        "BTQ testnet (Quantum)",
        "https://btq-faucet.netlify.app/",
    ),
    (
        "bitcoin-testnet4",
        "Bitcoin testnet4",
        "https://mempool.space/testnet4/faucet",
    ),
    (
        "ethereum-sepolia",
        "Ethereum Sepolia",
        "https://sepoliafaucet.com",
    ),
    (
        "solana-devnet",
        "Solana Devnet",
        "https://faucet.solana.com",
    ),
];

pub fn run(lang: Lang) -> Result<(), Box<dyn std::error::Error>> {
    if !is_interactive() {
        return Err(
            "Interactive mode needs a terminal. Run `qwallet-testnet --help` for the command list."
                .into(),
        );
    }

    println!();
    println!(
        "{}",
        t(
            lang,
            "Quantum Cold Wallet - testnet helper",
            "Quantum Cold Wallet - asistente de testnet"
        )
    );
    println!(
        "{}",
        t(
            lang,
            "Everything here is a test network: no real money is involved.",
            "Todo aquí es red de pruebas: no hay dinero real en juego."
        )
    );
    println!();

    let wallet = PathBuf::from(ask_default(
        lang,
        "Wallet folder:",
        "Carpeta de la cartera:",
        "./qwallet",
    )?);

    loop {
        println!();
        let choice = choose(
            lang,
            "What do you want to do?",
            "¿Qué quieres hacer?",
            &[
                t(
                    lang,
                    "Create a new test wallet",
                    "Crear una cartera de prueba",
                ),
                t(
                    lang,
                    "Show my receive addresses",
                    "Ver mis direcciones para recibir",
                ),
                t(lang, "Check my balance", "Consultar mi saldo"),
                t(lang, "Send test coins", "Enviar monedas de prueba"),
                t(
                    lang,
                    "Help / step-by-step guide",
                    "Ayuda / guía paso a paso",
                ),
                t(lang, "Exit", "Salir"),
            ],
            0,
        )?;

        let outcome: Result<(), Box<dyn std::error::Error>> = match choice {
            0 => create_wallet(lang, &wallet),
            1 => with_network(lang, |network| {
                cmd_receive::run(network.to_string(), wallet.clone())
            }),
            2 => with_network(lang, |network| {
                cmd_balance::run(network.to_string(), wallet.clone())
            }),
            3 => send_coins(lang, &wallet),
            4 => {
                print_guide(lang);
                Ok(())
            }
            _ => {
                println!(
                    "{}",
                    t(lang, "Bye. Test safely.", "Adiós. Prueba con cuidado.")
                );
                return Ok(());
            }
        };

        if let Err(e) = outcome {
            println!();
            println!("⚠️  {}", e);
        }
    }
}

fn create_wallet(lang: Lang, wallet: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let exists = wallet.join("pq_seed.hex").exists();
    if exists {
        let replace = confirm(
            lang,
            "That folder already has a wallet. Replace it?",
            "Esa carpeta ya tiene una cartera. ¿Reemplazarla?",
            false,
        )?;
        if !replace {
            return Ok(());
        }
    }
    cmd_init::run(wallet.to_path_buf(), true, false)?;

    let show = confirm(
        lang,
        "Show your receive addresses now?",
        "¿Mostrar ahora tus direcciones para recibir?",
        true,
    )?;
    if show {
        let network = pick_network(lang)?;
        cmd_receive::run(network.to_string(), wallet.to_path_buf())?;
    }
    Ok(())
}

fn send_coins(lang: Lang, wallet: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let network_name = pick_network(lang)?;
    let network = Network::from_name(network_name)
        .ok_or_else(|| format!("Unknown network: {}", network_name))?;

    println!();
    println!(
        "{}",
        t(
            lang,
            "Paste the destination address (it must belong to the same network).",
            "Pega la dirección de destino (debe ser de la misma red)."
        )
    );
    let to = cmd_send::ask_destination(lang, &network)?;

    // Amount, fee and the final confirmation are asked by `send` itself so
    // there is exactly one place that decides when coins move.
    cmd_send::run(cmd_send::SendArgs {
        network: network_name.to_string(),
        wallet: wallet.to_path_buf(),
        to,
        amount: None,
        fee: None,
        confirm: false,
        from: None,
        lang,
    })
}

fn with_network<F>(lang: Lang, action: F) -> Result<(), Box<dyn std::error::Error>>
where
    F: FnOnce(&str) -> Result<(), Box<dyn std::error::Error>>,
{
    let network = pick_network(lang)?;
    action(network)
}

fn pick_network(lang: Lang) -> Result<&'static str, String> {
    let labels: Vec<&str> = TESTNETS.iter().map(|(_, label, _)| *label).collect();
    let index = choose(
        lang,
        "Which test network?",
        "¿Qué red de pruebas?",
        &labels,
        0,
    )?;
    let (name, label, faucet) = TESTNETS[index];
    println!("   {} - faucet: {}", label, faucet);
    Ok(name)
}

fn print_guide(lang: Lang) {
    println!();
    println!("{}", t(lang, "Step by step", "Paso a paso"));
    println!(
        "{}",
        t(
            lang,
            "1. Create a wallet (option 1). A secret file is written; back it up and never share it.",
            "1. Crea una cartera (opción 1). Se escribe un archivo secreto: haz copia y no lo compartas."
        )
    );
    println!(
        "{}",
        t(
            lang,
            "2. Copy the address it prints (option 2 repeats it at any time).",
            "2. Copia la dirección que imprime (la opción 2 la repite cuando quieras)."
        )
    );
    println!(
        "{}",
        t(
            lang,
            "3. Open the faucet for that network and paste the address to get test coins.",
            "3. Abre el faucet de esa red y pega la dirección para recibir monedas de prueba."
        )
    );
    println!(
        "{}",
        t(
            lang,
            "4. Wait a minute and check the balance (option 3).",
            "4. Espera un minuto y consulta el saldo (opción 3)."
        )
    );
    println!(
        "{}",
        t(
            lang,
            "5. Send coins between two of your own addresses (option 4) and confirm the explorer link.",
            "5. Envía monedas entre dos direcciones tuyas (opción 4) y confirma el enlace del explorador."
        )
    );
    println!();
    println!(
        "{}",
        t(
            lang,
            "Same thing from a script, without menus:",
            "Lo mismo desde un script, sin menús:"
        )
    );
    println!("  qwallet-testnet init --out-dir ./qwallet");
    println!("  qwallet-testnet receive --wallet ./qwallet --network bitcoin-quantum-testnet");
    println!("  qwallet-testnet balance --wallet ./qwallet --network bitcoin-quantum-testnet");
    println!("  qwallet-testnet send --wallet ./qwallet --network bitcoin-quantum-testnet --to <addr> --amount 1000 --fee 500 --confirm");
    println!();
    println!(
        "{}",
        t(
            lang,
            "Networks and faucets: `qwallet-testnet networks`.",
            "Redes y faucets: `qwallet-testnet networks`."
        )
    );
}

/// Prints the network table used by `qwallet-testnet networks`.
pub fn print_networks() {
    println!("{:<28} {:<26} FAUCET", "NAME", "NETWORK");
    for (name, label, faucet) in TESTNETS {
        println!("{:<28} {:<26} {}", name, label, faucet);
    }
    println!();
    println!(
        "Any other network: `qwallet-testnet address --network <name>` (testnet3, holesky, solana-testnet, ...)."
    );
}

//! Quantum Wallet Testnet CLI — entry point for public testers.
//!
//! Los subcomandos viven en `quantum-wallet-testnet/`.
//! `report` y `telemetry` se mantienen inline por retrocompatibilidad.
//!
//! Con cero argumentos se abre un menú interactivo (ver `wizard.rs`), pensado
//! para quien nunca ha usado una CLI: sin flags, sin jerga, con faucets.

mod cmd_address;
mod cmd_balance;
mod cmd_init;
mod cmd_monitor;
mod cmd_receive;
mod cmd_send;
mod cmd_sign;
mod cmd_verify;
mod helpers;
mod i18n;
mod wizard;

use clap::{Parser, Subcommand};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use i18n::Lang;
use quantum_wallet::reporting::{BugReport, Category, Severity};
use quantum_wallet::telemetry::{TelemetryClient, TelemetryConfig};

const EXAMPLES: &str = "\
Examples:
  qwallet-testnet                                  open the guided menu
  qwallet-testnet init                             create a test wallet in ./qwallet
  qwallet-testnet init --seed-stdin                import an existing seed from stdin
  qwallet-testnet receive --network bitcoin-quantum-testnet
  qwallet-testnet balance --network bitcoin-quantum-testnet
  qwallet-testnet send --network bitcoin-quantum-testnet \\
      --to tbtq1z... --amount 1000 --fee 500
  qwallet-testnet networks                         list test networks and faucets

Every network here is a testnet: no real funds are involved.
";

#[derive(Parser)]
#[command(
    name = "qwallet-testnet",
    version,
    about = "Quantum Wallet testnet CLI, friendly mode included",
    long_about = "Quantum Wallet testnet CLI.\n\nRun it with no arguments for a guided menu. \
Every command works on test networks only.",
    after_help = EXAMPLES,
    disable_help_subcommand = false
)]
struct Cli {
    /// Interface language for the guided menu: en | es
    #[arg(long, global = true, value_name = "LANG")]
    lang: Option<String>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a new test wallet (48-byte seed + PQ public key).
    Init {
        #[arg(short, long, default_value = "./qwallet")]
        out_dir: PathBuf,
        /// Replace an existing wallet in that folder.
        #[arg(long)]
        force: bool,
        /// Import an existing seed from stdin (96 hex chars, optional trailing newline).
        /// The seed is never accepted via argv, so it does not appear in `ps`.
        #[arg(long)]
        seed_stdin: bool,
    },
    /// Show the network metadata and the PQ public key.
    Address {
        #[arg(short, long, default_value = "bitcoin-testnet4")]
        network: String,
        #[arg(short, long, default_value = "./qwallet")]
        wallet: PathBuf,
    },
    /// Sign a message with the wallet seed.
    Sign {
        #[arg(short, long)]
        message: String,
        #[arg(short, long, default_value = "./qwallet")]
        wallet: PathBuf,
        /// Sign with the BTQ ML-DSA-87 key (the one behind the P2MR address).
        /// Use this for point-multiplier purchase intents.
        #[arg(long)]
        btq: bool,
    },
    /// Print the addresses where this wallet can receive funds.
    Receive {
        #[arg(short, long, default_value = "bitcoin-testnet4")]
        network: String,
        #[arg(short, long, default_value = "./qwallet")]
        wallet: PathBuf,
    },
    /// Check a signature against a public key.
    Verify {
        #[arg(short, long)]
        message: String,
        #[arg(short, long)]
        signature: String,
        #[arg(short = 'k', long)]
        public_key: String,
    },
    /// Query the balance of this wallet on a network.
    Balance {
        #[arg(short, long, default_value = "bitcoin-testnet4")]
        network: String,
        #[arg(short, long, default_value = "./qwallet")]
        wallet: PathBuf,
    },
    /// Send test coins. Asks for amount, fee and confirmation when run
    /// without flags in a terminal.
    Send {
        #[arg(short, long, default_value = "bitcoin-testnet4")]
        network: String,
        #[arg(short, long, default_value = "./qwallet")]
        wallet: PathBuf,
        #[arg(short, long)]
        to: String,
        /// Amount in the smallest unit. Asked interactively when omitted.
        #[arg(short, long)]
        amount: Option<u128>,
        /// Network fee in the smallest unit. Defaults to 500 sat.
        #[arg(short, long)]
        fee: Option<u128>,
        /// Skip the interactive confirmation (required in scripts).
        #[arg(long, alias = "yes")]
        confirm: bool,
        /// BTQ only: 'auto', 'p2mr' or 'p2wpkh'. Default: auto.
        #[arg(long)]
        from: Option<String>,
    },
    /// File a structured bug report for the testnet programme.
    Report {
        #[arg(short, long, default_value = "medium")]
        severity: String,
        #[arg(short, long, default_value = "other")]
        category: String,
        #[arg(short, long)]
        title: String,
        #[arg(short, long)]
        description: String,
        #[arg(short = 'e', long, default_value = "")]
        expected: String,
        #[arg(short = 'a', long, default_value = "")]
        actual: String,
        #[arg(short = 's', long = "step")]
        steps: Vec<String>,
        #[arg(short, long, default_value = "bitcoin-testnet4")]
        network: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Enable or disable anonymous telemetry.
    Telemetry {
        #[arg(short, long)]
        action: String,
        #[arg(short, long, default_value = "https://telemetry.quantumwallet.io")]
        endpoint: String,
    },
    /// Live PQ exposure monitoring (read-only). Writes ~/.qwallet/reports/.
    Monitor {
        #[arg(short, long, default_value = "./qwallet")]
        wallet: PathBuf,
        /// Comma-separated network names (e.g. bitcoin-testnet4,bitcoin-quantum-testnet).
        #[arg(
            short,
            long,
            default_value = "bitcoin-testnet4,bitcoin-quantum-testnet"
        )]
        networks: String,
        #[arg(short, long)]
        report_dir: Option<PathBuf>,
    },
    /// List the test networks and their faucets.
    Networks,
}

/// Arguments for `report`. Using a struct keeps the parameter count
/// within clippy's `too_many_arguments` threshold (7 by default).
struct ReportArgs {
    severity: String,
    category: String,
    title: String,
    description: String,
    expected: String,
    actual: String,
    steps: Vec<String>,
    network: String,
    output: Option<PathBuf>,
}

fn main() {
    let cli = Cli::parse();
    let lang = cli
        .lang
        .as_deref()
        .and_then(Lang::from_code)
        .unwrap_or_else(Lang::detect);

    let result = match cli.command {
        Some(command) => run(command, lang),
        None => wizard::run(lang),
    };

    if let Err(e) = result {
        let text = e.to_string();
        eprintln!("❌ Error: {}", text);
        if let Some(hint) = hint_for(&text) {
            eprintln!("   Hint: {}", hint);
        }
        std::process::exit(1);
    }
}

/// Turns the most common failures into the next command the user should run.
fn hint_for(message: &str) -> Option<&'static str> {
    if message.contains("Seed file not found") {
        Some("create one with `qwallet-testnet init --out-dir ./qwallet`")
    } else if message.contains("Unknown network") {
        Some("see the valid names with `qwallet-testnet networks`")
    } else if message.contains("refusing to send") {
        Some("add --confirm (or --yes) when you really want to broadcast")
    } else if message.contains("error sending request")
        || message.contains("connection refused")
        || message.contains("dns error")
        || message.contains("timed out")
    {
        Some("check your internet connection, then retry")
    } else if message.contains("invalid BTQ address") || message.contains("invalid Bitcoin") {
        Some("copy the address with `receive --network <same network>`")
    } else {
        None
    }
}

fn run(command: Commands, lang: Lang) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        Commands::Init {
            out_dir,
            force,
            seed_stdin,
        } => cmd_init::run(out_dir, force, seed_stdin),
        Commands::Address { network, wallet } => cmd_address::run(network, wallet),
        Commands::Sign {
            message,
            wallet,
            btq,
        } => cmd_sign::run(message, wallet, btq),
        Commands::Receive { network, wallet } => cmd_receive::run(network, wallet),
        Commands::Verify {
            message,
            signature,
            public_key,
        } => cmd_verify::run(message, signature, public_key),
        Commands::Balance { network, wallet } => cmd_balance::run(network, wallet),
        Commands::Send {
            network,
            wallet,
            to,
            amount,
            fee,
            confirm,
            from,
        } => cmd_send::run(cmd_send::SendArgs {
            network,
            wallet,
            to,
            amount,
            fee,
            confirm,
            from,
            lang,
        }),
        Commands::Report {
            severity,
            category,
            title,
            description,
            expected,
            actual,
            steps,
            network,
            output,
        } => run_report(ReportArgs {
            severity,
            category,
            title,
            description,
            expected,
            actual,
            steps,
            network,
            output,
        }),
        Commands::Telemetry { action, endpoint } => run_telemetry(action, endpoint),
        Commands::Monitor {
            wallet,
            networks,
            report_dir,
        } => cmd_monitor::run(wallet, networks, report_dir),
        Commands::Networks => {
            wizard::print_networks();
            Ok(())
        }
    }
}

fn run_report(args: ReportArgs) -> Result<(), Box<dyn std::error::Error>> {
    let sev = match args.severity.to_lowercase().as_str() {
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => {
            return Err(format!(
                "Unknown severity: {}. Use: low | medium | high | critical",
                args.severity
            )
            .into())
        }
    };
    let cat = match args.category.to_lowercase().as_str() {
        "ui" => Category::Ui,
        "tx" => Category::TransactionSigning,
        "qr" => Category::QrProtocol,
        "nfc" => Category::NfcProtocol,
        "hd" => Category::HdDerivation,
        "pq" => Category::DilithiumSignature,
        "shamir" => Category::ShamirBackup,
        "perf" => Category::Performance,
        "sec" => Category::Security,
        "doc" => Category::Documentation,
        _ => Category::Other,
    };

    let mut report = BugReport::new(sev, cat, args.title, args.description, &args.network);
    if !args.expected.is_empty() {
        report.set_expected(&args.expected);
    }
    if !args.actual.is_empty() {
        report.set_actual(&args.actual);
    }
    for step in args.steps {
        report.add_step(&step);
    }

    let json = report.to_json()?;
    let path = args
        .output
        .unwrap_or_else(|| PathBuf::from(report.filename()));
    fs::write(&path, json).map_err(|e| format!("Cannot write {}: {}", path.display(), e))?;

    println!("📝 Bug report: {}", path.display());
    println!("   Upload to: https://github.com/quantum-wallet/testnet-bugs/issues");
    Ok(())
}

fn run_telemetry(action: String, endpoint: String) -> Result<(), Box<dyn std::error::Error>> {
    match action.to_lowercase().as_str() {
        "enable" => {
            let config = TelemetryConfig::enabled(endpoint.clone());
            let mut client = TelemetryClient::new(config);
            let mut props = HashMap::new();
            props.insert("event".to_string(), "telemetry_enabled".to_string());
            client.record("config_change", props);
            println!("✅ Telemetry enabled. Endpoint: {}", endpoint);
            println!("   Anonymous ID: {}", client.anonymous_id());
        }
        "disable" => {
            let client = TelemetryClient::new(TelemetryConfig::disabled());
            println!(
                "✅ Telemetry disabled. Anonymous ID: {}",
                client.anonymous_id()
            );
        }
        _ => return Err(format!("Unknown action: {}. Use 'enable' or 'disable'.", action).into()),
    }
    Ok(())
}

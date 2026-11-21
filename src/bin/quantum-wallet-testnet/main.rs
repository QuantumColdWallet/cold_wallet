//! Quantum Wallet Testnet CLI — entry point for public testers.
//!
//! Los subcomandos viven en `quantum-wallet-testnet/`.
//! `report` y `telemetry` se mantienen inline por retrocompatibilidad.

mod helpers;

mod cmd_address;
mod cmd_balance;
mod cmd_init;
mod cmd_monitor;
mod cmd_receive;
mod cmd_send;
mod cmd_sign;
mod cmd_verify;

use clap::{Parser, Subcommand};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use quantum_wallet::reporting::{BugReport, Category, Severity};
use quantum_wallet::telemetry::{TelemetryClient, TelemetryConfig};

#[derive(Parser)]
#[command(
    name = "qwallet-testnet",
    version,
    about = "Quantum Wallet Testnet CLI for public testers"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Init {
        #[arg(short, long, default_value = "./qwallet")]
        out_dir: PathBuf,
    },
    Address {
        #[arg(short, long, default_value = "bitcoin-testnet4")]
        network: String,
        #[arg(short, long, default_value = "./qwallet")]
        wallet: PathBuf,
    },
    Sign {
        #[arg(short, long)]
        message: String,
        #[arg(short, long, default_value = "./qwallet")]
        wallet: PathBuf,
    },
    Receive {
        #[arg(short, long, default_value = "bitcoin-testnet4")]
        network: String,
        #[arg(short, long, default_value = "./qwallet")]
        wallet: PathBuf,
    },
    Verify {
        #[arg(short, long)]
        message: String,
        #[arg(short, long)]
        signature: String,
        #[arg(short = 'k', long)]
        public_key: String,
    },
    Balance {
        #[arg(short, long, default_value = "bitcoin-testnet4")]
        network: String,
        #[arg(short, long, default_value = "./qwallet")]
        wallet: PathBuf,
    },
    Send {
        #[arg(short, long, default_value = "bitcoin-testnet4")]
        network: String,
        #[arg(short, long, default_value = "./qwallet")]
        wallet: PathBuf,
        #[arg(short, long)]
        to: String,
        #[arg(short, long)]
        amount: u128,
        #[arg(short, long)]
        fee: u128,
        #[arg(long)]
        confirm: bool,
        /// BTQ only: 'auto', 'p2mr' or 'p2wpkh'. Default: auto.
        #[arg(long)]
        from: Option<String>,
    },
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
    if let Err(e) = run(cli) {
        eprintln!("❌ Error: {}", e);
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Commands::Init { out_dir } => cmd_init::run(out_dir),
        Commands::Address { network, wallet } => cmd_address::run(network, wallet),
        Commands::Sign { message, wallet } => cmd_sign::run(message, wallet),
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
        } => cmd_send::run(network, wallet, to, amount, fee, confirm, from),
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

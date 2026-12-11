//! Compra de multiplicadores y consulta de estado.
//!
//! ```text
//! multiplier-buyer buy --multiplier 10 --btq-address tbtq1z... \
//!   --authorization auth.json --keypair ~/.config/solana/id.json \
//!   --treasury-ata <ATA de la tesorería> [--dry-run]
//!
//! multiplier-buyer status --btq-address tbtq1z...
//! multiplier-buyer init-counter --btq-address tbtq1z... --keypair ...
//! ```

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use multiplier_buyer::{
    build_purchase_instructions, config_pda, decode_status, multiplier_pda, AuthorizationFile,
    DEFAULT_PROGRAM_ID,
};
use solana_client::rpc_client::RpcClient;
use solana_sdk::{
    commitment_config::CommitmentConfig,
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{read_keypair_file, Signer},
    transaction::Transaction,
};
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Parser)]
#[command(
    name = "multiplier-buyer",
    version,
    about = "Multiplicadores de puntos x3/x5/x10/x20"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Compra o renueva usando la autorización emitida por `points-backend authorize`.
    Buy {
        /// 3, 5, 10 o 20
        #[arg(long)]
        multiplier: u8,
        #[arg(long)]
        btq_address: String,
        /// JSON de `points-backend authorize`.
        #[arg(long)]
        authorization: PathBuf,
        /// Keypair Solana que paga (y firma) la compra.
        #[arg(long)]
        keypair: PathBuf,
        /// ATA de tesorería (authority = PDA `treasury_authority`).
        #[arg(long)]
        treasury_ata: String,
        #[arg(long, default_value = "https://api.devnet.solana.com")]
        rpc: String,
        #[arg(long, default_value = DEFAULT_PROGRAM_ID)]
        program_id: String,
        #[arg(long, default_value = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU")]
        usdc_mint: String,
        /// Construye y valida la transacción sin enviarla.
        #[arg(long)]
        dry_run: bool,
    },
    /// Estado on-chain del multiplicador de una dirección BTQ.
    Status {
        #[arg(long)]
        btq_address: String,
        #[arg(long, default_value = "https://api.devnet.solana.com")]
        rpc: String,
        #[arg(long, default_value = DEFAULT_PROGRAM_ID)]
        program_id: String,
    },
    /// Crea el PointCounter de una dirección BTQ (una sola vez).
    InitCounter {
        #[arg(long)]
        btq_address: String,
        #[arg(long)]
        keypair: PathBuf,
        #[arg(long, default_value = "https://api.devnet.solana.com")]
        rpc: String,
        #[arg(long, default_value = DEFAULT_PROGRAM_ID)]
        program_id: String,
        #[arg(long)]
        dry_run: bool,
    },
    /// Rota la clave Ed25519 del backend (solo admin). Invalida al instante
    /// las autorizaciones firmadas con la clave anterior.
    RotateSigner {
        #[arg(long)]
        keypair: PathBuf,
        /// Pubkey Ed25519 nueva en hex (32 B).
        #[arg(long)]
        new_signer_hex: String,
        #[arg(long, default_value = "https://api.devnet.solana.com")]
        rpc: String,
        #[arg(long, default_value = DEFAULT_PROGRAM_ID)]
        program_id: String,
        #[arg(long)]
        dry_run: bool,
    },
    /// Imprime las PDAs del programa (config, tesorería, contador, multiplicador).
    Pda {
        #[arg(long, default_value = DEFAULT_PROGRAM_ID)]
        program_id: String,
        /// Mint USDC para calcular la ATA de tesorería.
        #[arg(long)]
        usdc_mint: Option<String>,
        /// Dirección BTQ para calcular el contador y el registro de multiplicador.
        #[arg(long)]
        btq_address: Option<String>,
    },
    /// Inicializa la configuración global (solo admin, una vez).
    InitConfig {
        #[arg(long)]
        keypair: PathBuf,
        #[arg(long)]
        usdc_mint: String,
        #[arg(long)]
        treasury_ata: String,
        /// Pubkey Ed25519 del backend (64 hex) que firmará incrementos y compras.
        #[arg(long)]
        backend_signer_hex: String,
        #[arg(long, default_value = "https://api.devnet.solana.com")]
        rpc: String,
        #[arg(long, default_value = DEFAULT_PROGRAM_ID)]
        program_id: String,
        #[arg(long)]
        dry_run: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Buy {
            multiplier,
            btq_address,
            authorization,
            keypair,
            treasury_ata,
            rpc,
            program_id,
            usdc_mint,
            dry_run,
        } => buy(
            multiplier,
            btq_address,
            authorization,
            keypair,
            treasury_ata,
            rpc,
            program_id,
            usdc_mint,
            dry_run,
        ),
        Cmd::Status {
            btq_address,
            rpc,
            program_id,
        } => status(btq_address, rpc, program_id),
        Cmd::InitCounter {
            btq_address,
            keypair,
            rpc,
            program_id,
            dry_run,
        } => init_counter(btq_address, keypair, rpc, program_id, dry_run),
        Cmd::RotateSigner {
            keypair,
            new_signer_hex,
            rpc,
            program_id,
            dry_run,
        } => rotate_signer(keypair, new_signer_hex, rpc, program_id, dry_run),
        Cmd::Pda {
            program_id,
            usdc_mint,
            btq_address,
        } => pda(program_id, usdc_mint, btq_address),
        Cmd::InitConfig {
            keypair,
            usdc_mint,
            treasury_ata,
            backend_signer_hex,
            rpc,
            program_id,
            dry_run,
        } => init_config(
            keypair,
            usdc_mint,
            treasury_ata,
            backend_signer_hex,
            rpc,
            program_id,
            dry_run,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn buy(
    multiplier: u8,
    btq_address: String,
    authorization: PathBuf,
    keypair: PathBuf,
    treasury_ata: String,
    rpc_url: String,
    program_id: String,
    usdc_mint: String,
    dry_run: bool,
) -> Result<()> {
    if !matches!(multiplier, 3 | 5 | 10 | 20) {
        return Err(anyhow!("multiplier debe ser 3, 5, 10 o 20"));
    }

    let auth: AuthorizationFile = serde_json::from_str(
        &std::fs::read_to_string(&authorization)
            .with_context(|| format!("leyendo {}", authorization.display()))?,
    )
    .context("parseando authorization")?;

    if auth.btq_address != btq_address || auth.multiplier != multiplier {
        return Err(anyhow!(
            "la autorización es para {} x{} y se pidió {} x{}",
            auth.btq_address,
            auth.multiplier,
            btq_address,
            multiplier
        ));
    }

    let program_id = Pubkey::from_str(&program_id)?;
    let usdc_mint = Pubkey::from_str(&usdc_mint)?;
    let treasury_usdc_ata = Pubkey::from_str(&treasury_ata)?;
    let user = read_keypair_file(&keypair).map_err(|e| anyhow!("keypair: {}", e))?;

    let user_usdc_ata =
        spl_associated_token_account::get_associated_token_address(&user.pubkey(), &usdc_mint);

    let challenge: [u8; 32] = hex::decode(&auth.challenge_hex)
        .context("challenge_hex no es hex")?
        .try_into()
        .map_err(|_| anyhow!("challenge_hex debe ser 32 bytes"))?;

    let ed25519_data = hex::decode(&auth.ed25519_instruction_data_hex)
        .context("ed25519_instruction_data_hex no es hex")?;

    let ixs = build_purchase_instructions(
        program_id,
        usdc_mint,
        treasury_usdc_ata,
        user.pubkey(),
        user_usdc_ata,
        &btq_address,
        multiplier,
        challenge,
        auth.nonce,
        ed25519_data,
    );

    let rpc = RpcClient::new_with_commitment(rpc_url.clone(), CommitmentConfig::confirmed());
    let blockhash = rpc.get_latest_blockhash().context("get_latest_blockhash")?;
    let tx = Transaction::new_signed_with_payer(&ixs, Some(&user.pubkey()), &[&user], blockhash);

    if dry_run {
        println!(
            "{}",
            serde_json::json!({
                "dry_run": true,
                "rpc": rpc_url,
                "program_id": program_id.to_string(),
                "btq_address": btq_address,
                "multiplier": multiplier,
                "price_usdc_units": auth.price_usdc_units,
                "instructions": ixs.len(),
                "tx_bytes": bincode_len(&tx)?,
                "message": auth.ed25519_message,
            })
        );
        return Ok(());
    }

    let signature = rpc
        .send_and_confirm_transaction(&tx)
        .context("send_and_confirm_transaction")?;
    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "tx": signature.to_string(),
            "btq_address": btq_address,
            "multiplier": multiplier,
            "price_usdc_units": auth.price_usdc_units,
        })
    );
    Ok(())
}

fn bincode_len(tx: &Transaction) -> Result<usize> {
    Ok(bincode::serialized_size(tx)? as usize)
}

fn status(btq_address: String, rpc_url: String, program_id: String) -> Result<()> {
    let program_id = Pubkey::from_str(&program_id)?;
    let pda = multiplier_pda(&program_id, &btq_address);
    let rpc = RpcClient::new_with_commitment(rpc_url, CommitmentConfig::confirmed());
    let now = chrono::Utc::now().timestamp();

    match rpc.get_account(&pda) {
        Ok(account) => match decode_status(&account.data, now) {
            Some(s) => println!("{}", serde_json::to_string_pretty(&s)?),
            None => {
                return Err(anyhow!(
                    "la cuenta {} no tiene el layout de MultiplierRecord ({} B)",
                    pda,
                    account.data.len()
                ))
            }
        },
        Err(_) => println!(
            "{}",
            serde_json::json!({
                "btq_address": btq_address,
                "pda": pda.to_string(),
                "multiplier": 1,
                "effective_multiplier": 1,
                "note": "sin registro de multiplicador; aplica x1",
                "now_unix": now,
            })
        ),
    }
    Ok(())
}

fn init_counter(
    btq_address: String,
    keypair: PathBuf,
    rpc_url: String,
    program_id: String,
    dry_run: bool,
) -> Result<()> {
    let program_id = Pubkey::from_str(&program_id)?;
    let authority = read_keypair_file(&keypair).map_err(|e| anyhow!("keypair: {}", e))?;
    let counter = Pubkey::find_program_address(
        &[
            b"points",
            points_core::record::hash_btq_address(&btq_address).as_ref(),
        ],
        &program_id,
    )
    .0;

    let ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(authority.pubkey(), true),
            AccountMeta::new(counter, false),
            AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
        ],
        data: points_core::ix::init_counter_data(
            &btq_address,
            points_core::record::hash_btq_address(&btq_address),
        ),
    };

    let rpc = RpcClient::new_with_commitment(rpc_url, CommitmentConfig::confirmed());
    let blockhash = rpc.get_latest_blockhash()?;
    let tx = Transaction::new_signed_with_payer(
        &[ix],
        Some(&authority.pubkey()),
        &[&authority],
        blockhash,
    );

    if dry_run {
        println!(
            "{}",
            serde_json::json!({
                "dry_run": true,
                "counter": counter.to_string(),
                "config": config_pda(&program_id).to_string(),
            })
        );
        return Ok(());
    }

    let sig = rpc.send_and_confirm_transaction(&tx)?;
    println!(
        "{}",
        serde_json::json!({ "ok": true, "tx": sig.to_string(), "counter": counter.to_string() })
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn init_config(
    keypair: PathBuf,
    usdc_mint: String,
    treasury_ata: String,
    backend_signer_hex: String,
    rpc_url: String,
    program_id: String,
    dry_run: bool,
) -> Result<()> {
    let program_id = Pubkey::from_str(&program_id)?;
    let admin = read_keypair_file(&keypair).map_err(|e| anyhow!("keypair: {}", e))?;

    let backend_signer: [u8; 32] = hex::decode(&backend_signer_hex)
        .context("backend_signer_hex no es hex")?
        .try_into()
        .map_err(|_| anyhow!("backend_signer_hex debe ser 32 bytes (64 hex)"))?;

    let table = points_core::tiers::TierTable::DEFAULT;
    table
        .validate()
        .map_err(|e| anyhow!("tabla de tiers inválida: {}", e))?;

    let data = points_core::ix::initialize_config_data(
        backend_signer,
        Pubkey::from_str(&usdc_mint)?.to_bytes(),
        Pubkey::from_str(&treasury_ata)?.to_bytes(),
        table.price_x3,
        table.ttl_x3_secs,
        table.price_x5,
        table.ttl_x5_secs,
        table.price_x10,
        table.ttl_x10_secs,
        table.price_x20,
        table.ttl_x20_secs,
    );

    let ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(config_pda(&program_id), false),
            AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
        ],
        data,
    };

    let rpc = RpcClient::new_with_commitment(rpc_url, CommitmentConfig::confirmed());
    let blockhash = rpc.get_latest_blockhash()?;
    let tx = Transaction::new_signed_with_payer(&[ix], Some(&admin.pubkey()), &[&admin], blockhash);

    if dry_run {
        println!(
            "{}",
            serde_json::json!({
                "dry_run": true,
                "config": config_pda(&program_id).to_string(),
                "tiers": table.all().iter().map(|t| serde_json::json!({
                    "multiplier": t.multiplier,
                    "price_usdc_units": t.price_usdc_units,
                    "ttl_secs": t.ttl_secs,
                })).collect::<Vec<_>>(),
            })
        );
        return Ok(());
    }

    let sig = rpc.send_and_confirm_transaction(&tx)?;
    println!(
        "{}",
        serde_json::json!({ "ok": true, "tx": sig.to_string(), "config": config_pda(&program_id).to_string() })
    );
    Ok(())
}

fn rotate_signer(
    keypair: PathBuf,
    new_signer_hex: String,
    rpc_url: String,
    program_id: String,
    dry_run: bool,
) -> Result<()> {
    let program_id = Pubkey::from_str(&program_id)?;
    let admin = read_keypair_file(&keypair).map_err(|e| anyhow!("keypair: {}", e))?;
    let new_signer: [u8; 32] = hex::decode(new_signer_hex.trim())
        .context("new_signer_hex no es hex")?
        .try_into()
        .map_err(|_| anyhow!("new_signer_hex debe ser 32 bytes (64 hex)"))?;

    let ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(config_pda(&program_id), false),
        ],
        data: points_core::ix::update_backend_signer_data(new_signer),
    };

    if dry_run {
        println!(
            "{}",
            serde_json::json!({
                "dry_run": true,
                "config": config_pda(&program_id).to_string(),
                "new_signer_hex": hex::encode(new_signer),
            })
        );
        return Ok(());
    }

    let rpc = RpcClient::new_with_commitment(rpc_url, CommitmentConfig::confirmed());
    let blockhash = rpc.get_latest_blockhash()?;
    let tx = Transaction::new_signed_with_payer(&[ix], Some(&admin.pubkey()), &[&admin], blockhash);
    let sig = rpc.send_and_confirm_transaction(&tx)?;
    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "tx": sig.to_string(),
            "config": config_pda(&program_id).to_string(),
            "new_signer_hex": hex::encode(new_signer),
        })
    );
    Ok(())
}

fn pda(program_id: String, usdc_mint: Option<String>, btq_address: Option<String>) -> Result<()> {
    let program_id = Pubkey::from_str(&program_id)?;
    let treasury_authority = multiplier_buyer::treasury_authority_pda(&program_id);

    let mut out = serde_json::json!({
        "program_id": program_id.to_string(),
        "config": config_pda(&program_id).to_string(),
        "treasury_authority": treasury_authority.to_string(),
    });

    if let Some(mint) = usdc_mint {
        let mint = Pubkey::from_str(&mint)?;
        out["usdc_mint"] = mint.to_string().into();
        out["treasury_usdc_ata"] =
            spl_associated_token_account::get_associated_token_address(&treasury_authority, &mint)
                .to_string()
                .into();
    }

    if let Some(btq) = btq_address {
        out["btq_address"] = btq.clone().into();
        out["counter"] = Pubkey::find_program_address(
            &[
                b"points",
                points_core::record::hash_btq_address(&btq).as_ref(),
            ],
            &program_id,
        )
        .0
        .to_string()
        .into();
        out["multiplier"] = multiplier_buyer::multiplier_pda(&program_id, &btq)
            .to_string()
            .into();
    }

    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

//! Construcción de la transacción de compra y lectura del estado del
//! multiplicador. Sin RPC aquí: lo que se puede testear, se testea.

use points_core::record::{self, Record};
use points_core::tiers::SECS_PER_DAY;
use serde::{Deserialize, Serialize};
use solana_sdk::instruction::{AccountMeta, Instruction};
use solana_sdk::pubkey::Pubkey;
use solana_sdk::sysvar;
use std::str::FromStr;

/// Id generado por `anchor keys sync` (keypair en `target/deploy/`).
pub const DEFAULT_PROGRAM_ID: &str = "GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb";
pub const CONFIG_SEED: &[u8] = b"config";
pub const MULTIPLIER_SEED: &[u8] = b"multiplier";
pub const TREASURY_AUTHORITY_SEED: &[u8] = b"treasury_authority";

pub fn ed25519_program_id() -> Pubkey {
    Pubkey::from_str("Ed25519SigVerify111111111111111111111111111").unwrap()
}

pub fn config_pda(program_id: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[CONFIG_SEED], program_id).0
}

pub fn treasury_authority_pda(program_id: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[TREASURY_AUTHORITY_SEED], program_id).0
}

pub fn multiplier_pda(program_id: &Pubkey, btq_address: &str) -> Pubkey {
    let hash = record::hash_btq_address(btq_address);
    Pubkey::find_program_address(&[MULTIPLIER_SEED, hash.as_ref()], program_id).0
}

/// Cuentas de `purchase_multiplier`, en el mismo orden que el `#[derive(Accounts)]`.
#[allow(clippy::too_many_arguments)]
pub fn build_purchase_instructions(
    program_id: Pubkey,
    usdc_mint: Pubkey,
    treasury_usdc_ata: Pubkey,
    user: Pubkey,
    user_usdc_ata: Pubkey,
    btq_address: &str,
    multiplier: u8,
    challenge_hex: [u8; 32],
    nonce: u64,
    ed25519_ix_data: Vec<u8>,
) -> Vec<Instruction> {
    let hash = record::hash_btq_address(btq_address);

    let auth = Instruction {
        program_id: ed25519_program_id(),
        accounts: vec![],
        data: ed25519_ix_data,
    };

    let purchase = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(user, true),
            AccountMeta::new_readonly(config_pda(&program_id), false),
            AccountMeta::new_readonly(usdc_mint, false),
            AccountMeta::new(user_usdc_ata, false),
            AccountMeta::new(treasury_usdc_ata, false),
            AccountMeta::new_readonly(treasury_authority_pda(&program_id), false),
            AccountMeta::new(multiplier_pda(&program_id, btq_address), false),
            AccountMeta::new_readonly(sysvar::instructions::id(), false),
            AccountMeta::new_readonly(spl_token_program_id(), false),
            AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
        ],
        data: points_core::ix::purchase_multiplier_data(
            btq_address,
            hash,
            multiplier,
            challenge_hex,
            nonce,
        ),
    };

    vec![auth, purchase]
}

pub fn spl_token_program_id() -> Pubkey {
    Pubkey::from_str("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA").unwrap()
}

/// Estado legible del multiplicador.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiplierStatus {
    pub btq_address: String,
    pub multiplier: u8,
    pub purchased_at: i64,
    pub expires_at: i64,
    pub amount_paid_usdc_units: u64,
    pub is_expired: bool,
    pub effective_multiplier: u8,
    pub days_remaining: i64,
    pub last_challenge_hex: String,
}

/// Decodifica la cuenta on-chain (bytes con discriminador + padding) usando el
/// layout testeado de `points_core::record`.
pub fn decode_status(account_data: &[u8], now: i64) -> Option<MultiplierStatus> {
    let record = Record::decode(account_data).ok()?;
    let expired = now >= record.expires_at;
    let remaining = record.expires_at - now;
    Some(MultiplierStatus {
        btq_address: record.btq_address,
        multiplier: record.multiplier,
        purchased_at: record.purchased_at,
        expires_at: record.expires_at,
        amount_paid_usdc_units: record.amount_paid,
        is_expired: expired,
        effective_multiplier: if expired { 1 } else { record.multiplier },
        days_remaining: if remaining <= 0 {
            0
        } else {
            remaining / SECS_PER_DAY
        },
        last_challenge_hex: points_core::authz::hex_encode(&record.last_challenge_hex),
    })
}

/// Resumen de una autorización emitida por el backend (`authorize`).
#[derive(Debug, Clone, Deserialize)]
pub struct AuthorizationFile {
    pub btq_address: String,
    pub multiplier: u8,
    pub challenge_hex: String,
    pub nonce: u64,
    pub price_usdc_units: u64,
    pub ed25519_instruction_data_hex: String,
    pub ed25519_message: String,
}

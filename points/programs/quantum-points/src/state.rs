//! Cuentas on-chain. Los layouts están fijados y verificados por
//! `points_core::record` (bytes exactos) y por los `const assert!` de abajo.

use anchor_lang::prelude::*;

/// Configuración global (PDA `["config"]`). 193 B.
#[account]
pub struct Config {
    pub admin: Pubkey,
    /// Pubkey Ed25519 del backend (única autorizada a firmar incrementos y compras).
    pub backend_signer: [u8; 32],
    pub usdc_mint: Pubkey,
    /// ATA de tesorería, cuyo authority es el PDA `["treasury_authority"]`.
    pub treasury_usdc_ata: Pubkey,

    pub price_x3: u64,
    pub ttl_x3_secs: i64,
    pub price_x5: u64,
    pub ttl_x5_secs: i64,
    pub price_x10: u64,
    pub ttl_x10_secs: i64,
    pub price_x20: u64,
    pub ttl_x20_secs: i64,

    pub bump: u8,
}

impl Config {
    pub const LEN: usize = 32 + 32 + 32 + 32 + 8 + 8 + 8 + 8 + 8 + 8 + 8 + 8 + 1; // 193

    /// Tabla de tiers para las funciones puras de `points_core`.
    pub fn tier_table(&self) -> points_core::TierTable {
        points_core::TierTable {
            price_x3: self.price_x3,
            ttl_x3_secs: self.ttl_x3_secs,
            price_x5: self.price_x5,
            ttl_x5_secs: self.ttl_x5_secs,
            price_x10: self.price_x10,
            ttl_x10_secs: self.ttl_x10_secs,
            price_x20: self.price_x20,
            ttl_x20_secs: self.ttl_x20_secs,
        }
    }
}

/// Contador de puntos por dirección BTQ (PDA `["points", btq_address]`). 158 B.
#[account]
pub struct PointCounter {
    pub authority: Pubkey,
    pub btq_address: String,
    /// Puntos base acumulados (sin multiplicador).
    pub points: u64,
    pub tx_count: u64,
    /// Día UTC (`unix_timestamp / 86_400`) del último reset.
    pub last_reset_day: i64,
    pub daily_tx_count: u8,
    pub last_ip_commitment: [u8; 32],
    pub bump: u8,
}

impl PointCounter {
    pub const LEN: usize = 32 + 4 + 64 + 8 + 8 + 8 + 1 + 32 + 1; // 158
}

/// Multiplicador vigente de una wallet (PDA `["multiplier", sha256(btq)]`). 126 B.
#[account]
pub struct MultiplierRecord {
    pub btq_address: String,
    pub multiplier: u8,
    pub purchased_at: i64,
    pub expires_at: i64,
    pub amount_paid: u64,
    /// Último challenge consumido: bloquea replay de la autorización del backend.
    pub last_challenge_hex: [u8; 32],
    pub bump: u8,
}

impl MultiplierRecord {
    pub const LEN: usize = 4 + 64 + 1 + 8 + 8 + 8 + 32 + 1; // 126

    pub fn record_view(&self) -> points_core::purchase::RecordView {
        points_core::purchase::RecordView {
            multiplier: self.multiplier,
            purchased_at: self.purchased_at,
            expires_at: self.expires_at,
            amount_paid: self.amount_paid,
            last_challenge_hex: self.last_challenge_hex,
        }
    }
}

// Los layouts deben seguir siendo idénticos a los del crate testeado.
const _: () = assert!(Config::LEN == 193);
const _: () = assert!(PointCounter::LEN == 158);
const _: () = assert!(MultiplierRecord::LEN == points_core::record::DATA_LEN);

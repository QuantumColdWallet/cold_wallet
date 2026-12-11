//! Eventos: rastro de auditoría on-chain de cada acreditación y cada compra.

use anchor_lang::prelude::*;

/// Una transacción acreditada.
#[event]
pub struct PointsIncremented {
    pub btq_address: String,
    pub points: u64,
    pub total_points: u64,
    pub tx_count: u64,
    pub day_utc: i64,
    pub daily_tx_count: u8,
    pub ip_commitment: [u8; 32],
    pub nonce: u64,
}

/// Compra o renovación de multiplicador. Incluye challenge y nonce para que el
/// comprador pueda probar el binding con la autorización del backend.
#[event]
pub struct PurchaseAttestation {
    pub btq_address: String,
    pub multiplier: u8,
    pub challenge_hex: [u8; 32],
    pub nonce: u64,
    pub amount_paid_usdc_units: u64,
    pub purchased_at: i64,
    pub expires_at: i64,
    pub extended: bool,
    pub backend_signer: [u8; 32],
}

//! Serialización de los `data` de instrucción del programa Anchor.
//!
//! Cualquier cliente (Rust, JS, el CLI de la cartera) puede construir la
//! transacción sin depender de `solana-sdk`: el formato es el discriminador de
//! 8 bytes seguido de los argumentos en Borsh.
//!
//! El discriminador es `sha256("global:<nombre_ix>")[..8]`, la regla de Anchor.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

pub const IX_PURCHASE_MULTIPLIER: &str = "purchase_multiplier";
pub const IX_INCREMENT_POINTS: &str = "increment_points";
pub const IX_INIT_COUNTER: &str = "init_counter";
pub const IX_INITIALIZE_CONFIG: &str = "initialize_config";
pub const IX_UPDATE_BACKEND_SIGNER: &str = "update_backend_signer";

/// Discriminador Anchor de una instrucción.
pub fn anchor_discriminator(ix_name: &str) -> [u8; 8] {
    let mut hasher = Sha256::new();
    hasher.update(b"global:");
    hasher.update(ix_name.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

fn push_borsh_string(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

/// `purchase_multiplier(btq_address, btq_hash, multiplier, challenge_hex, nonce)`.
pub fn purchase_multiplier_data(
    btq_address: &str,
    btq_hash: [u8; 32],
    multiplier: u8,
    challenge_hex: [u8; 32],
    nonce: u64,
) -> Vec<u8> {
    let mut out = anchor_discriminator(IX_PURCHASE_MULTIPLIER).to_vec();
    push_borsh_string(&mut out, btq_address);
    out.extend_from_slice(&btq_hash);
    out.push(multiplier);
    out.extend_from_slice(&challenge_hex);
    out.extend_from_slice(&nonce.to_le_bytes());
    out
}

/// `increment_points(points, ip_commitment, nonce)`.
pub fn increment_points_data(points: u64, ip_commitment: [u8; 32], nonce: u64) -> Vec<u8> {
    let mut out = anchor_discriminator(IX_INCREMENT_POINTS).to_vec();
    out.extend_from_slice(&points.to_le_bytes());
    out.extend_from_slice(&ip_commitment);
    out.extend_from_slice(&nonce.to_le_bytes());
    out
}

/// `init_counter(btq_address, btq_hash)`.
///
/// `btq_hash = sha256(btq_address)` es la semilla del PDA: una dirección P2MR
/// ocupa ~58 B y **una semilla de PDA no puede pasar de 32 B**, así que la
/// dirección no puede usarse directamente como seed.
pub fn init_counter_data(btq_address: &str, btq_hash: [u8; 32]) -> Vec<u8> {
    let mut out = anchor_discriminator(IX_INIT_COUNTER).to_vec();
    push_borsh_string(&mut out, btq_address);
    out.extend_from_slice(&btq_hash);
    out
}

/// `initialize_config(backend_signer, usdc_mint, treasury_usdc_ata, 4 × (price, ttl))`.
#[allow(clippy::too_many_arguments)]
pub fn initialize_config_data(
    backend_signer: [u8; 32],
    usdc_mint: [u8; 32],
    treasury_usdc_ata: [u8; 32],
    price_x3: u64,
    ttl_x3_secs: i64,
    price_x5: u64,
    ttl_x5_secs: i64,
    price_x10: u64,
    ttl_x10_secs: i64,
    price_x20: u64,
    ttl_x20_secs: i64,
) -> Vec<u8> {
    let mut out = anchor_discriminator(IX_INITIALIZE_CONFIG).to_vec();
    out.extend_from_slice(&backend_signer);
    out.extend_from_slice(&usdc_mint);
    out.extend_from_slice(&treasury_usdc_ata);
    for (price, ttl) in [
        (price_x3, ttl_x3_secs),
        (price_x5, ttl_x5_secs),
        (price_x10, ttl_x10_secs),
        (price_x20, ttl_x20_secs),
    ] {
        out.extend_from_slice(&price.to_le_bytes());
        out.extend_from_slice(&ttl.to_le_bytes());
    }
    out
}

/// `update_backend_signer(new_signer)`.
pub fn update_backend_signer_data(new_signer: [u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 32);
    out.extend_from_slice(&anchor_discriminator(IX_UPDATE_BACKEND_SIGNER));
    out.extend_from_slice(&new_signer);
    out
}

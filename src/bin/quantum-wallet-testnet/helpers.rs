//! Shared helpers for CLI commands.

use std::fs;
use std::path::Path;

pub const SEED_LEN: usize = 48;

pub fn load_seed_from_wallet(wallet: &Path) -> Result<[u8; SEED_LEN], String> {
    let seed_path = wallet.join("pq_seed.hex");
    if !seed_path.exists() {
        return Err(format!(
            "Seed file not found: {}. Did you run `init` first?",
            seed_path.display()
        ));
    }
    let seed_hex = fs::read_to_string(&seed_path)
        .map_err(|e| format!("Failed to read {}: {}", seed_path.display(), e))?;
    let trimmed = seed_hex.trim();
    if trimmed.is_empty() {
        return Err(format!("Seed file {} is empty.", seed_path.display()));
    }
    let seed_bytes = hex::decode(trimmed)
        .map_err(|e| format!("Invalid hex in {}: {}", seed_path.display(), e))?;
    if seed_bytes.len() != SEED_LEN {
        return Err(format!(
            "Invalid seed length in {}: expected {} bytes, got {}.",
            seed_path.display(),
            SEED_LEN,
            seed_bytes.len()
        ));
    }
    let mut seed = [0u8; SEED_LEN];
    seed.copy_from_slice(&seed_bytes);
    Ok(seed)
}

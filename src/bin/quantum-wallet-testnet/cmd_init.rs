//! `qwallet-testnet init`

use std::fs;
use std::io::BufRead;
use std::path::PathBuf;

use quantum_wallet::generate_master_keys;

use crate::helpers::{restrict_permissions, SEED_LEN};

pub fn run(
    out_dir: PathBuf,
    force: bool,
    seed_stdin: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let seed_path = out_dir.join("pq_seed.hex");
    if seed_path.exists() && !force {
        return Err(format!(
            "{} already holds a wallet. Re-run with --force only if you have the old seed backed up: replacing it destroys those funds.",
            out_dir.display()
        )
        .into());
    }

    // Obtener el seed ANTES de crear directorio/archivos: si la entrada es
    // inválida no queremos dejar una wallet a medio crear en disco.
    let seed: [u8; SEED_LEN] = if seed_stdin {
        read_seed_from_stdin()?
    } else {
        let mut s = [0u8; SEED_LEN];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut s);
        s
    };

    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("Cannot create {}: {}", out_dir.display(), e))?;

    let mut rng = rand::thread_rng();
    let keys = generate_master_keys(&seed, &mut rng);

    fs::write(&seed_path, hex::encode(seed))
        .map_err(|e| format!("Cannot write {}: {}", seed_path.display(), e))?;
    restrict_permissions(&seed_path)?;

    let pk_path = out_dir.join("pq_public_key.hex");
    fs::write(&pk_path, hex::encode(keys.pq.public_key_bytes()))
        .map_err(|e| format!("Cannot write {}: {}", pk_path.display(), e))?;

    println!("✅ Wallet created in {}", out_dir.display());
    if seed_stdin {
        println!("   (Seed imported from stdin, not generated)");
    }
    println!();
    println!("   Secret file: {}  (never share it)", seed_path.display());
    println!("   Public file: {}", pk_path.display());
    let public_key = hex::encode(keys.pq.public_key_bytes());
    println!(
        "   PQ public key: {}...{}  (full key: `qwallet-testnet address`)",
        &public_key[..16],
        &public_key[public_key.len() - 8..]
    );
    println!();
    println!("⚠️  Back up the secret file offline. Anyone with it owns the funds.");
    println!();
    println!("Next steps:");
    println!(
        "   1. Get an address:  qwallet-testnet receive --wallet {}",
        out_dir.display()
    );
    println!("   2. Ask for test coins in the faucet listed by `qwallet-testnet networks`.");
    println!(
        "   3. Check the balance: qwallet-testnet balance --wallet {}",
        out_dir.display()
    );
    Ok(())
}

/// Lee **una línea** por stdin con 96 hex chars (48 bytes). Acepta un `\n`
/// final opcional. El seed nunca se acepta por argv: sería visible en `ps`.
///
/// Se lee una línea y no hasta EOF a propósito: quien escribe puede mantener el
/// pipe abierto (p. ej. la GUI, que reutiliza el hijo para matarlo si expira),
/// y `read_to_string` se bloquearía esperando un EOF que nunca llega.
fn read_seed_from_stdin() -> Result<[u8; SEED_LEN], Box<dyn std::error::Error>> {
    let stdin = std::io::stdin();
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    parse_seed_hex(&line)
}

/// Valida longitud y alfabeto antes de decodificar, y devuelve los 48 bytes.
fn parse_seed_hex(raw: &str) -> Result<[u8; SEED_LEN], Box<dyn std::error::Error>> {
    let trimmed = raw.trim();
    if trimmed.len() != SEED_LEN * 2 {
        return Err(format!(
            "seed must be {} hex chars ({} bytes), got {}",
            SEED_LEN * 2,
            SEED_LEN,
            trimmed.len()
        )
        .into());
    }
    if !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("seed must be ASCII hex (0-9, a-f)".into());
    }
    let bytes = hex::decode(trimmed)?;
    bytes
        .try_into()
        .map_err(|_| format!("seed must be {} bytes", SEED_LEN).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_seed_with_trailing_newline() {
        let hex_seed = "ab".repeat(48);
        let seed = parse_seed_hex(&format!("{hex_seed}\n")).expect("parse");
        assert_eq!(seed.len(), SEED_LEN);
        assert_eq!(seed[0], 0xab);
        assert_eq!(seed[SEED_LEN - 1], 0xab);
    }

    #[test]
    fn accepts_uppercase_hex() {
        assert!(parse_seed_hex(&"AB".repeat(48)).is_ok());
    }

    #[test]
    fn rejects_wrong_length() {
        assert!(parse_seed_hex("").is_err());
        assert!(parse_seed_hex("abc").is_err());
        assert!(parse_seed_hex(&"ab".repeat(47)).is_err());
        assert!(parse_seed_hex(&"ab".repeat(49)).is_err());
    }

    #[test]
    fn rejects_non_hex() {
        assert!(parse_seed_hex(&"zz".repeat(48)).is_err());
    }
}

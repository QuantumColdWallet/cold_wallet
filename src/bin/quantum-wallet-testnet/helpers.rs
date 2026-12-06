//! Shared helpers for CLI commands.

use std::fs;
use std::io::{IsTerminal, Write};
use std::path::Path;

use crate::i18n::{t, Lang};

pub const SEED_LEN: usize = 48;

pub fn load_seed_from_wallet(wallet: &Path) -> Result<[u8; SEED_LEN], String> {
    let seed_path = wallet.join("pq_seed.hex");
    if !seed_path.exists() {
        return Err(format!(
            "Seed file not found: {}. Run `qwallet-testnet init --out-dir {}` first, or pass --wallet <dir>.",
            seed_path.display(),
            wallet.display()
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

/// True when both stdin and stdout are terminals, i.e. we can ask questions.
pub fn is_interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// Prints a prompt and reads one trimmed line from stdin.
pub fn ask(lang: Lang, en: &'static str, es: &'static str) -> Result<String, String> {
    print!("{} ", t(lang, en, es));
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line.trim().to_string())
}

/// Asks a question and returns `default` when the user just presses Enter.
pub fn ask_default(
    lang: Lang,
    en: &'static str,
    es: &'static str,
    default: &str,
) -> Result<String, String> {
    print!("{} [{}] ", t(lang, en, es), default);
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        Ok(default.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

/// Yes/no question; `default_yes` decides what Enter means.
pub fn confirm(
    lang: Lang,
    en: &'static str,
    es: &'static str,
    default_yes: bool,
) -> Result<bool, String> {
    loop {
        let answer = ask(lang, en, es)?.to_lowercase();
        if answer.is_empty() {
            return Ok(default_yes);
        }
        match answer.as_str() {
            "y" | "yes" | "s" | "si" | "sí" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => println!("{}", t(lang, "[y/n]", "[s/n]")),
        }
    }
}

/// Numbered choice; returns the 0-based index. Enter picks `default`.
pub fn choose(
    lang: Lang,
    en: &'static str,
    es: &'static str,
    options: &[&str],
    default: usize,
) -> Result<usize, String> {
    println!("{}", t(lang, en, es));
    for (i, option) in options.iter().enumerate() {
        println!("  {}) {}", i + 1, option);
    }
    loop {
        let raw = ask_default(
            lang,
            "Choose a number:",
            "Elige un número:",
            &(default + 1).to_string(),
        )?;
        match raw.parse::<usize>() {
            Ok(n) if n >= 1 && n <= options.len() => return Ok(n - 1),
            _ => println!(
                "{}",
                t(
                    lang,
                    "Invalid option, try again.",
                    "Opción inválida, inténtalo de nuevo."
                )
            ),
        }
    }
}

/// Restricts a file to its owner on Unix. No-op elsewhere.
pub fn restrict_permissions(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

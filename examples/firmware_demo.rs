//! Quantum Wallet Cold Wallet Firmware Demo
//!
//! This example demonstrates the complete workflow of the Quantum Wallet
//! firmware running on an air-gapped device with a secure element.
//!
//! Workflow:
//! 1. Initialize SE and generate wallet
//! 2. Create tetrahedral backup
//! 3. Sign a transaction
//! 4. Simulate QR display

use quantum_wallet::se::{
    se_create_backup, se_initialize_wallet, se_sign_transaction, SeConfig, SoftwareSe,
};
use quantum_wallet::shamir;

/// Simulates the main firmware loop of the cold wallet.
fn main() {
    println!("========================================");
    println!("  Quantum Wallet Firmware v0.4.0");
    println!("  Post-Quantum Secure Element Demo");
    println!("========================================\n");

    // Step 1: Initialize the secure element
    println!("[1/5] Initializing Secure Element...");
    let mut se = SoftwareSe::new();
    let config = SeConfig {
        lock_after_config: false, // Don't lock for demo
        ..SeConfig::default()
    };

    let wallet = match se_initialize_wallet(&mut se, &config) {
        Ok(w) => {
            println!("  ✓ Wallet initialized successfully");
            println!("  Device ID: {:02x?}", w.device_id);
            println!(
                "  Public Key (first 32 bytes): {:02x?}...",
                &w.public_key[..32.min(w.public_key.len())]
            );
            w
        }
        Err(e) => {
            eprintln!("  ✗ Failed to initialize wallet: {}", e);
            return;
        }
    };

    // Step 2: Create tetrahedral backup
    println!("\n[2/5] Creating Tetrahedral Backup...");
    let mut rng = rand::thread_rng();
    let shares = match se_create_backup(&mut se, &mut rng) {
        Ok(s) => {
            println!("  ✓ Backup created successfully");
            println!("  Share 1 (x=1): {} bytes", s[0].data.len());
            println!("  Share 2 (x=2): {} bytes", s[1].data.len());
            println!("  Share 3 (x=3): {} bytes", s[2].data.len());
            println!("  Share 4 (x=4): {} bytes", s[3].data.len());
            s
        }
        Err(e) => {
            eprintln!("  ✗ Failed to create backup: {}", e);
            return;
        }
    };

    // Verify backup integrity
    println!("\n[3/5] Verifying Backup Integrity...");
    if let Some(recovered) = shamir::combine(&shares) {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(&recovered);
        let recovered_hash: [u8; 32] = hasher.finalize().into();

        if recovered_hash == wallet.verification_hash {
            println!("  ✓ Backup verified successfully");
            println!("  Hash matches: {:02x?}...", &recovered_hash[..8]);
        } else {
            eprintln!("  ✗ Backup verification failed: hash mismatch");
            return;
        }
    } else {
        eprintln!("  ✗ Failed to reconstruct secret from shares");
        return;
    }

    // Step 4: Sign a test transaction
    println!("\n[4/5] Signing Test Transaction...");
    let transaction = b"transfer 100 units to 0x7aBc...";

    match se_sign_transaction(&mut se, transaction) {
        Ok(signature) => {
            println!("  ✓ Transaction signed successfully");
            println!("  Signature size: {} bytes", signature.len());
            println!(
                "  Signature (first 32 bytes): {:02x?}...",
                &signature[..32.min(signature.len())]
            );

            simulate_qr_display(&signature);
        }
        Err(e) => {
            eprintln!("  ✗ Failed to sign transaction: {}", e);
            return;
        }
    };

    // Step 5: Display wallet status
    println!("\n[5/5] Wallet Status:");
    println!("  Status: Active");
    println!("  Security Level: NIST PQ-5 (ML-DSA-87)");
    println!("  Backup: Tetrahedral 4-of-4");
    println!("  SE: Initialized and operational");

    println!("\n========================================");
    println!("  Demo completed successfully!");
    println!("  Ready for deployment.");
    println!("========================================");
}

/// Simulates displaying a QR code on the device screen.
fn simulate_qr_display(data: &[u8]) {
    let qr_data = base64_encode(data);
    println!("\n  [QR Code Display]");
    println!("  ┌─────────────────────────────────────┐");
    println!("  │ ██▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄██ │");
    println!("  │ ██ QR: {:<28} ██ │", &qr_data[..28.min(qr_data.len())]);
    println!("  │ ██▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀██ │");
    println!("  └─────────────────────────────────────┘");
}

/// Simple base64 encoding (no external dependency).
fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();
    let chunks = data.chunks(3);

    for chunk in chunks {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        result.push(CHARS[((triple >> 18) & 0x3F) as usize] as char);
        result.push(CHARS[((triple >> 12) & 0x3F) as usize] as char);

        if chunk.len() > 1 {
            result.push(CHARS[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }

        if chunk.len() > 2 {
            result.push(CHARS[(triple & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
    }

    result
}

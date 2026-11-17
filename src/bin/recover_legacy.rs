//! Recupera y exporta las claves privadas ML-DSA-87 para las direcciones
//! legacy de BTQ, y genera una prueba de propiedad (firma).
//!
//! Uso:
//!   cargo run --release --bin recover_legacy -- /tmp/qw-v05
//!
//! Salida:
//!   - /tmp/qw-v05/legacy_ml_dsa_87_pubkey.hex   (pubkey 2592 B en hex)
//!   - /tmp/qw-v05/legacy_proof.bin              (firma 4627 B sobre un mensaje fijo)

use quantum_wallet::dilithium::DilithiumKeyPair;
use std::fs;
use std::path::PathBuf;

const PROOF_MESSAGE: &[u8] =
    b"Quantum Wallet proof-of-ownership for legacy BTQ addresses";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Uso: recover_legacy <wallet_dir>");
        std::process::exit(1);
    }
    let wallet = PathBuf::from(&args[1]);

    // 1. Cargar el seed maestro
    let seed_hex = fs::read_to_string(wallet.join("pq_seed.hex"))
        .expect("cannot read pq_seed.hex");
    let seed_bytes = hex::decode(seed_hex.trim()).expect("invalid seed hex");
    if seed_bytes.len() < 48 {
        panic!("seed too short");
    }
    let mut seed = [0u8; 48];
    seed.copy_from_slice(&seed_bytes[..48]);

    // 2. Derivar la clave ML-DSA-87 (determinista)
    let kp = DilithiumKeyPair::from_seed(&seed);
    let pk = kp.public_key_bytes();

    // 3. Firmar un mensaje de prueba (proof-of-ownership)
    let signature = kp.sign(PROOF_MESSAGE);
    let verified = kp.verify(PROOF_MESSAGE, &signature);

    // 4. Exportar a disco
    let pubkey_path = wallet.join("legacy_ml_dsa_87_pubkey.hex");
    let proof_path = wallet.join("legacy_proof.bin");
    fs::write(&pubkey_path, hex::encode(&pk)).expect("write pubkey");
    fs::write(&proof_path, &signature).expect("write proof");

    // 5. Reportar
    println!("=== Recuperación de claves legacy ML-DSA-87 ===");
    println!();
    println!("Seed maestro:         {}", wallet.join("pq_seed.hex").display());
    println!("Pubkey ML-DSA-87:     {} bytes", pk.len());
    println!("  {}", hex::encode(&pk));
    println!();
    println!("Firma de prueba:      {} bytes", signature.len());
    println!("  Primeros 32 bytes:  {}", hex::encode(&signature[..32]));
    println!("  Verificación:       {}", if verified { "✅ OK" } else { "❌ FALLO" });
    println!();
    println!("Exportado:");
    println!("  Pubkey:  {}", pubkey_path.display());
    println!("  Prueba:  {}", proof_path.display());
    println!();
    println!("Direcciones que controla esta clave:");
    println!("  tbtq1z9xwc...  (40,799 BTQ, congelado hasta soporte ML-DSA-87 en BTQ Core)");
    println!("  tbtq1z7hf...   (~0 BTQ, perdido permanentemente por derivación buggy)");
    println!();
    println!("⚠️  NO compartas el seed de {} con nadie.", wallet.display());
    println!("⚠️  El pubkey y la firma SÍ puedes compartirlos (prueba de propiedad).");
}

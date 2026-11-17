//! `qwallet-testnet verify`

use quantum_wallet::dilithium::verify_detached;

pub fn run(
    message: String,
    signature_hex: String,
    public_key_hex: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let signature = hex::decode(signature_hex.trim())
        .map_err(|e| format!("Invalid signature hex: {}", e))?;
    let public_key = hex::decode(public_key_hex.trim())
        .map_err(|e| format!("Invalid public key hex: {}", e))?;

    if verify_detached(&public_key, message.as_bytes(), &signature) {
        println!("✅ Signature valid");
        println!("   Message:    {}", message);
        println!("   Public key: {} bytes", public_key.len());
        println!("   Signature:  {} bytes", signature.len());
        Ok(())
    } else {
        Err("❌ Signature invalid".into())
    }
}

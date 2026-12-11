//! Opción B: la cold wallet firma la intención de compra con ML-DSA-87 y el
//! backend, tras verificarla, emite una autorización Ed25519 para el programa
//! on-chain.
//!
//! Cadena de confianza:
//!
//! ```text
//! cold wallet --ML-DSA-87--> purchase:{btq}:{mult}:{challenge}:{nonce}
//! backend     --verifica-->  firma ML-DSA-87 + binding pubkey→dirección P2MR
//! backend     --Ed25519----> purchase_authorized:{btq}:{mult}:{challenge}:{nonce}
//! Solana      --introspección--> solo la firma Ed25519 del backend
//! ```
//!
//! La verificación ML-DSA-87 se delega en `quantum_wallet::dilithium`, la misma
//! que usa la cartera para firmar: si la cartera acepta una firma, el backend
//! también, y viceversa.

use ed25519_dalek::{Signer, SigningKey};
use points_core::authz;
use points_core::p2mr;
use points_core::tiers::{TierTable, ONE_USDC};
use serde::{Deserialize, Serialize};

/// Tamaño de una firma ML-DSA-87 en BTQ Core v0.6.0.
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;

/// JSON que envía el cliente tras firmar con la cold wallet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurchaseIntent {
    pub btq_address: String,
    pub multiplier: u8,
    /// 32 bytes en hex.
    pub challenge_hex: String,
    pub nonce: u64,
    /// Pubkey ML-DSA-87 (2592 B en hex).
    pub device_pubkey_hex: String,
    /// Firma ML-DSA-87 sobre el mensaje de intención (4627 B en hex).
    pub device_signature_hex: String,
}

/// Autorización lista para incluir en la transacción de Solana.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Authorization {
    pub btq_address: String,
    pub multiplier: u8,
    pub challenge_hex: String,
    pub nonce: u64,
    pub price_usdc_units: u64,
    /// `purchase_authorized:{btq}:{mult}:{challenge}:{nonce}`
    pub ed25519_message: String,
    /// `data` completo de la instrucción `Ed25519SigVerify`.
    pub ed25519_instruction_data_hex: String,
    pub ed25519_signature_hex: String,
    pub ed25519_pubkey_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizeError {
    InvalidMultiplier(u8),
    BadChallengeHex,
    BadDevicePubkeyHex,
    BadDeviceSignatureHex,
    WrongPubkeyLen {
        got: usize,
    },
    WrongSignatureLen {
        got: usize,
    },
    InvalidMlDsaSignature,
    /// La pubkey no deriva la dirección BTQ reclamada.
    AddressBindingMismatch {
        derived: String,
        claimed: String,
    },
    MessageTooLong,
}

impl std::fmt::Display for AuthorizeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthorizeError::InvalidMultiplier(m) => write!(f, "multiplicador x{} inválido", m),
            AuthorizeError::BadChallengeHex => write!(f, "challenge_hex no es hex"),
            AuthorizeError::BadDevicePubkeyHex => write!(f, "device_pubkey_hex no es hex"),
            AuthorizeError::BadDeviceSignatureHex => {
                write!(f, "device_signature_hex no es hex")
            }
            AuthorizeError::WrongPubkeyLen { got } => {
                write!(f, "pubkey ML-DSA-87 debe medir 2592 B, mide {}", got)
            }
            AuthorizeError::WrongSignatureLen { got } => {
                write!(
                    f,
                    "firma ML-DSA-87 debe medir 4627 B, mide {} (WrongSignatureLen)",
                    got
                )
            }
            AuthorizeError::InvalidMlDsaSignature => {
                write!(
                    f,
                    "firma ML-DSA-87 inválida sobre la intención (InvalidSignature)"
                )
            }
            AuthorizeError::AddressBindingMismatch { derived, claimed } => write!(
                f,
                "binding pubkey→dirección falló: derivada {} ≠ reclamada {}",
                derived, claimed
            ),
            AuthorizeError::MessageTooLong => write!(f, "mensaje de autorización demasiado largo"),
        }
    }
}

impl std::error::Error for AuthorizeError {}

fn decode_challenge(challenge_hex: &str) -> Result<[u8; 32], AuthorizeError> {
    let bytes = hex::decode(challenge_hex).map_err(|_| AuthorizeError::BadChallengeHex)?;
    bytes
        .try_into()
        .map_err(|_| AuthorizeError::BadChallengeHex)
}

/// Datos de una intención ya verificada criptográficamente, antes del filtro
/// anti-sybil.
#[derive(Debug, Clone)]
pub struct VerifiedIntent {
    pub challenge: [u8; 32],
    pub price_usdc_units: u64,
}

/// Verifica firma ML-DSA-87 y binding pubkey→P2MR. No firma nada.
pub fn verify_intent(
    intent: &PurchaseIntent,
    table: &TierTable,
) -> Result<VerifiedIntent, AuthorizeError> {
    let tier = table
        .tier(intent.multiplier)
        .ok_or(AuthorizeError::InvalidMultiplier(intent.multiplier))?;

    let challenge = decode_challenge(&intent.challenge_hex)?;

    let pubkey =
        hex::decode(&intent.device_pubkey_hex).map_err(|_| AuthorizeError::BadDevicePubkeyHex)?;
    let signature = hex::decode(&intent.device_signature_hex)
        .map_err(|_| AuthorizeError::BadDeviceSignatureHex)?;

    if pubkey.len() != p2mr::ML_DSA_87_PUBKEY_LEN {
        return Err(AuthorizeError::WrongPubkeyLen { got: pubkey.len() });
    }
    if signature.len() != ML_DSA_87_SIGNATURE_LEN {
        return Err(AuthorizeError::WrongSignatureLen {
            got: signature.len(),
        });
    }

    // 1. Firma ML-DSA-87 de la cold wallet sobre la intención.
    let intent_message = authz::purchase_intent_message(
        &intent.btq_address,
        intent.multiplier,
        &challenge,
        intent.nonce,
    );
    if !parallel_wallet::dilithium::verify_detached(&pubkey, intent_message.as_bytes(), &signature)
    {
        return Err(AuthorizeError::InvalidMlDsaSignature);
    }

    // 2. Binding: la pubkey debe derivar exactamente la dirección reclamada.
    let derived = p2mr::derive_testnet_address(&pubkey)
        .map_err(|_| AuthorizeError::WrongPubkeyLen { got: pubkey.len() })?;
    if derived != intent.btq_address {
        return Err(AuthorizeError::AddressBindingMismatch {
            derived,
            claimed: intent.btq_address.clone(),
        });
    }

    Ok(VerifiedIntent {
        challenge,
        price_usdc_units: tier.price_usdc_units,
    })
}

/// Emite la autorización Ed25519 una vez superados firma, binding y anti-sybil.
pub fn issue_authorization(
    intent: &PurchaseIntent,
    challenge: [u8; 32],
    price_usdc_units: u64,
    backend_key: &SigningKey,
) -> Authorization {
    // Prefijo distinto: no sirve para `increment`.
    let message = authz::purchase_authorized_message(
        &intent.btq_address,
        intent.multiplier,
        &challenge,
        intent.nonce,
    );
    let signature = backend_key.sign(message.as_bytes());
    let ix_data = authz::build_ed25519_ix_data(
        message.as_bytes(),
        &signature.to_bytes(),
        &backend_key.verifying_key().to_bytes(),
    )
    .expect("el mensaje de autorización siempre cabe");

    Authorization {
        btq_address: intent.btq_address.clone(),
        multiplier: intent.multiplier,
        challenge_hex: intent.challenge_hex.clone(),
        nonce: intent.nonce,
        price_usdc_units,
        ed25519_message: message,
        ed25519_instruction_data_hex: hex::encode(ix_data),
        ed25519_signature_hex: hex::encode(signature.to_bytes()),
        ed25519_pubkey_hex: hex::encode(backend_key.verifying_key().to_bytes()),
    }
}

/// Verifica la intención y emite la autorización **sin** filtro anti-sybil.
/// Para el flujo de producto usar `authorize::authorize_purchase`.
pub fn authorize(
    intent: &PurchaseIntent,
    table: &TierTable,
    backend_key: &SigningKey,
) -> Result<Authorization, AuthorizeError> {
    let verified = verify_intent(intent, table)?;
    Ok(issue_authorization(
        intent,
        verified.challenge,
        verified.price_usdc_units,
        backend_key,
    ))
}

/// Precio de un tier en USDC legible (para logs/CLI).
pub fn price_usdc_display(units: u64) -> String {
    format!(
        "{}.{:02} USDC",
        units / ONE_USDC,
        (units % ONE_USDC) / 10_000
    )
}

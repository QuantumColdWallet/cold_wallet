//! Mensajes canónicos y serialización del precompilado `Ed25519SigVerify`.
//!
//! Solana no verifica ML-DSA-87 on-chain. El patrón (Opción B del diseño):
//!
//! 1. La cold wallet firma con ML-DSA-87
//!    `purchase:{btq}:{multiplier}:{challenge}:{nonce}`.
//! 2. El backend verifica esa firma off-chain y el binding `pubkey → dirección`.
//! 3. Si todo pasa, el backend firma con Ed25519
//!    `purchase_authorized:{btq}:{multiplier}:{challenge}:{nonce}`.
//! 4. On-chain solo se verifica por introspección la firma Ed25519 del backend.
//!
//! Los prefijos (`increment:` vs `purchase_authorized:`) son distintos a
//! propósito: una autorización de puntos no sirve para comprar y viceversa.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Cabecera del precompilado: 1 firma, offsets LE.
pub const ED25519_HEADER_LEN: usize = 16;
pub const ED25519_SIGNATURE_LEN: usize = 64;
pub const ED25519_PUBKEY_LEN: usize = 32;
/// Cota superior del mensaje firmado (evita autorizaciones gigantes).
pub const MAX_MESSAGE_LEN: usize = 512;

pub const INCREMENT_PREFIX: &str = "increment:";
pub const PURCHASE_AUTH_PREFIX: &str = "purchase_authorized:";
pub const PURCHASE_INTENT_PREFIX: &str = "purchase:";

/// Mensaje que el backend firma para acreditar puntos de una transacción.
pub fn increment_message(
    btq_address: &str,
    points: u64,
    ip_commitment: &[u8; 32],
    nonce: u64,
) -> String {
    format!(
        "{}{}:{}:{}:{}",
        INCREMENT_PREFIX,
        btq_address,
        points,
        hex_encode(ip_commitment),
        nonce
    )
}

/// Mensaje que el backend firma para autorizar una compra de multiplicador.
pub fn purchase_authorized_message(
    btq_address: &str,
    multiplier: u8,
    challenge_hex: &[u8; 32],
    nonce: u64,
) -> String {
    format!(
        "{}{}:{}:{}:{}",
        PURCHASE_AUTH_PREFIX,
        btq_address,
        multiplier,
        hex_encode(challenge_hex),
        nonce
    )
}

/// Mensaje que firma la cold wallet (ML-DSA-87) para pedir la autorización.
pub fn purchase_intent_message(
    btq_address: &str,
    multiplier: u8,
    challenge_hex: &[u8; 32],
    nonce: u64,
) -> String {
    format!(
        "{}{}:{}:{}:{}",
        PURCHASE_INTENT_PREFIX,
        btq_address,
        multiplier,
        hex_encode(challenge_hex),
        nonce
    )
}

/// Hex en minúsculas sin dependencias (para `no_std`).
pub fn hex_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(TABLE[(byte >> 4) as usize] as char);
        out.push(TABLE[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Campos de la cabecera de una instrucción Ed25519 serializada.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ed25519Header {
    pub signature_offset: u16,
    pub public_key_offset: u16,
    pub message_offset: u16,
    pub message_size: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ed25519Error {
    /// `data` demasiado corta para la cabecera o los blobs declarados.
    Malformed,
    /// Más de una firma (este programa solo acepta exactamente 1).
    InvalidSignatureCount,
    /// Los blobs deben vivir en la propia instrucción (`0xFFFF`).
    ForeignInstruction,
    /// El firmante no es el `backend_signer` de `Config`.
    UnauthorizedSigner,
    /// El mensaje firmado no es el esperado (p. ej. nonce alterado).
    MessageMismatch,
    /// Mensaje mayor que [`MAX_MESSAGE_LEN`].
    MessageTooLong,
}

/// Construye el `data` del precompilado para una firma.
pub fn build_ed25519_ix_data(
    message: &[u8],
    signature: &[u8; 64],
    pubkey: &[u8; 32],
) -> Result<Vec<u8>, Ed25519Error> {
    if message.len() > MAX_MESSAGE_LEN {
        return Err(Ed25519Error::MessageTooLong);
    }
    let sig_offset = ED25519_HEADER_LEN as u16;
    let pk_offset = sig_offset + ED25519_SIGNATURE_LEN as u16;
    let msg_offset = pk_offset + ED25519_PUBKEY_LEN as u16;
    let msg_len = message.len() as u16;

    let mut data = Vec::with_capacity(ED25519_HEADER_LEN + 64 + 32 + message.len());
    data.push(1); // num_signatures
    data.push(0); // padding
    data.extend_from_slice(&sig_offset.to_le_bytes());
    data.extend_from_slice(&0xFFFFu16.to_le_bytes());
    data.extend_from_slice(&pk_offset.to_le_bytes());
    data.extend_from_slice(&0xFFFFu16.to_le_bytes());
    data.extend_from_slice(&msg_offset.to_le_bytes());
    data.extend_from_slice(&msg_len.to_le_bytes());
    data.extend_from_slice(&0xFFFFu16.to_le_bytes());
    data.extend_from_slice(signature);
    data.extend_from_slice(pubkey);
    data.extend_from_slice(message);
    Ok(data)
}

/// Parsea y valida la cabecera sin verificar la firma (eso lo hace el runtime).
pub fn parse_ed25519_ix_data(data: &[u8]) -> Result<Ed25519Header, Ed25519Error> {
    if data.len() < ED25519_HEADER_LEN {
        return Err(Ed25519Error::Malformed);
    }
    if data[0] != 1 || data[1] != 0 {
        return Err(Ed25519Error::InvalidSignatureCount);
    }
    let sig_ix = u16::from_le_bytes([data[4], data[5]]);
    let pk_ix = u16::from_le_bytes([data[8], data[9]]);
    let msg_ix = u16::from_le_bytes([data[14], data[15]]);
    if sig_ix != 0xFFFF || pk_ix != 0xFFFF || msg_ix != 0xFFFF {
        return Err(Ed25519Error::ForeignInstruction);
    }

    let header = Ed25519Header {
        signature_offset: u16::from_le_bytes([data[2], data[3]]),
        public_key_offset: u16::from_le_bytes([data[6], data[7]]),
        message_offset: u16::from_le_bytes([data[10], data[11]]),
        message_size: u16::from_le_bytes([data[12], data[13]]),
    };

    let sig_end = header.signature_offset as usize + ED25519_SIGNATURE_LEN;
    let pk_end = header.public_key_offset as usize + ED25519_PUBKEY_LEN;
    let msg_end = header.message_offset as usize + header.message_size as usize;
    if sig_end > data.len() || pk_end > data.len() || msg_end > data.len() {
        return Err(Ed25519Error::Malformed);
    }
    if header.message_size as usize > MAX_MESSAGE_LEN {
        return Err(Ed25519Error::MessageTooLong);
    }
    Ok(header)
}

/// Comprueba firmante y mensaje del `data` de la instrucción anterior.
///
/// La validez criptográfica de la firma la garantiza el runtime: si la
/// instrucción del precompilado está en la transacción y no falló, la firma es
/// correcta. Aquí solo se comprueba *qué* se firmó y *quién* firmó.
pub fn verify_ed25519_ix_data(
    data: &[u8],
    expected_pubkey: &[u8; 32],
    expected_message: &[u8],
) -> Result<(), Ed25519Error> {
    let header = parse_ed25519_ix_data(data)?;

    let signer = &data
        [header.public_key_offset as usize..header.public_key_offset as usize + ED25519_PUBKEY_LEN];
    if signer != expected_pubkey {
        return Err(Ed25519Error::UnauthorizedSigner);
    }

    let message = &data[header.message_offset as usize
        ..header.message_offset as usize + header.message_size as usize];
    if message != expected_message {
        return Err(Ed25519Error::MessageMismatch);
    }
    Ok(())
}

//! Atestación G10PQC2: mensaje binario canónico, digest con longitudes,
//! `network`/`fee_unit` firmados, nonce de 32 bytes crudos e importes u128.
//!
//! Diseño normativo: `docs/G10PQC2.md`. Este módulo implementa el mensaje,
//! el digest, el payload on-chain (39 B binario o 72 B ASCII) y la
//! verificación del recibo, con verificación dual ML-DSA-87
//! (`ml-dsa 0.1.3` + `fips204 0.5.2`).

#![deny(clippy::unwrap_used, clippy::expect_used)]

use fips204::traits::{SerDes as _, Verifier as _};
use ml_dsa::{signature::Verifier as _, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
use quantum_wallet::dilithium::DilithiumKeyPair;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAGIC: &[u8; 7] = b"G10PQC2";
pub const FORMAT_VERSION: u8 = 1;
pub const DIGEST_DOMAIN: &[u8] = b"G10PQC2-attestation-v1";
pub const DIGEST_BYTES: usize = 32;
pub const PAYLOAD_BYTES: usize = MAGIC.len() + DIGEST_BYTES; // 39
pub const ASCII_PREFIX: &[u8] = b"G10PQC2:";
pub const ASCII_PAYLOAD_BYTES: usize = MAGIC.len() + 1 + 2 * DIGEST_BYTES; // 72
pub const NONCE_BYTES: usize = 32;
pub const PK_BYTES: usize = 2_592;
pub const SIG_BYTES: usize = 4_627;

pub const CHAIN_BITCOIN: u8 = 1;
pub const CHAIN_ETHEREUM: u8 = 2;
pub const CHAIN_SOLANA: u8 = 3;
pub const UNIT_SAT: u8 = 0;
pub const UNIT_WEI: u8 = 1;
pub const UNIT_LAMPORTS: u8 = 2;

/// Error estructurado de G10PQC2 con código numérico estable para auditoría.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationError {
    WrongSchema(String),
    UnsupportedFormatVersion(u8),
    UnknownChainId(u8),
    UnknownNetworkId(u16),
    FeeUnitMismatch(u8),
    InvalidAddressBytes(String),
    NonceInvalidLength(usize),
    InvalidEncoding(String),
    AmountOutOfRange(String),
    FeeOutOfRange(String),
    MessageReconstructionMismatch,
    PayloadInvalid,
    PayloadDigestMismatch,
    PubkeyInvalid(String),
    SignatureInvalid,
    SignatureDisagreement,
    DisplayMismatch(String),
}

impl VerificationError {
    /// Código numérico estable (no cambiar entre versiones de auditoría).
    pub fn code(&self) -> u32 {
        match self {
            VerificationError::WrongSchema(_) => 1,
            VerificationError::UnsupportedFormatVersion(_) => 2,
            VerificationError::UnknownChainId(_) => 3,
            VerificationError::UnknownNetworkId(_) => 4,
            VerificationError::FeeUnitMismatch(_) => 5,
            VerificationError::InvalidAddressBytes(_) => 6,
            VerificationError::NonceInvalidLength(_) => 7,
            VerificationError::InvalidEncoding(_) => 8,
            VerificationError::AmountOutOfRange(_) => 9,
            VerificationError::FeeOutOfRange(_) => 10,
            VerificationError::MessageReconstructionMismatch => 11,
            VerificationError::PayloadInvalid => 12,
            VerificationError::PayloadDigestMismatch => 13,
            VerificationError::PubkeyInvalid(_) => 14,
            VerificationError::SignatureInvalid => 15,
            VerificationError::SignatureDisagreement => 16,
            VerificationError::DisplayMismatch(_) => 17,
        }
    }
}

impl std::fmt::Display for VerificationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerificationError::WrongSchema(s) => {
                write!(f, "wrong schema: expected G10PQC2, got {s}")
            }
            VerificationError::UnsupportedFormatVersion(v) => {
                write!(f, "unsupported format version: {v}")
            }
            VerificationError::UnknownChainId(c) => write!(f, "unknown chain id: {c}"),
            VerificationError::UnknownNetworkId(n) => write!(f, "unknown network id: {n}"),
            VerificationError::FeeUnitMismatch(u) => write!(f, "fee unit mismatch: {u}"),
            VerificationError::InvalidAddressBytes(s) => write!(f, "invalid address bytes: {s}"),
            VerificationError::NonceInvalidLength(n) => write!(f, "invalid nonce length: {n}"),
            VerificationError::InvalidEncoding(s) => write!(f, "invalid encoding: {s}"),
            VerificationError::AmountOutOfRange(s) => write!(f, "amount out of range: {s}"),
            VerificationError::FeeOutOfRange(s) => write!(f, "fee out of range: {s}"),
            VerificationError::MessageReconstructionMismatch => {
                write!(f, "message reconstruction mismatch")
            }
            VerificationError::PayloadInvalid => write!(f, "invalid G10PQC2 payload"),
            VerificationError::PayloadDigestMismatch => write!(f, "payload digest mismatch"),
            VerificationError::PubkeyInvalid(s) => write!(f, "invalid pubkey: {s}"),
            VerificationError::SignatureInvalid => write!(f, "signature invalid"),
            VerificationError::SignatureDisagreement => {
                write!(f, "signature verification disagreement")
            }
            VerificationError::DisplayMismatch(s) => write!(f, "display mismatch: {s}"),
        }
    }
}

impl std::error::Error for VerificationError {}

/// Resultado de una verificación G10PQC2 válida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedV2 {
    pub chain_id: u8,
    pub network_id: u16,
    pub fee_unit_code: u8,
    pub amount: u128,
    pub fee: u128,
    pub payload_digest: [u8; DIGEST_BYTES],
}

/// Rango máximo de amount/fee por cadena (D12).
pub fn max_amount(chain_id: u8) -> Result<u128, VerificationError> {
    match chain_id {
        CHAIN_BITCOIN => Ok(21_000_000u128 * 100_000_000u128),
        CHAIN_ETHEREUM => Ok(u128::MAX),
        CHAIN_SOLANA => Ok(u128::from(u64::MAX)),
        _ => Err(VerificationError::UnknownChainId(chain_id)),
    }
}

fn validate_amounts(chain_id: u8, amount: u128, fee: u128) -> Result<(), VerificationError> {
    let max = max_amount(chain_id)?;
    if amount > max {
        return Err(VerificationError::AmountOutOfRange(format!(
            "{amount} > {max} para chain {chain_id}"
        )));
    }
    if fee > max {
        return Err(VerificationError::FeeOutOfRange(format!(
            "{fee} > {max} para chain {chain_id}"
        )));
    }
    Ok(())
}

/// Valida la combinación `chain_id` / `network_id` / `fee_unit_code` contra
/// el registro normativo de `docs/G10PQC2.md` §3.
pub fn validate_registry(
    chain_id: u8,
    network_id: u16,
    fee_unit_code: u8,
) -> Result<(), VerificationError> {
    let (networks, unit): (&[u16], u8) = match chain_id {
        CHAIN_BITCOIN => (&[0, 1, 2, 3], UNIT_SAT),
        CHAIN_ETHEREUM => (&[0, 1, 2], UNIT_WEI),
        CHAIN_SOLANA => (&[0, 1, 2, 3], UNIT_LAMPORTS),
        _ => return Err(VerificationError::UnknownChainId(chain_id)),
    };
    if !networks.contains(&network_id) {
        return Err(VerificationError::UnknownNetworkId(network_id));
    }
    if fee_unit_code != unit {
        return Err(VerificationError::FeeUnitMismatch(fee_unit_code));
    }
    Ok(())
}

pub fn chain_name(chain_id: u8) -> Option<&'static str> {
    match chain_id {
        CHAIN_BITCOIN => Some("bitcoin"),
        CHAIN_ETHEREUM => Some("ethereum"),
        CHAIN_SOLANA => Some("solana"),
        _ => None,
    }
}

pub fn network_name(chain_id: u8, network_id: u16) -> Option<&'static str> {
    match (chain_id, network_id) {
        (CHAIN_BITCOIN, 0) => Some("bitcoin-mainnet"),
        (CHAIN_BITCOIN, 1) => Some("bitcoin-testnet3"),
        (CHAIN_BITCOIN, 2) => Some("bitcoin-testnet4"),
        (CHAIN_BITCOIN, 3) => Some("bitcoin-regtest"),
        (CHAIN_ETHEREUM, 0) => Some("ethereum-mainnet"),
        (CHAIN_ETHEREUM, 1) => Some("ethereum-sepolia"),
        (CHAIN_ETHEREUM, 2) => Some("ethereum-holesky"),
        (CHAIN_SOLANA, 0) => Some("solana-mainnet-beta"),
        (CHAIN_SOLANA, 1) => Some("solana-devnet"),
        (CHAIN_SOLANA, 2) => Some("solana-testnet"),
        (CHAIN_SOLANA, 3) => Some("solana-edgenet"),
        _ => None,
    }
}

pub fn fee_unit_name(code: u8) -> Option<&'static str> {
    match code {
        UNIT_SAT => Some("sat"),
        UNIT_WEI => Some("wei"),
        UNIT_LAMPORTS => Some("lamports"),
        _ => None,
    }
}

/// Longitud y forma de los bytes nativos de dirección/script por cadena.
pub fn validate_address_bytes(chain_id: u8, bytes: &[u8]) -> Result<(), VerificationError> {
    match chain_id {
        CHAIN_BITCOIN => {
            let ok = match bytes {
                [0x00, 0x14, ..] => bytes.len() == 22, // P2WPKH
                [0x00, 0x20, ..] => bytes.len() == 34, // P2WSH
                [0x51, 0x20, ..] => bytes.len() == 34, // P2TR
                [0x52, 0x20, ..] => bytes.len() == 34, // P2MR
                _ => false,
            };
            if !ok {
                return Err(VerificationError::InvalidAddressBytes(
                    "from/to de Bitcoin no son un scriptPubKey soportado".into(),
                ));
            }
        }
        CHAIN_ETHEREUM => {
            if bytes.len() != 20 {
                return Err(VerificationError::InvalidAddressBytes(
                    "from/to de Ethereum deben tener 20 bytes".into(),
                ));
            }
        }
        CHAIN_SOLANA => {
            if bytes.len() != 32 {
                return Err(VerificationError::InvalidAddressBytes(
                    "from/to de Solana deben tener 32 bytes".into(),
                ));
            }
        }
        other => return Err(VerificationError::UnknownChainId(other)),
    }
    Ok(())
}

/// Campos del mensaje canónico G10PQC2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageV2 {
    pub chain_id: u8,
    pub network_id: u16,
    pub fee_unit_code: u8,
    pub amount: u128,
    pub fee: u128,
    pub timestamp_unix: u64,
    pub from: Vec<u8>,
    pub to: Vec<u8>,
    pub nonce: [u8; NONCE_BYTES],
}

impl MessageV2 {
    pub fn encode(&self) -> Result<Vec<u8>, VerificationError> {
        validate_registry(self.chain_id, self.network_id, self.fee_unit_code)?;
        validate_address_bytes(self.chain_id, &self.from)?;
        validate_address_bytes(self.chain_id, &self.to)?;
        validate_amounts(self.chain_id, self.amount, self.fee)?;
        let from_len = u16::try_from(self.from.len())
            .map_err(|_| VerificationError::InvalidEncoding("from demasiado largo (u16)".into()))?;
        let to_len = u16::try_from(self.to.len())
            .map_err(|_| VerificationError::InvalidEncoding("to demasiado largo (u16)".into()))?;
        let mut out = Vec::with_capacity(88 + self.from.len() + self.to.len());
        out.extend_from_slice(MAGIC);
        out.push(FORMAT_VERSION);
        out.push(self.chain_id);
        out.extend_from_slice(&self.network_id.to_be_bytes());
        out.push(self.fee_unit_code);
        out.extend_from_slice(&self.amount.to_be_bytes());
        out.extend_from_slice(&self.fee.to_be_bytes());
        out.extend_from_slice(&self.timestamp_unix.to_be_bytes());
        out.extend_from_slice(&from_len.to_be_bytes());
        out.extend_from_slice(&self.from);
        out.extend_from_slice(&to_len.to_be_bytes());
        out.extend_from_slice(&self.to);
        out.extend_from_slice(&self.nonce);
        Ok(out)
    }

    /// Decodifica exigiendo forma canónica exacta: sin bytes extra, sin
    /// longitudes alternativas y con el registro válido.
    pub fn decode(bytes: &[u8]) -> Result<Self, VerificationError> {
        let truncated = || VerificationError::InvalidEncoding("mensaje G10PQC2 truncado".into());
        if bytes.len() < 88 {
            return Err(VerificationError::InvalidEncoding(
                "mensaje G10PQC2 demasiado corto".into(),
            ));
        }
        if &bytes[..7] != MAGIC {
            return Err(VerificationError::WrongSchema(
                "magic ausente o no G10PQC2".into(),
            ));
        }
        let version = bytes[7];
        if version != FORMAT_VERSION {
            return Err(VerificationError::UnsupportedFormatVersion(version));
        }
        let chain_id = bytes[8];
        let network_id = u16::from_be_bytes([bytes[9], bytes[10]]);
        let fee_unit_code = bytes[11];
        let mut a = [0u8; 16];
        a.copy_from_slice(&bytes[12..28]);
        let amount = u128::from_be_bytes(a);
        let mut f = [0u8; 16];
        f.copy_from_slice(&bytes[28..44]);
        let fee = u128::from_be_bytes(f);
        let mut t = [0u8; 8];
        t.copy_from_slice(&bytes[44..52]);
        let timestamp_unix = u64::from_be_bytes(t);
        let mut pos = 52usize;
        let from_len = u16::from_be_bytes([
            *bytes.get(pos).ok_or_else(truncated)?,
            *bytes.get(pos + 1).ok_or_else(truncated)?,
        ]) as usize;
        pos += 2;
        let from = bytes
            .get(pos..pos + from_len)
            .ok_or_else(|| VerificationError::InvalidEncoding("mensaje truncado en from".into()))?
            .to_vec();
        pos += from_len;
        let to_len = u16::from_be_bytes([
            *bytes.get(pos).ok_or_else(truncated)?,
            *bytes.get(pos + 1).ok_or_else(truncated)?,
        ]) as usize;
        pos += 2;
        let to = bytes
            .get(pos..pos + to_len)
            .ok_or_else(|| VerificationError::InvalidEncoding("mensaje truncado en to".into()))?
            .to_vec();
        pos += to_len;
        let nonce_slice = bytes.get(pos..pos + NONCE_BYTES).ok_or_else(|| {
            VerificationError::InvalidEncoding("mensaje truncado en nonce".into())
        })?;
        pos += NONCE_BYTES;
        if pos != bytes.len() {
            return Err(VerificationError::InvalidEncoding(
                "mensaje con bytes extra".into(),
            ));
        }
        let mut nonce = [0u8; NONCE_BYTES];
        nonce.copy_from_slice(nonce_slice);
        let msg = MessageV2 {
            chain_id,
            network_id,
            fee_unit_code,
            amount,
            fee,
            timestamp_unix,
            from,
            to,
            nonce,
        };
        validate_registry(msg.chain_id, msg.network_id, msg.fee_unit_code)?;
        validate_address_bytes(msg.chain_id, &msg.from)?;
        validate_address_bytes(msg.chain_id, &msg.to)?;
        validate_amounts(msg.chain_id, msg.amount, msg.fee)?;
        if msg.encode()? != bytes {
            return Err(VerificationError::InvalidEncoding(
                "mensaje no canónico".into(),
            ));
        }
        Ok(msg)
    }
}

/// Digest G10PQC2 con longitudes big-endian.
pub fn attestation_digest(
    pk: &[u8],
    sig: &[u8],
    message: &[u8],
) -> Result<[u8; DIGEST_BYTES], VerificationError> {
    if pk.len() != PK_BYTES {
        return Err(VerificationError::PubkeyInvalid(format!(
            "pk debe tener {PK_BYTES} B, tiene {}",
            pk.len()
        )));
    }
    if sig.len() != SIG_BYTES {
        return Err(VerificationError::InvalidEncoding(format!(
            "firma debe tener {SIG_BYTES} B, tiene {}",
            sig.len()
        )));
    }
    let msg_len = u32::try_from(message.len())
        .map_err(|_| VerificationError::InvalidEncoding("mensaje > u32".into()))?;
    let pk_len = u16::try_from(pk.len())
        .map_err(|_| VerificationError::InvalidEncoding("pk > u16".into()))?;
    let sig_len = u16::try_from(sig.len())
        .map_err(|_| VerificationError::InvalidEncoding("firma > u16".into()))?;
    let mut hasher = Sha256::new();
    hasher.update(DIGEST_DOMAIN);
    hasher.update(pk_len.to_be_bytes());
    hasher.update(pk);
    hasher.update(sig_len.to_be_bytes());
    hasher.update(sig);
    hasher.update(msg_len.to_be_bytes());
    hasher.update(message);
    let out = hasher.finalize();
    let mut digest = [0u8; DIGEST_BYTES];
    digest.copy_from_slice(&out);
    Ok(digest)
}

pub fn encode_payload(digest: &[u8; DIGEST_BYTES]) -> [u8; PAYLOAD_BYTES] {
    let mut payload = [0u8; PAYLOAD_BYTES];
    payload[..MAGIC.len()].copy_from_slice(MAGIC);
    payload[MAGIC.len()..].copy_from_slice(digest);
    payload
}

pub fn encode_payload_ascii(digest: &[u8; DIGEST_BYTES]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ASCII_PAYLOAD_BYTES);
    out.extend_from_slice(ASCII_PREFIX);
    out.extend_from_slice(hex::encode(digest).as_bytes());
    out
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Acepta solo el payload canónico: 39 B binario `G10PQC2||digest` o 72 B
/// ASCII `G10PQC2:<64 hex minúsculas>`.
pub fn decode_payload(payload: &[u8]) -> Option<[u8; DIGEST_BYTES]> {
    if payload.len() == PAYLOAD_BYTES && &payload[..MAGIC.len()] == MAGIC {
        let mut digest = [0u8; DIGEST_BYTES];
        digest.copy_from_slice(&payload[MAGIC.len()..]);
        return Some(digest);
    }
    if payload.len() == ASCII_PAYLOAD_BYTES && payload.starts_with(ASCII_PREFIX) {
        let text = std::str::from_utf8(&payload[ASCII_PREFIX.len()..]).ok()?;
        if text.len() != 2 * DIGEST_BYTES || !is_lower_hex(text) {
            return None;
        }
        let bytes = hex::decode(text).ok()?;
        let mut digest = [0u8; DIGEST_BYTES];
        digest.copy_from_slice(&bytes);
        return Some(digest);
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DisplayV2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_unit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationV2 {
    pub schema: String,
    pub format_version: u8,
    pub chain_id: u8,
    pub network_id: u16,
    pub fee_unit_code: u8,
    pub from_bytes_hex: String,
    pub to_bytes_hex: String,
    pub amount: String,
    pub fee: String,
    pub timestamp_unix: u64,
    pub nonce_hex: String,
    pub message_hex: String,
    pub payload_hex: String,
    pub digest_hex: String,
    pub ml_dsa87_pubkey_hex: String,
    pub ml_dsa87_signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<DisplayV2>,
}

fn decode_hex_lower(s: &str, field: &str) -> Result<Vec<u8>, VerificationError> {
    if !s.len().is_multiple_of(2) || !is_lower_hex(s) {
        return Err(VerificationError::InvalidEncoding(format!(
            "{field} debe ser hex minúsculas de longitud par"
        )));
    }
    hex::decode(s).map_err(|e| VerificationError::InvalidEncoding(format!("{field} hex: {e}")))
}

fn parse_canonical_u128(s: &str, field: &str) -> Result<u128, VerificationError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VerificationError::InvalidEncoding(format!(
            "{field} no es decimal canónico"
        )));
    }
    let v: u128 = s
        .parse()
        .map_err(|e| VerificationError::InvalidEncoding(format!("{field} fuera de u128: {e}")))?;
    if v.to_string() != s {
        return Err(VerificationError::InvalidEncoding(format!(
            "{field} no es decimal canónico (ceros iniciales)"
        )));
    }
    Ok(v)
}

/// D10: distingue explícitamente un payload G10PQC1 de un v2 malformado.
fn decode_payload_strict(payload: &[u8]) -> Result<[u8; DIGEST_BYTES], VerificationError> {
    if payload.starts_with(b"G10PQC1") {
        return Err(VerificationError::WrongSchema("G10PQC1".into()));
    }
    decode_payload(payload).ok_or(VerificationError::PayloadInvalid)
}

fn verify_ml_dsa87_crate(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa87>::try_from(pk) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa87>::decode(&enc_vk);
    let Ok(signature) = Signature::<MlDsa87>::try_from(sig) else {
        return false;
    };
    vk.verify(msg, &signature).is_ok()
}

fn verify_ml_dsa87_fips204(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk_bytes) = <[u8; PK_BYTES]>::try_from(pk) else {
        return false;
    };
    let Ok(pk_arr) = fips204::ml_dsa_87::PublicKey::try_from_bytes(pk_bytes) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; SIG_BYTES]>::try_from(sig) else {
        return false;
    };
    pk_arr.verify(msg, &sig_arr, &[])
}

/// Construye una atestación G10PQC2 a partir de la clave ML-DSA-87 y los
/// campos canónicos. `display` queda en `None`; el emisor puede rellenarlo.
#[allow(clippy::too_many_arguments)]
pub fn build_attestation_v2(
    pq: &DilithiumKeyPair,
    chain_id: u8,
    network_id: u16,
    fee_unit_code: u8,
    from: &[u8],
    to: &[u8],
    amount: u128,
    fee: u128,
    timestamp_unix: u64,
    nonce: [u8; NONCE_BYTES],
    ascii_payload: bool,
) -> Result<AttestationV2, String> {
    let msg = MessageV2 {
        chain_id,
        network_id,
        fee_unit_code,
        amount,
        fee,
        timestamp_unix,
        from: from.to_vec(),
        to: to.to_vec(),
        nonce,
    }
    .encode()
    .map_err(|e| e.to_string())?;
    let signature = pq.sign(&msg);
    if signature.len() != SIG_BYTES {
        return Err(format!(
            "firma ML-DSA-87 de {} B (esperado {SIG_BYTES})",
            signature.len()
        ));
    }
    let pubkey = pq.public_key_bytes();
    if pubkey.len() != PK_BYTES {
        return Err(format!(
            "pk ML-DSA-87 de {} B (esperado {PK_BYTES})",
            pubkey.len()
        ));
    }
    let digest = attestation_digest(&pubkey, &signature, &msg).map_err(|e| e.to_string())?;
    let payload: Vec<u8> = if ascii_payload {
        encode_payload_ascii(&digest)
    } else {
        encode_payload(&digest).to_vec()
    };
    Ok(AttestationV2 {
        schema: "G10PQC2".to_string(),
        format_version: FORMAT_VERSION,
        chain_id,
        network_id,
        fee_unit_code,
        from_bytes_hex: hex::encode(from),
        to_bytes_hex: hex::encode(to),
        amount: amount.to_string(),
        fee: fee.to_string(),
        timestamp_unix,
        nonce_hex: hex::encode(nonce),
        message_hex: hex::encode(&msg),
        payload_hex: hex::encode(&payload),
        digest_hex: hex::encode(digest),
        ml_dsa87_pubkey_hex: hex::encode(&pubkey),
        ml_dsa87_signature_hex: hex::encode(&signature),
        display: None,
    })
}

/// Verificación G10PQC2 (diseño §6): valida esquema/versión, registro,
/// bytes canónicos, mensaje, payload, digest, firma dual ML-DSA-87 y display
/// declarado. Devuelve error estructurado y no confía en campos derivados.
pub fn verify_attestation_v2(att: &AttestationV2) -> Result<VerifiedV2, VerificationError> {
    if att.schema != "G10PQC2" {
        return Err(VerificationError::WrongSchema(att.schema.clone()));
    }
    if att.format_version != FORMAT_VERSION {
        return Err(VerificationError::UnsupportedFormatVersion(
            att.format_version,
        ));
    }
    validate_registry(att.chain_id, att.network_id, att.fee_unit_code)?;

    let from = decode_hex_lower(&att.from_bytes_hex, "from_bytes_hex")?;
    let to = decode_hex_lower(&att.to_bytes_hex, "to_bytes_hex")?;
    validate_address_bytes(att.chain_id, &from)?;
    validate_address_bytes(att.chain_id, &to)?;
    let nonce_bytes = decode_hex_lower(&att.nonce_hex, "nonce_hex")?;
    if nonce_bytes.len() != NONCE_BYTES {
        return Err(VerificationError::NonceInvalidLength(nonce_bytes.len()));
    }
    let mut nonce = [0u8; NONCE_BYTES];
    nonce.copy_from_slice(&nonce_bytes);
    let amount = parse_canonical_u128(&att.amount, "amount")?;
    let fee = parse_canonical_u128(&att.fee, "fee")?;

    let message_bytes = decode_hex_lower(&att.message_hex, "message_hex")?;
    let message = MessageV2::decode(&message_bytes)?;
    let expected_message = MessageV2 {
        chain_id: att.chain_id,
        network_id: att.network_id,
        fee_unit_code: att.fee_unit_code,
        amount,
        fee,
        timestamp_unix: att.timestamp_unix,
        from: from.clone(),
        to: to.clone(),
        nonce,
    };
    if message != expected_message {
        return Err(VerificationError::MessageReconstructionMismatch);
    }
    if message.encode()? != message_bytes {
        return Err(VerificationError::MessageReconstructionMismatch);
    }

    let payload = decode_hex_lower(&att.payload_hex, "payload_hex")?;
    let payload_digest = decode_payload_strict(&payload)?;
    let digest_declared = decode_hex_lower(&att.digest_hex, "digest_hex")?;
    if digest_declared.len() != DIGEST_BYTES || digest_declared.as_slice() != payload_digest {
        return Err(VerificationError::PayloadDigestMismatch);
    }

    let pk = decode_hex_lower(&att.ml_dsa87_pubkey_hex, "ml_dsa87_pubkey_hex")?;
    let sig = decode_hex_lower(&att.ml_dsa87_signature_hex, "ml_dsa87_signature_hex")?;
    if pk.len() != PK_BYTES {
        return Err(VerificationError::PubkeyInvalid(format!(
            "pk ML-DSA-87 debe tener {PK_BYTES} B, tiene {}",
            pk.len()
        )));
    }
    let pk_bytes = <[u8; PK_BYTES]>::try_from(pk.as_slice()).map_err(|_| {
        VerificationError::PubkeyInvalid(format!("pk ML-DSA-87 debe tener {PK_BYTES} B"))
    })?;
    if fips204::ml_dsa_87::PublicKey::try_from_bytes(pk_bytes).is_err() {
        return Err(VerificationError::PubkeyInvalid(
            "pk ML-DSA-87 no decodifica en FIPS 204".into(),
        ));
    }
    if sig.len() != SIG_BYTES {
        return Err(VerificationError::InvalidEncoding(format!(
            "firma ML-DSA-87 debe tener {SIG_BYTES} B, tiene {}",
            sig.len()
        )));
    }
    let expected = attestation_digest(&pk, &sig, &message_bytes)?;
    if expected != payload_digest {
        return Err(VerificationError::PayloadDigestMismatch);
    }
    // D18: ambas implementaciones siempre; discrepancia = fallo.
    let ml_ok = verify_ml_dsa87_crate(&pk, &message_bytes, &sig);
    let fips_ok = verify_ml_dsa87_fips204(&pk, &message_bytes, &sig);
    match (ml_ok, fips_ok) {
        (true, true) => {}
        (false, false) => return Err(VerificationError::SignatureInvalid),
        _ => return Err(VerificationError::SignatureDisagreement),
    }

    if let Some(d) = &att.display {
        if let Some(c) = &d.chain {
            if Some(c.as_str()) != chain_name(att.chain_id) {
                return Err(VerificationError::DisplayMismatch(
                    "display.chain no coincide con chain_id".into(),
                ));
            }
        }
        if let Some(n) = &d.network {
            if Some(n.as_str()) != network_name(att.chain_id, att.network_id) {
                return Err(VerificationError::DisplayMismatch(
                    "display.network no coincide con chain/network_id".into(),
                ));
            }
        }
        if let Some(u) = &d.fee_unit {
            if Some(u.as_str()) != fee_unit_name(att.fee_unit_code) {
                return Err(VerificationError::DisplayMismatch(
                    "display.fee_unit no coincide con fee_unit_code".into(),
                ));
            }
        }
    }
    Ok(VerifiedV2 {
        chain_id: att.chain_id,
        network_id: att.network_id,
        fee_unit_code: att.fee_unit_code,
        amount,
        fee,
        payload_digest,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn p2wpkh(byte: u8) -> Vec<u8> {
        let mut v = vec![0x00, 0x14];
        v.extend(std::iter::repeat_n(byte, 20));
        v
    }

    fn normative_message() -> MessageV2 {
        MessageV2 {
            chain_id: CHAIN_BITCOIN,
            network_id: 0,
            fee_unit_code: UNIT_SAT,
            amount: 100_000,
            fee: 200,
            timestamp_unix: 1_800_000_000,
            from: p2wpkh(0x11),
            to: p2wpkh(0x22),
            nonce: std::array::from_fn(|i| i as u8),
        }
    }

    #[test]
    fn normative_vector_7e58bb7c_matches_byte_for_byte() {
        let msg = normative_message();
        let bytes = msg.encode().expect("mensaje válido");
        assert_eq!(bytes.len(), 132);
        assert_eq!(
            hex::encode(&bytes),
            "473130505143320101000000000000000000000000000000000186a0000000000000000000000000000000c8000000006b49d200001600141111111111111111111111111111111111111111001600142222222222222222222222222222222222222222000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        );
        let digest =
            attestation_digest(&[0u8; PK_BYTES], &[0u8; SIG_BYTES], &bytes).expect("digest");
        assert_eq!(
            hex::encode(digest),
            "7e58bb7cb287e6bb9fa686513acd121848ed1285ae952f0f359cb93998a0eb05"
        );
        assert_eq!(
            hex::encode(encode_payload(&digest)),
            "473130505143327e58bb7cb287e6bb9fa686513acd121848ed1285ae952f0f359cb93998a0eb05"
        );
        assert_eq!(MessageV2::decode(&bytes).expect("decode"), msg);
    }

    #[test]
    fn vector_normativo_json_no_cambia() {
        let raw = include_str!("../tests/vectors/g10pqc2_btc_vector.json");
        assert_eq!(
            hex::encode(Sha256::digest(raw.as_bytes())),
            "34238344353a3cd1ae8617e08ed8f0d6f6dfe0d7ebdd6d25d7062d53992b774c"
        );
        let v: serde_json::Value = serde_json::from_str(raw).expect("JSON vector");
        assert_eq!(
            v["expected_digest_hex"],
            "7e58bb7cb287e6bb9fa686513acd121848ed1285ae952f0f359cb93998a0eb05"
        );
    }

    #[test]
    fn unknown_or_missing_json_fields_rejected() {
        let pq = DilithiumKeyPair::from_seed(&[7u8; 48]);
        let att = build_attestation_v2(
            &pq,
            CHAIN_BITCOIN,
            0,
            UNIT_SAT,
            &p2wpkh(0x11),
            &p2wpkh(0x22),
            100_000,
            200,
            1_800_000_000,
            [0x42u8; 32],
            false,
        )
        .expect("att");
        let mut value = serde_json::to_value(&att).expect("json");
        value["verified"] = serde_json::json!(true);
        assert!(
            serde_json::from_value::<AttestationV2>(value).is_err(),
            "campo extra 'verified' debe ser rechazado por deny_unknown_fields"
        );
        let mut value = serde_json::to_value(&att).expect("json");
        let obj = value.as_object_mut().expect("objeto");
        obj.remove("fee");
        assert!(
            serde_json::from_value::<AttestationV2>(value).is_err(),
            "campo requerido faltante debe fallar al deserializar"
        );
    }

    #[test]
    fn message_encoding_rejects_noncanonical_and_unknown_registry() {
        assert!(validate_registry(1, 0, 0).is_ok());
        assert!(validate_registry(1, 0, 1).is_err());
        assert!(validate_registry(2, 1, 1).is_ok());
        assert!(validate_registry(3, 3, 2).is_ok());
        assert!(validate_registry(9, 0, 0).is_err());
        assert!(validate_registry(1, 9, 0).is_err());
        let msg = normative_message();
        let mut bytes = msg.encode().expect("msg");
        bytes.push(0);
        assert!(MessageV2::decode(&bytes).is_err());
        let mut bad = msg.clone();
        bad.from = vec![0x00; 22]; // no es P2WPKH
        assert!(bad.encode().is_err());
    }

    #[test]
    fn payload_binary_ascii_and_rejects_uppercase() {
        let d = [0x42u8; DIGEST_BYTES];
        assert_eq!(decode_payload(&encode_payload(&d)), Some(d));
        let ascii = encode_payload_ascii(&d);
        assert_eq!(ascii.len(), 72);
        assert_eq!(decode_payload(&ascii), Some(d));
        let mut bad = ascii.clone();
        bad[8] = b'A';
        assert_eq!(decode_payload(&bad), None);
        let mut old = encode_payload(&d);
        old[6] = b'1'; // G10PQC1
        assert_eq!(decode_payload(&old), None);
    }

    #[test]
    fn build_and_verify_g10pqc2_roundtrip_dual() {
        let pq = DilithiumKeyPair::from_seed(&[7u8; 48]);
        let att = build_attestation_v2(
            &pq,
            CHAIN_BITCOIN,
            0,
            UNIT_SAT,
            &p2wpkh(0x11),
            &p2wpkh(0x22),
            100_000,
            200,
            1_800_000_000,
            std::array::from_fn(|i| i as u8),
            false,
        )
        .expect("attestation");
        verify_attestation_v2(&att).expect("recibo válido");
        assert_eq!(att.schema, "G10PQC2");
        assert_eq!(att.payload_hex.len(), 78);
        assert_eq!(att.message_hex.len(), 264);

        // ASCII (Solana) y ETH con importes u128 > u64.
        let sol = build_attestation_v2(
            &pq,
            CHAIN_SOLANA,
            1,
            UNIT_LAMPORTS,
            &[0x33u8; 32],
            &[0x44u8; 32],
            0,
            5_000,
            1_800_000_001,
            [0x55u8; 32],
            true,
        )
        .expect("sol");
        verify_attestation_v2(&sol).expect("sol válido");
        assert_eq!(sol.payload_hex.len(), 144);
        let eth = build_attestation_v2(
            &pq,
            CHAIN_ETHEREUM,
            1,
            UNIT_WEI,
            &[0xaa; 20],
            &[0xbb; 20],
            u128::MAX / 2, // > u64: cubre wei de Ethereum
            u128::MAX,
            1_800_000_002,
            [0x77u8; 32],
            false,
        )
        .expect("eth");
        verify_attestation_v2(&eth).expect("eth válido");
    }

    #[test]
    fn verify_rejects_every_field_tamper() {
        let pq = DilithiumKeyPair::from_seed(&[7u8; 48]);
        let att = build_attestation_v2(
            &pq,
            CHAIN_BITCOIN,
            0,
            UNIT_SAT,
            &p2wpkh(0x11),
            &p2wpkh(0x22),
            100_000,
            200,
            1_800_000_000,
            std::array::from_fn(|i| i as u8),
            false,
        )
        .expect("att");
        verify_attestation_v2(&att).expect("válido");
        type Tamper = fn(&mut AttestationV2);
        let cases: [(&str, Tamper); 18] = [
            ("schema", |a| a.schema = "G10PQC1".into()),
            ("format_version", |a| a.format_version = 2),
            ("chain_id", |a| a.chain_id = CHAIN_ETHEREUM),
            ("network_id", |a| a.network_id = 2),
            ("fee_unit_code", |a| a.fee_unit_code = UNIT_WEI),
            ("from_bytes_hex", |a| {
                a.from_bytes_hex = hex::encode(p2wpkh(0x33))
            }),
            ("to_bytes_hex", |a| {
                a.to_bytes_hex = hex::encode(p2wpkh(0x44))
            }),
            ("amount", |a| a.amount = "100001".into()),
            ("fee", |a| a.fee = "201".into()),
            ("timestamp_unix", |a| a.timestamp_unix += 1),
            ("nonce_hex", |a| a.nonce_hex = "00".repeat(32)),
            ("message_hex", |a| a.message_hex.replace_range(0..2, "00")),
            ("payload_hex", |a| a.payload_hex.replace_range(14..16, "00")),
            ("digest_hex", |a| a.digest_hex.replace_range(0..2, "00")),
            ("pubkey", |a| {
                a.ml_dsa87_pubkey_hex.replace_range(0..2, "00")
            }),
            ("signature", |a| {
                a.ml_dsa87_signature_hex.replace_range(0..2, "00")
            }),
            ("display_chain", |a| {
                a.display = Some(DisplayV2 {
                    chain: Some("ethereum".into()),
                    ..Default::default()
                })
            }),
            ("uppercase_payload_hex", |a| {
                a.payload_hex = a.payload_hex.to_uppercase()
            }),
        ];
        for (name, tamper) in cases {
            let mut bad = att.clone();
            tamper(&mut bad);
            assert!(
                verify_attestation_v2(&bad).is_err(),
                "manipular {name} debe rechazarse"
            );
        }
    }
}

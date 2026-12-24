//! Atestación G10PQC2: mensaje binario canónico, digest con longitudes,
//! `network`/`fee_unit` firmados, nonce de 32 bytes crudos e importes u128.
//!
//! Diseño normativo: `docs/G10PQC2.md`. Este módulo implementa el mensaje,
//! el digest, el payload on-chain (39 B binario o 72 B ASCII) y la
//! verificación del recibo, con verificación dual ML-DSA-87
//! (`ml-dsa 0.1.3` vía `quantum-wallet` + `fips204 0.5.2`).

use fips204::traits::{SerDes as _, Verifier as _};
use quantum_wallet::dilithium::{verify_detached, DilithiumKeyPair};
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

/// Valida la combinación `chain_id` / `network_id` / `fee_unit_code` contra
/// el registro normativo de `docs/G10PQC2.md` §3.
pub fn validate_registry(chain_id: u8, network_id: u16, fee_unit_code: u8) -> Result<(), String> {
    let (networks, unit): (&[u16], u8) = match chain_id {
        CHAIN_BITCOIN => (&[0, 1, 2, 3], UNIT_SAT),
        CHAIN_ETHEREUM => (&[0, 1, 2], UNIT_WEI),
        CHAIN_SOLANA => (&[0, 1, 2, 3], UNIT_LAMPORTS),
        _ => return Err(format!("chain_id desconocido: {chain_id}")),
    };
    if !networks.contains(&network_id) {
        return Err(format!(
            "network_id {network_id} no pertenece a chain_id {chain_id}"
        ));
    }
    if fee_unit_code != unit {
        return Err(format!(
            "fee_unit_code {fee_unit_code} no corresponde a chain_id {chain_id} (esperado {unit})"
        ));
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
pub fn validate_address_bytes(chain_id: u8, bytes: &[u8]) -> Result<(), String> {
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
                return Err("from/to de Bitcoin no son un scriptPubKey soportado".into());
            }
        }
        CHAIN_ETHEREUM => {
            if bytes.len() != 20 {
                return Err("from/to de Ethereum deben tener 20 bytes".into());
            }
        }
        CHAIN_SOLANA => {
            if bytes.len() != 32 {
                return Err("from/to de Solana deben tener 32 bytes".into());
            }
        }
        other => return Err(format!("chain_id desconocido: {other}")),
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
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        validate_registry(self.chain_id, self.network_id, self.fee_unit_code)?;
        validate_address_bytes(self.chain_id, &self.from)?;
        validate_address_bytes(self.chain_id, &self.to)?;
        let from_len =
            u16::try_from(self.from.len()).map_err(|_| "from demasiado largo (u16)".to_string())?;
        let to_len =
            u16::try_from(self.to.len()).map_err(|_| "to demasiado largo (u16)".to_string())?;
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
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < 88 {
            return Err("mensaje G10PQC2 demasiado corto".into());
        }
        if &bytes[..7] != MAGIC {
            return Err("magic G10PQC2 ausente".into());
        }
        let version = bytes[7];
        if version != FORMAT_VERSION {
            return Err(format!("format_version no soportada: {version}"));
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
            *bytes.get(pos).ok_or("mensaje truncado en from_len")?,
            *bytes.get(pos + 1).ok_or("mensaje truncado en from_len")?,
        ]) as usize;
        pos += 2;
        let from = bytes
            .get(pos..pos + from_len)
            .ok_or("mensaje truncado en from")?
            .to_vec();
        pos += from_len;
        let to_len = u16::from_be_bytes([
            *bytes.get(pos).ok_or("mensaje truncado en to_len")?,
            *bytes.get(pos + 1).ok_or("mensaje truncado en to_len")?,
        ]) as usize;
        pos += 2;
        let to = bytes
            .get(pos..pos + to_len)
            .ok_or("mensaje truncado en to")?
            .to_vec();
        pos += to_len;
        let nonce_slice = bytes
            .get(pos..pos + NONCE_BYTES)
            .ok_or("mensaje truncado en nonce")?;
        pos += NONCE_BYTES;
        if pos != bytes.len() {
            return Err("mensaje con bytes extra".into());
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
        if msg.encode()? != bytes {
            return Err("mensaje no canónico".into());
        }
        Ok(msg)
    }
}

/// Digest G10PQC2 con longitudes big-endian.
pub fn attestation_digest(
    pk: &[u8],
    sig: &[u8],
    message: &[u8],
) -> Result<[u8; DIGEST_BYTES], String> {
    if pk.len() != PK_BYTES {
        return Err(format!("pk debe tener {PK_BYTES} B, tiene {}", pk.len()));
    }
    if sig.len() != SIG_BYTES {
        return Err(format!(
            "firma debe tener {SIG_BYTES} B, tiene {}",
            sig.len()
        ));
    }
    let msg_len = u32::try_from(message.len()).map_err(|_| "mensaje > u32".to_string())?;
    let pk_len = u16::try_from(pk.len()).map_err(|_| "pk > u16".to_string())?;
    let sig_len = u16::try_from(sig.len()).map_err(|_| "firma > u16".to_string())?;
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
pub struct DisplayV2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_unit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

fn decode_hex_lower(s: &str, field: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) || !is_lower_hex(s) {
        return Err(format!("{field} debe ser hex minúsculas de longitud par"));
    }
    hex::decode(s).map_err(|e| format!("{field} hex: {e}"))
}

fn parse_canonical_u128(s: &str, field: &str) -> Result<u128, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{field} no es decimal canónico"));
    }
    let v: u128 = s
        .parse()
        .map_err(|e| format!("{field} fuera de u128: {e}"))?;
    if v.to_string() != s {
        return Err(format!("{field} no es decimal canónico (ceros iniciales)"));
    }
    Ok(v)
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
    .encode()?;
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
    let digest = attestation_digest(&pubkey, &signature, &msg)?;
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
/// declarado. No confía en campos derivados.
pub fn verify_attestation_v2(att: &AttestationV2) -> Result<(), String> {
    if att.schema != "G10PQC2" {
        return Err(format!("schema no es G10PQC2: {}", att.schema));
    }
    if att.format_version != FORMAT_VERSION {
        return Err(format!(
            "format_version no soportada: {}",
            att.format_version
        ));
    }
    validate_registry(att.chain_id, att.network_id, att.fee_unit_code)?;

    let from = decode_hex_lower(&att.from_bytes_hex, "from_bytes_hex")?;
    let to = decode_hex_lower(&att.to_bytes_hex, "to_bytes_hex")?;
    validate_address_bytes(att.chain_id, &from)?;
    validate_address_bytes(att.chain_id, &to)?;
    let nonce_bytes = decode_hex_lower(&att.nonce_hex, "nonce_hex")?;
    if nonce_bytes.len() != NONCE_BYTES {
        return Err(format!("nonce debe tener {NONCE_BYTES} B"));
    }
    let mut nonce = [0u8; NONCE_BYTES];
    nonce.copy_from_slice(&nonce_bytes);
    let amount = parse_canonical_u128(&att.amount, "amount")?;
    let fee = parse_canonical_u128(&att.fee, "fee")?;

    let message_bytes = decode_hex_lower(&att.message_hex, "message_hex")?;
    let message = MessageV2::decode(&message_bytes)?;
    if message
        != (MessageV2 {
            chain_id: att.chain_id,
            network_id: att.network_id,
            fee_unit_code: att.fee_unit_code,
            amount,
            fee,
            timestamp_unix: att.timestamp_unix,
            from: from.clone(),
            to: to.clone(),
            nonce,
        })
    {
        return Err("message_hex no coincide con los campos canónicos del recibo".into());
    }
    if message.encode()? != message_bytes {
        return Err("message_hex no es el mensaje canónico".into());
    }

    let payload = decode_hex_lower(&att.payload_hex, "payload_hex")?;
    let payload_digest = decode_payload(&payload)
        .ok_or_else(|| "payload sin tag G10PQC2 o formato no canónico".to_string())?;
    let digest_declared = decode_hex_lower(&att.digest_hex, "digest_hex")?;
    if digest_declared.len() != DIGEST_BYTES || digest_declared.as_slice() != payload_digest {
        return Err("digest_hex no coincide con el digest del payload on-chain".into());
    }

    let pk = decode_hex_lower(&att.ml_dsa87_pubkey_hex, "ml_dsa87_pubkey_hex")?;
    let sig = decode_hex_lower(&att.ml_dsa87_signature_hex, "ml_dsa87_signature_hex")?;
    if pk.len() != PK_BYTES {
        return Err(format!("pk ML-DSA-87 debe tener {PK_BYTES} B"));
    }
    if sig.len() != SIG_BYTES {
        return Err(format!("firma ML-DSA-87 debe tener {SIG_BYTES} B"));
    }
    let expected = attestation_digest(&pk, &sig, &message_bytes)?;
    if expected != payload_digest {
        return Err("el digest on-chain no coincide con pk+firma+mensaje".into());
    }
    if !verify_detached(&pk, &message_bytes, &sig) {
        return Err("firma ML-DSA-87 inválida (ml-dsa 0.1.3)".into());
    }
    if !verify_ml_dsa87_fips204(&pk, &message_bytes, &sig) {
        return Err("firma ML-DSA-87 inválida (fips204 0.5.2)".into());
    }

    if let Some(d) = &att.display {
        if let Some(c) = &d.chain {
            if Some(c.as_str()) != chain_name(att.chain_id) {
                return Err("display.chain no coincide con chain_id".into());
            }
        }
        if let Some(n) = &d.network {
            if Some(n.as_str()) != network_name(att.chain_id, att.network_id) {
                return Err("display.network no coincide con chain/network_id".into());
            }
        }
        if let Some(u) = &d.fee_unit {
            if Some(u.as_str()) != fee_unit_name(att.fee_unit_code) {
                return Err("display.fee_unit no coincide con fee_unit_code".into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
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

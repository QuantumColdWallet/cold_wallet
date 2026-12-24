//! Atestación híbrida ML-DSA-87 con envelope `G10PQC1`.
//!
//! Bitcoin testnet4, Ethereum Sepolia y Solana devnet no verifican ML-DSA-87
//! de forma nativa (solo BTQ tiene P2MR/`OP_CHECKSIGDILITHIUM`). Este módulo
//! define una atestación híbrida: la transacción nativa (firmada con la clave
//! clásica de la cartera, sin modificar el código original de BTC/ETH/SOL)
//! lleva en sus datos un compromiso de 32 B:
//!
//! ```text
//! payload = "G10PQC1" || SHA-256("G10PQC1-attestation-v1" || pk || sig || msg)
//! ```
//!
//! La firma ML-DSA-87 (`DilithiumKeyPair`, 2 592 B de pubkey y 4 627 B de
//! firma) y el mensaje canónico se publican en el recibo JSON; cualquiera
//! puede verificar el compromiso contra la cadena y después verificar la firma
//! ML-DSA-87 con la clave pública. El compromiso de 32 B mantiene el fee
//! mínimo (el sobre completo de 7 219 B no cabe en una tx de Solana —límite
//! 4 096 B— y encarece Bitcoin ~12× a 1 sat/vB).

use quantum_wallet::dilithium::{verify_detached, DilithiumKeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Etiqueta del sobre en los datos on-chain (7 B ASCII).
pub const ENVELOPE_TAG: &[u8; 7] = b"G10PQC1";
/// Dominio de separación para el digest de la atestación.
pub const DIGEST_DOMAIN: &[u8] = b"G10PQC1-attestation-v1";
/// Bytes del digest SHA-256.
pub const DIGEST_BYTES: usize = 32;
/// Bytes del payload on-chain: etiqueta + digest.
pub const PAYLOAD_BYTES: usize = ENVELOPE_TAG.len() + DIGEST_BYTES;
/// Payload ASCII para cadenas que exigen texto UTF-8 en datos (memo de Solana):
/// `G10PQC1:<hex de 64 chars>` = 72 B.
pub const ASCII_PAYLOAD_BYTES: usize = ENVELOPE_TAG.len() + 1 + 2 * DIGEST_BYTES;
const ASCII_PREFIX: &[u8] = b"G10PQC1:";

/// Construye el mensaje canónico que firma ML-DSA-87.
///
/// Formato: `G10PQC1|chain=<c>|from=<f>|to=<t>|amount=<a>|fee=<f>|ts=<u>|nonce=<hex>`.
pub fn canonical_message(
    chain: &str,
    from: &str,
    to: &str,
    amount: u64,
    fee: u64,
    timestamp_unix: u64,
    nonce: &[u8; 8],
) -> String {
    format!(
        "G10PQC1|chain={chain}|from={from}|to={to}|amount={amount}|fee={fee}|ts={timestamp_unix}|nonce={}",
        hex::encode(nonce)
    )
}

/// Digest de atestación: SHA-256(dominio || pk (2 592 B) || sig (4 627 B) || mensaje).
pub fn attestation_digest(pubkey: &[u8], signature: &[u8], message: &[u8]) -> [u8; DIGEST_BYTES] {
    let mut hasher = Sha256::new();
    hasher.update(DIGEST_DOMAIN);
    hasher.update(pubkey);
    hasher.update(signature);
    hasher.update(message);
    let out = hasher.finalize();
    let mut digest = [0u8; DIGEST_BYTES];
    digest.copy_from_slice(&out);
    digest
}

/// Payload on-chain binario: `G10PQC1` || digest (39 B).
pub fn encode_payload(digest: &[u8; DIGEST_BYTES]) -> [u8; PAYLOAD_BYTES] {
    let mut payload = [0u8; PAYLOAD_BYTES];
    payload[..ENVELOPE_TAG.len()].copy_from_slice(ENVELOPE_TAG);
    payload[ENVELOPE_TAG.len()..].copy_from_slice(digest);
    payload
}

/// Payload ASCII para memo UTF-8 de Solana: `G10PQC1:<hex>` (72 B).
pub fn encode_payload_ascii(digest: &[u8; DIGEST_BYTES]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ASCII_PAYLOAD_BYTES);
    out.extend_from_slice(ASCII_PREFIX);
    out.extend_from_slice(hex::encode(digest).as_bytes());
    out
}

/// Extrae el digest de un payload on-chain: acepta el formato binario (39 B)
/// o el ASCII `G10PQC1:<hex>` (72 B, memo de Solana).
pub fn decode_payload(payload: &[u8]) -> Option<[u8; DIGEST_BYTES]> {
    if payload.len() == PAYLOAD_BYTES && &payload[..ENVELOPE_TAG.len()] == ENVELOPE_TAG {
        let mut digest = [0u8; DIGEST_BYTES];
        digest.copy_from_slice(&payload[ENVELOPE_TAG.len()..]);
        return Some(digest);
    }
    if payload.len() == ASCII_PAYLOAD_BYTES && payload.starts_with(ASCII_PREFIX) {
        let text = std::str::from_utf8(&payload[ASCII_PREFIX.len()..]).ok()?;
        let bytes = hex::decode(text).ok()?;
        if bytes.len() != DIGEST_BYTES {
            return None;
        }
        let mut digest = [0u8; DIGEST_BYTES];
        digest.copy_from_slice(&bytes);
        return Some(digest);
    }
    None
}

/// Atestación ML-DSA-87 emitida para una cadena (recibo serializable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    pub chain: String,
    pub network: String,
    pub from: String,
    pub to: String,
    pub amount: u64,
    pub fee: u64,
    pub fee_unit: String,
    pub timestamp_unix: u64,
    pub message: String,
    pub payload_hex: String,
    pub digest_hex: String,
    pub ml_dsa87_pubkey_hex: String,
    pub ml_dsa87_signature_hex: String,
    pub ml_dsa87_verified: bool,
}

/// Firma `message` con la clave ML-DSA-87 de la cartera y construye la
/// atestación (payload + recibo).
#[allow(clippy::too_many_arguments)]
pub fn build_attestation(
    pq: &DilithiumKeyPair,
    chain: &str,
    network: &str,
    from: &str,
    to: &str,
    amount: u64,
    fee: u64,
    fee_unit: &str,
    timestamp_unix: u64,
    nonce: &[u8; 8],
    ascii_payload: bool,
) -> Attestation {
    let message = canonical_message(chain, from, to, amount, fee, timestamp_unix, nonce);
    let signature = pq.sign(message.as_bytes());
    let pubkey = pq.public_key_bytes();
    let verified = verify_detached(&pubkey, message.as_bytes(), &signature);
    let digest = attestation_digest(&pubkey, &signature, message.as_bytes());
    let payload: Vec<u8> = if ascii_payload {
        encode_payload_ascii(&digest)
    } else {
        encode_payload(&digest).to_vec()
    };
    Attestation {
        chain: chain.to_string(),
        network: network.to_string(),
        from: from.to_string(),
        to: to.to_string(),
        amount,
        fee,
        fee_unit: fee_unit.to_string(),
        timestamp_unix,
        message,
        payload_hex: hex::encode(payload),
        digest_hex: hex::encode(digest),
        ml_dsa87_pubkey_hex: hex::encode(&pubkey),
        ml_dsa87_signature_hex: hex::encode(&signature),
        ml_dsa87_verified: verified,
    }
}

/// Extrae y valida el nonce (8 B) del mensaje canónico. Exige que el
/// mensaje tenga exactamente el formato
/// `G10PQC1|chain=...|from=...|to=...|amount=...|fee=...|ts=...|nonce=<16 hex>`.
fn parse_canonical_message(message: &str) -> Result<[u8; 8], String> {
    let parts: Vec<&str> = message.split('|').collect();
    if parts.len() != 8 || parts[0] != "G10PQC1" {
        return Err("mensaje canónico mal formado".to_string());
    }
    let chain = parts[1]
        .strip_prefix("chain=")
        .ok_or_else(|| "mensaje sin chain=".to_string())?;
    let from = parts[2]
        .strip_prefix("from=")
        .ok_or_else(|| "mensaje sin from=".to_string())?;
    let to = parts[3]
        .strip_prefix("to=")
        .ok_or_else(|| "mensaje sin to=".to_string())?;
    let amount: u64 = parts[4]
        .strip_prefix("amount=")
        .ok_or_else(|| "mensaje sin amount=".to_string())?
        .parse()
        .map_err(|e| format!("amount inválido: {e}"))?;
    let fee: u64 = parts[5]
        .strip_prefix("fee=")
        .ok_or_else(|| "mensaje sin fee=".to_string())?
        .parse()
        .map_err(|e| format!("fee inválido: {e}"))?;
    let timestamp_unix: u64 = parts[6]
        .strip_prefix("ts=")
        .ok_or_else(|| "mensaje sin ts=".to_string())?
        .parse()
        .map_err(|e| format!("ts inválido: {e}"))?;
    let nonce_hex = parts[7]
        .strip_prefix("nonce=")
        .ok_or_else(|| "mensaje sin nonce=".to_string())?;
    if nonce_hex.len() != 16 {
        return Err("nonce debe tener 8 bytes (16 hex)".to_string());
    }
    let nonce_bytes = hex::decode(nonce_hex).map_err(|e| format!("nonce hex: {e}"))?;
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&nonce_bytes);
    if canonical_message(chain, from, to, amount, fee, timestamp_unix, &nonce) != message {
        return Err("mensaje canónico no normalizado".to_string());
    }
    Ok(nonce)
}

/// Verifica una atestación desde el recibo: recompone el payload, recalcula el
/// digest, ata el mensaje a los metadatos declarados y verifica la firma
/// ML-DSA-87 con la pubkey del recibo.
pub fn verify_attestation(att: &Attestation) -> Result<(), String> {
    let payload = hex::decode(&att.payload_hex).map_err(|e| format!("payload hex: {e}"))?;
    let digest = decode_payload(&payload)
        .ok_or_else(|| "payload sin etiqueta G10PQC1 o longitud incorrecta".to_string())?;
    let digest_declared = hex::decode(&att.digest_hex).map_err(|e| format!("digest hex: {e}"))?;
    if digest_declared.as_slice() != digest {
        return Err("digest_hex del recibo no coincide con el payload on-chain".to_string());
    }

    // Ata los metadatos declarados al mensaje firmado: no basta con que la
    // firma verifique el mensaje; el mensaje debe ser exactamente el canónico
    // construido con chain/from/to/amount/fee/ts/nonce del recibo.
    let nonce = parse_canonical_message(&att.message)?;
    let canonical = canonical_message(
        &att.chain,
        &att.from,
        &att.to,
        att.amount,
        att.fee,
        att.timestamp_unix,
        &nonce,
    );
    if canonical != att.message {
        return Err("el mensaje del recibo no coincide con los metadatos declarados".to_string());
    }
    let expected_unit = match att.chain.as_str() {
        "bitcoin" => "sat",
        "ethereum" => "wei",
        "solana" => "lamports",
        _ => return Err(format!("chain desconocida en el recibo: {}", att.chain)),
    };
    if att.fee_unit != expected_unit {
        return Err(format!(
            "fee_unit '{}' no corresponde a chain '{}' (esperado '{}')",
            att.fee_unit, att.chain, expected_unit
        ));
    }
    let expected_network = match att.chain.as_str() {
        "bitcoin" => "bitcoin-",
        "ethereum" => "ethereum-",
        "solana" => "solana-",
        _ => unreachable!(),
    };
    if !att.network.starts_with(expected_network) {
        return Err(format!(
            "network '{}' no corresponde a chain '{}'",
            att.network, att.chain
        ));
    }

    let pubkey = hex::decode(&att.ml_dsa87_pubkey_hex).map_err(|e| format!("pubkey hex: {e}"))?;
    let signature =
        hex::decode(&att.ml_dsa87_signature_hex).map_err(|e| format!("firma hex: {e}"))?;
    let expected = attestation_digest(&pubkey, &signature, att.message.as_bytes());
    if digest != expected {
        return Err("el digest on-chain no coincide con pk+firma+mensaje".to_string());
    }
    if !verify_detached(&pubkey, att.message.as_bytes(), &signature) {
        return Err("firma ML-DSA-87 inválida".to_string());
    }
    if !att.ml_dsa87_verified {
        return Err("la atestación se marcó como no verificada al crearse".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keypair() -> DilithiumKeyPair {
        DilithiumKeyPair::from_seed(&[7_u8; 48])
    }

    #[test]
    fn ml_dsa87_sizes_match_original_crate() {
        let pq = test_keypair();
        let pk = pq.public_key_bytes();
        let sig = pq.sign(b"m");
        assert_eq!(pk.len(), 2_592, "pubkey ML-DSA-87");
        assert_eq!(sig.len(), 4_627, "firma ML-DSA-87");
        assert!(pq.verify(b"m", &sig));
        assert!(!pq.verify(b"otro", &sig));
    }

    #[test]
    fn payload_roundtrip_and_length() {
        let digest = [0x42_u8; DIGEST_BYTES];
        let payload = encode_payload(&digest);
        assert_eq!(payload.len(), PAYLOAD_BYTES);
        assert_eq!(payload.len(), 39);
        assert_eq!(&payload[..7], ENVELOPE_TAG);
        assert_eq!(decode_payload(&payload), Some(digest));
        assert_eq!(decode_payload(&payload[..38]), None);
        let mut bad = payload;
        bad[0] = b'X';
        assert_eq!(decode_payload(&bad), None);
    }

    #[test]
    fn attestation_roundtrip_verifies() {
        let pq = test_keypair();
        let att = build_attestation(
            &pq,
            "bitcoin",
            "bitcoin-testnet4",
            "tb1qfrom",
            "tb1qto",
            99_839,
            161,
            "sat",
            1_797_991_000,
            &[1, 2, 3, 4, 5, 6, 7, 8],
            false,
        );
        assert!(att.ml_dsa87_verified);
        assert_eq!(att.ml_dsa87_pubkey_hex.len(), 2_592 * 2);
        assert_eq!(att.ml_dsa87_signature_hex.len(), 4_627 * 2);
        assert_eq!(att.payload_hex.len(), 78);
        assert!(att.message.contains("chain=bitcoin"));
        assert!(att.message.contains("fee=161"));
        verify_attestation(&att).expect("atestación válida");

        // Manipular la firma o el mensaje invalida la atestación.
        let mut tampered = att.clone();
        tampered.message.push(' ');
        assert!(verify_attestation(&tampered).is_err());
        let mut tampered = att;
        let mut sig = hex::decode(&tampered.ml_dsa87_signature_hex).unwrap();
        sig[0] ^= 0x01;
        tampered.ml_dsa87_signature_hex = hex::encode(sig);
        assert!(verify_attestation(&tampered).is_err());
    }

    #[test]
    fn attestation_binds_metadata_to_message() {
        let pq = test_keypair();
        let att = build_attestation(
            &pq,
            "bitcoin",
            "bitcoin-testnet4",
            "tb1qfrom",
            "tb1qto",
            99_839,
            161,
            "sat",
            1_797_991_000,
            &[1, 2, 3, 4, 5, 6, 7, 8],
            false,
        );
        verify_attestation(&att).expect("atestación válida");

        type Tamper = fn(&mut Attestation);
        let cases: [(&str, Tamper); 12] = [
            ("chain", |a| a.chain = "ethereum".into()),
            ("from", |a| a.from = "tb1qother".into()),
            ("to", |a| a.to = "tb1qother".into()),
            ("amount", |a| a.amount += 1),
            ("fee", |a| a.fee += 1),
            ("timestamp_unix", |a| a.timestamp_unix += 1),
            ("network", |a| a.network = "ethereum-sepolia".into()),
            ("fee_unit", |a| a.fee_unit = "wei".into()),
            ("digest_hex", |a| {
                a.digest_hex.replace_range(..2, "ff");
            }),
            ("payload_hex", |a| {
                a.payload_hex.replace_range(14..16, "ff");
            }),
            ("nonce_en_mensaje", |a| {
                let last = a.message.pop().unwrap();
                a.message.push(if last == '0' { '1' } else { '0' });
            }),
            ("ml_dsa87_verified", |a| a.ml_dsa87_verified = false),
        ];
        for (name, tamper) in cases {
            let mut bad = att.clone();
            tamper(&mut bad);
            assert!(
                verify_attestation(&bad).is_err(),
                "manipular {} no debe verificar",
                name
            );
        }
    }

    #[test]
    fn ascii_payload_roundtrip() {
        let digest = [0xab_u8; DIGEST_BYTES];
        let payload = encode_payload_ascii(&digest);
        assert_eq!(payload.len(), ASCII_PAYLOAD_BYTES);
        assert_eq!(payload.len(), 72);
        assert!(payload.starts_with(b"G10PQC1:"));
        assert!(std::str::from_utf8(&payload).is_ok());
        assert_eq!(decode_payload(&payload), Some(digest));
        // El binario y el ASCII decodifican al mismo digest.
        assert_eq!(decode_payload(&encode_payload(&digest)), Some(digest));
        let mut bad = payload;
        bad[10] = b'z';
        assert_eq!(decode_payload(&bad), None);
    }

    #[test]
    fn digest_is_domain_separated() {
        let pk = [1_u8; 4];
        let sig = [2_u8; 4];
        let msg = b"hola";
        let d1 = attestation_digest(&pk, &sig, msg);
        let mut msg2 = msg.to_vec();
        msg2.push(0);
        let d2 = attestation_digest(&pk, &sig, &msg2);
        assert_ne!(d1, d2);
        let mut hasher = Sha256::new();
        hasher.update(DIGEST_DOMAIN);
        hasher.update(pk);
        hasher.update(sig);
        hasher.update(msg);
        assert_eq!(d1.as_slice(), hasher.finalize().as_slice());
    }
}

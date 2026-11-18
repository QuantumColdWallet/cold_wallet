//! QR code communication protocol for cold wallet ↔ companion app.
//!
//! **Version 2 (Quantum-Secure)**:
//! - ML-DSA-87 signature of the payload
//! - Anti-replay with nonce and expiration
//! - Relying Party binding (rp_id_hash)
//! - Multi-frame fragmentation for signatures > 1000 bytes
//! - Optional transparency log via opaque commitments

use crate::dilithium::DilithiumKeyPair;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;

/// Maximum QR frame payload size (safe for QR version 40 with M error correction).
pub const MAX_QR_FRAME_SIZE: usize = 1000;

/// Header size in bytes (session_id: 4, frame_index: 2, total_frames: 2, checksum: 4).
pub const QR_HEADER_SIZE: usize = 12;

/// Protocol version.
pub const QR_PROTOCOL_VERSION: u8 = 2;

/// Default expiration time (5 minutes).
pub const DEFAULT_EXPIRY_SECONDS: u64 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QrError {
    FrameTooLarge(usize),
    InvalidFrameCount(u16, u16),
    ChecksumMismatch,
    MissingFrames,
    SessionMismatch(u32, u32),
    EmptyPayload,
    InvalidBase64,
    // v2 errors
    Expired,
    NonceReused,
    RpIdMismatch,
    InvalidSignature,
    UnsupportedVersion(u8),
    MalformedPayload(String),
}

// ============================================================================
// QR Frame (v1 fragmentation)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrFrame {
    pub session_id: u32,
    pub frame_index: u16,
    pub total_frames: u16,
    pub payload: Vec<u8>,
    pub checksum: u32,
}

impl QrFrame {
    pub fn new(session_id: u32, frame_index: u16, total_frames: u16, payload: Vec<u8>) -> Self {
        let checksum = compute_checksum(&payload);
        QrFrame {
            session_id,
            frame_index,
            total_frames,
            payload,
            checksum,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(QR_HEADER_SIZE + self.payload.len());
        data.extend_from_slice(&self.session_id.to_be_bytes());
        data.extend_from_slice(&self.frame_index.to_be_bytes());
        data.extend_from_slice(&self.total_frames.to_be_bytes());
        data.extend_from_slice(&self.checksum.to_be_bytes());
        data.extend_from_slice(&self.payload);
        data
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, QrError> {
        if data.len() < QR_HEADER_SIZE {
            return Err(QrError::EmptyPayload);
        }
        let session_id = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let frame_index = u16::from_be_bytes([data[4], data[5]]);
        let total_frames = u16::from_be_bytes([data[6], data[7]]);
        let checksum = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
        let payload = data[QR_HEADER_SIZE..].to_vec();

        let frame = QrFrame {
            session_id,
            frame_index,
            total_frames,
            payload,
            checksum,
        };

        if compute_checksum(&frame.payload) != frame.checksum {
            return Err(QrError::ChecksumMismatch);
        }
        Ok(frame)
    }

    pub fn to_base64(&self) -> String {
        base64_encode(&self.to_bytes())
    }

    pub fn from_base64(s: &str) -> Result<Self, QrError> {
        let bytes = base64_decode(s)?;
        Self::from_bytes(&bytes)
    }
}

fn compute_checksum(data: &[u8]) -> u32 {
    let hash = Sha256::digest(data);
    u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]])
}

// ============================================================================
// QR Session
// ============================================================================

#[derive(Debug, Clone)]
pub struct QrSession {
    pub session_id: u32,
    pub max_frame_size: usize,
}

impl QrSession {
    pub fn new(session_id: u32) -> Self {
        QrSession {
            session_id,
            max_frame_size: MAX_QR_FRAME_SIZE,
        }
    }

    pub fn split(&self, data: &[u8]) -> Result<Vec<QrFrame>, QrError> {
        if data.is_empty() {
            return Err(QrError::EmptyPayload);
        }
        if data.len() <= self.max_frame_size {
            return Ok(vec![QrFrame::new(self.session_id, 0, 1, data.to_vec())]);
        }

        let total = data.len().div_ceil(self.max_frame_size) as u16;
        if total > 1000 {
            return Err(QrError::FrameTooLarge(data.len()));
        }

        let mut frames = Vec::with_capacity(total as usize);
        for (i, chunk) in data.chunks(self.max_frame_size).enumerate() {
            frames.push(QrFrame::new(
                self.session_id,
                i as u16,
                total,
                chunk.to_vec(),
            ));
        }
        Ok(frames)
    }

    pub fn reassemble(&self, frames: &[QrFrame]) -> Result<Vec<u8>, QrError> {
        if frames.is_empty() {
            return Err(QrError::MissingFrames);
        }

        let total = frames[0].total_frames;
        if frames.len() != total as usize {
            return Err(QrError::InvalidFrameCount(frames.len() as u16, total));
        }

        let mut sorted: Vec<&QrFrame> = frames.iter().collect();
        sorted.sort_by_key(|f| f.frame_index);

        let mut result = Vec::new();
        for (i, frame) in sorted.iter().enumerate() {
            if frame.session_id != self.session_id {
                return Err(QrError::SessionMismatch(frame.session_id, self.session_id));
            }
            if frame.frame_index != i as u16 {
                return Err(QrError::MissingFrames);
            }
            if compute_checksum(&frame.payload) != frame.checksum {
                return Err(QrError::ChecksumMismatch);
            }
            result.extend_from_slice(&frame.payload);
        }
        Ok(result)
    }
}

// ============================================================================
// v2: Quantum-Secure QR Payload
// ============================================================================

/// A quantum-secure QR payload signed with ML-DSA-87.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureQrPayload {
    pub version: u8,
    pub session_id: u32,
    pub nonce: [u8; 32],
    pub rp_id: String,
    pub rp_id_hash: [u8; 32],
    pub expires_at: u64,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SecureQrPayload {
    /// Creates and signs a new secure QR payload.
    pub fn new(
        session_id: u32,
        rp_id: &str,
        payload: Vec<u8>,
        expires_at: u64,
        keypair: &DilithiumKeyPair,
    ) -> Self {
        use rand::RngCore;
        let mut nonce = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut nonce);

        let rp_id_hash: [u8; 32] = Sha256::digest(rp_id.as_bytes()).into();

        let unsigned = SecureQrPayload {
            version: QR_PROTOCOL_VERSION,
            session_id,
            nonce,
            rp_id: rp_id.to_string(),
            rp_id_hash,
            expires_at,
            payload: payload.clone(),
            signature: Vec::new(),
        };

        let canonical = unsigned.canonical_bytes();
        let signature = keypair.sign(&canonical);

        SecureQrPayload {
            signature,
            ..unsigned
        }
    }

    /// Canonical byte encoding used for signing (excludes the signature field).
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut data = Vec::new();
        data.push(self.version);
        data.extend_from_slice(&self.session_id.to_be_bytes());
        data.extend_from_slice(&self.nonce);
        data.extend_from_slice(&(self.rp_id.len() as u16).to_be_bytes());
        data.extend_from_slice(self.rp_id.as_bytes());
        data.extend_from_slice(&self.rp_id_hash);
        data.extend_from_slice(&self.expires_at.to_be_bytes());
        data.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        data.extend_from_slice(&self.payload);
        data
    }

    /// Verifies signature, expiration, RP binding, and nonce freshness.
    pub fn verify(
        &self,
        public_key_bytes: &[u8],
        expected_rp_id: &str,
        current_time: u64,
        nonce_cache: &mut NonceCache,
    ) -> Result<(), QrError> {
        if self.version != QR_PROTOCOL_VERSION {
            return Err(QrError::UnsupportedVersion(self.version));
        }
        if current_time > self.expires_at {
            return Err(QrError::Expired);
        }
        let expected_hash: [u8; 32] = Sha256::digest(expected_rp_id.as_bytes()).into();
        if self.rp_id_hash != expected_hash || self.rp_id != expected_rp_id {
            return Err(QrError::RpIdMismatch);
        }
        if nonce_cache.contains(&self.nonce) {
            return Err(QrError::NonceReused);
        }
        if !verify_pq_signature(public_key_bytes, &self.signature, &self.canonical_bytes()) {
            return Err(QrError::InvalidSignature);
        }
        nonce_cache.insert(self.nonce);
        Ok(())
    }

    /// Serializes to a compact binary format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut data = Vec::new();
        data.push(self.version);
        data.extend_from_slice(&self.session_id.to_be_bytes());
        data.extend_from_slice(&self.nonce);
        data.extend_from_slice(&(self.rp_id.len() as u16).to_be_bytes());
        data.extend_from_slice(self.rp_id.as_bytes());
        data.extend_from_slice(&self.rp_id_hash);
        data.extend_from_slice(&self.expires_at.to_be_bytes());
        data.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        data.extend_from_slice(&self.payload);
        data.extend_from_slice(&(self.signature.len() as u16).to_be_bytes());
        data.extend_from_slice(&self.signature);
        data
    }

    /// Deserializes from compact binary.
    pub fn from_bytes(data: &[u8]) -> Result<Self, QrError> {
        let mut pos = 0usize;

        if data.is_empty() {
            return Err(QrError::EmptyPayload);
        }
        let version = data[pos];
        pos += 1;

        if data.len() < pos + 4 + 32 + 2 {
            return Err(QrError::MalformedPayload("truncated header".into()));
        }
        let session_id =
            u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        pos += 4;

        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&data[pos..pos + 32]);
        pos += 32;

        let rp_id_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if data.len() < pos + rp_id_len + 32 + 8 + 4 {
            return Err(QrError::MalformedPayload("truncated rp_id".into()));
        }
        let rp_id = String::from_utf8(data[pos..pos + rp_id_len].to_vec())
            .map_err(|_| QrError::MalformedPayload("invalid rp_id".into()))?;
        pos += rp_id_len;

        let mut rp_id_hash = [0u8; 32];
        rp_id_hash.copy_from_slice(&data[pos..pos + 32]);
        pos += 32;

        let expires_at = u64::from_be_bytes([
            data[pos],
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
            data[pos + 4],
            data[pos + 5],
            data[pos + 6],
            data[pos + 7],
        ]);
        pos += 8;

        let payload_len =
            u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if data.len() < pos + payload_len + 2 {
            return Err(QrError::MalformedPayload("truncated payload".into()));
        }
        let payload = data[pos..pos + payload_len].to_vec();
        pos += payload_len;

        let sig_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if data.len() < pos + sig_len {
            return Err(QrError::MalformedPayload("truncated signature".into()));
        }
        let signature = data[pos..pos + sig_len].to_vec();

        Ok(SecureQrPayload {
            version,
            session_id,
            nonce,
            rp_id,
            rp_id_hash,
            expires_at,
            payload,
            signature,
        })
    }
}

// ============================================================================
// Nonce Cache (anti-replay)
// ============================================================================

use std::collections::HashSet;

pub struct NonceCache {
    seen: HashSet<[u8; 32]>,
    max_size: usize,
}

impl NonceCache {
    pub fn new(max_size: usize) -> Self {
        NonceCache {
            seen: HashSet::new(),
            max_size,
        }
    }

    pub fn contains(&self, nonce: &[u8; 32]) -> bool {
        self.seen.contains(nonce)
    }

    pub fn insert(&mut self, nonce: [u8; 32]) {
        if self.seen.len() >= self.max_size {
            if let Some(&first) = self.seen.iter().next() {
                self.seen.remove(&first);
            }
        }
        self.seen.insert(nonce);
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

impl Default for NonceCache {
    fn default() -> Self {
        Self::new(10_000)
    }
}

// ============================================================================
// PQ Signature verification (delegates to crate::dilithium)
// ============================================================================

fn verify_pq_signature(public_key_bytes: &[u8], signature_bytes: &[u8], message: &[u8]) -> bool {
    crate::dilithium::verify_detached(public_key_bytes, message, signature_bytes)
}

// ============================================================================
// Transparency Log (opaque commitments)
// ============================================================================

pub fn transparency_commitment(payload: &SecureQrPayload) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(b"TQ_QR_TRANSPARENCY_v1");
    hasher.update(payload.canonical_bytes());
    let hash = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash);
    out
}

// ============================================================================
// Base64
// ============================================================================

const BASE64_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut result = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        result.push(BASE64_CHARS[((triple >> 18) & 0x3F) as usize] as char);
        result.push(BASE64_CHARS[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            result.push(BASE64_CHARS[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
        if chunk.len() > 2 {
            result.push(BASE64_CHARS[(triple & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
    }
    result
}

pub fn base64_decode(s: &str) -> Result<Vec<u8>, QrError> {
    let mut result = Vec::new();
    let bytes: Vec<u8> = s
        .bytes()
        .filter(|b| *b != b'\n' && *b != b'\r' && *b != b' ')
        .collect();

    for chunk in bytes.chunks(4) {
        if chunk.len() < 4 {
            break;
        }
        let mut vals = [0u32; 4];
        for (i, &b) in chunk.iter().enumerate() {
            vals[i] = match b {
                b'A'..=b'Z' => (b - b'A') as u32,
                b'a'..=b'z' => (b - b'a' + 26) as u32,
                b'0'..=b'9' => (b - b'0' + 52) as u32,
                b'+' => 62,
                b'/' => 63,
                b'=' => 0,
                _ => return Err(QrError::InvalidBase64),
            };
        }
        let triple = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        result.push(((triple >> 16) & 0xFF) as u8);
        if chunk[2] != b'=' {
            result.push(((triple >> 8) & 0xFF) as u8);
        }
        if chunk[3] != b'=' {
            result.push((triple & 0xFF) as u8);
        }
    }
    Ok(result)
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn current_time() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    #[test]
    fn test_single_frame_roundtrip() {
        let session = QrSession::new(1);
        let data = b"short payload";
        let frames = session.split(data).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(session.reassemble(&frames).unwrap(), data);
    }

    #[test]
    fn test_multi_frame_roundtrip() {
        let session = QrSession::new(42);
        let data = vec![0xABu8; 4627];
        let frames = session.split(&data).unwrap();
        assert!(frames.len() > 1);
        assert_eq!(session.reassemble(&frames).unwrap(), data);
    }

    #[test]
    fn test_frame_base64_roundtrip() {
        let session = QrSession::new(7);
        let data = b"test payload for base64";
        for frame in &session.split(data).unwrap() {
            let b64 = frame.to_base64();
            assert_eq!(QrFrame::from_base64(&b64).unwrap(), *frame);
        }
    }

    #[test]
    fn test_secure_qr_sign_and_verify() {
        let kp = DilithiumKeyPair::generate();
        let pk_bytes = kp.public_key_bytes();
        let payload = SecureQrPayload::new(
            1234,
            "quantumwallet.io",
            b"transfer 100".to_vec(),
            current_time() + 300,
            &kp,
        );

        let mut cache = NonceCache::new(100);
        assert!(payload
            .verify(&pk_bytes, "quantumwallet.io", current_time(), &mut cache)
            .is_ok());
    }

    #[test]
    fn test_secure_qr_roundtrip() {
        let kp = DilithiumKeyPair::generate();
        let payload = SecureQrPayload::new(
            5678,
            "quantumwallet.io",
            b"test payload".to_vec(),
            current_time() + 300,
            &kp,
        );

        let decoded = SecureQrPayload::from_bytes(&payload.to_bytes()).unwrap();
        assert_eq!(decoded.session_id, payload.session_id);
        assert_eq!(decoded.rp_id, payload.rp_id);
        assert_eq!(decoded.payload, payload.payload);
        assert_eq!(decoded.signature, payload.signature);
    }

    #[test]
    fn test_secure_qr_expired() {
        let kp = DilithiumKeyPair::generate();
        let pk_bytes = kp.public_key_bytes();
        let payload = SecureQrPayload::new(
            1,
            "quantumwallet.io",
            b"test".to_vec(),
            current_time() - 10,
            &kp,
        );

        let mut cache = NonceCache::new(100);
        assert_eq!(
            payload.verify(&pk_bytes, "quantumwallet.io", current_time(), &mut cache),
            Err(QrError::Expired)
        );
    }

    #[test]
    fn test_secure_qr_wrong_rp_id() {
        let kp = DilithiumKeyPair::generate();
        let pk_bytes = kp.public_key_bytes();
        let payload = SecureQrPayload::new(
            1,
            "quantumwallet.io",
            b"test".to_vec(),
            current_time() + 300,
            &kp,
        );

        let mut cache = NonceCache::new(100);
        assert_eq!(
            payload.verify(&pk_bytes, "evil.com", current_time(), &mut cache),
            Err(QrError::RpIdMismatch)
        );
    }

    #[test]
    fn test_secure_qr_nonce_replay_detected() {
        let kp = DilithiumKeyPair::generate();
        let pk_bytes = kp.public_key_bytes();
        let payload = SecureQrPayload::new(
            1,
            "quantumwallet.io",
            b"test".to_vec(),
            current_time() + 300,
            &kp,
        );

        let mut cache = NonceCache::new(100);
        assert!(payload
            .verify(&pk_bytes, "quantumwallet.io", current_time(), &mut cache)
            .is_ok());
        assert_eq!(
            payload.verify(&pk_bytes, "quantumwallet.io", current_time(), &mut cache),
            Err(QrError::NonceReused)
        );
    }

    #[test]
    fn test_secure_qr_invalid_signature() {
        let kp1 = DilithiumKeyPair::generate();
        let kp2 = DilithiumKeyPair::generate();
        let pk2_bytes = kp2.public_key_bytes();

        let payload = SecureQrPayload::new(
            1,
            "quantumwallet.io",
            b"test".to_vec(),
            current_time() + 300,
            &kp1,
        );

        let mut cache = NonceCache::new(100);
        assert_eq!(
            payload.verify(&pk2_bytes, "quantumwallet.io", current_time(), &mut cache),
            Err(QrError::InvalidSignature)
        );
    }

    #[test]
    fn test_secure_qr_tampered_payload() {
        let kp = DilithiumKeyPair::generate();
        let pk_bytes = kp.public_key_bytes();
        let mut payload = SecureQrPayload::new(
            1,
            "quantumwallet.io",
            b"transfer 100".to_vec(),
            current_time() + 300,
            &kp,
        );

        payload.payload = b"transfer 10000".to_vec();

        let mut cache = NonceCache::new(100);
        assert_eq!(
            payload.verify(&pk_bytes, "quantumwallet.io", current_time(), &mut cache),
            Err(QrError::InvalidSignature)
        );
    }

    #[test]
    fn test_transparency_commitment_deterministic() {
        let kp = DilithiumKeyPair::generate();
        let payload = SecureQrPayload::new(
            1,
            "quantumwallet.io",
            b"test".to_vec(),
            current_time() + 300,
            &kp,
        );
        assert_eq!(
            transparency_commitment(&payload),
            transparency_commitment(&payload)
        );
    }

    #[test]
    fn test_nonce_cache_eviction() {
        let mut cache = NonceCache::new(3);
        cache.insert([1u8; 32]);
        cache.insert([2u8; 32]);
        cache.insert([3u8; 32]);
        cache.insert([4u8; 32]);
        assert!(cache.len() <= 3);
    }
}

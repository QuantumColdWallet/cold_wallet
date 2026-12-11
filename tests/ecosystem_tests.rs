//! Integration tests for Ecosystem modules (QR + NFC).

use quantum_wallet::dilithium::DilithiumKeyPair;
use quantum_wallet::nfc::*;
use quantum_wallet::qr::*;

fn current_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// ============================================================================
// QR v1
// ============================================================================

#[test]
fn test_qr_v1_full_workflow_dilithium_signature() {
    let kp = DilithiumKeyPair::generate();
    let transaction = b"transfer 100 units to 0x7aBc...";
    let signature = kp.sign(transaction);
    assert_eq!(signature.len(), 4627);

    let session = QrSession::new(12345);
    let frames = session.split(&signature).unwrap();
    assert!(frames.len() >= 5);

    let reassembled = session.reassemble(&frames).unwrap();
    assert_eq!(reassembled, signature);
    assert!(kp.verify(transaction, &reassembled));
}

#[test]
fn test_qr_v1_base64_full_workflow() {
    let data = vec![0x42u8; 3500];
    let session = QrSession::new(999);
    let b64_frames: Vec<String> = session
        .split(&data)
        .unwrap()
        .iter()
        .map(|f| f.to_base64())
        .collect();
    let decoded_frames: Vec<QrFrame> = b64_frames
        .iter()
        .map(|s| QrFrame::from_base64(s).unwrap())
        .collect();
    let reassembled = session.reassemble(&decoded_frames).unwrap();
    assert_eq!(reassembled, data);
}

// ============================================================================
// QR v2
// ============================================================================

#[test]
fn test_qr_v2_secure_full_workflow() {
    let kp = DilithiumKeyPair::generate();
    let pk_bytes = kp.public_key_bytes();
    let payload = SecureQrPayload::new(
        42,
        "quantumwallet.io",
        b"transfer 100".to_vec(),
        current_time() + 300,
        &kp,
    );
    let bytes = payload.to_bytes();
    let session = QrSession::new(42);
    let frames = session.split(&bytes).unwrap();
    let reassembled = session.reassemble(&frames).unwrap();
    let decoded = SecureQrPayload::from_bytes(&reassembled).unwrap();
    let mut cache = NonceCache::new(1000);
    assert!(decoded
        .verify(&pk_bytes, "quantumwallet.io", current_time(), &mut cache)
        .is_ok());
}

#[test]
fn test_qr_v2_rejects_replay() {
    let kp = DilithiumKeyPair::generate();
    let pk_bytes = kp.public_key_bytes();
    let payload = SecureQrPayload::new(
        1,
        "quantumwallet.io",
        b"x".to_vec(),
        current_time() + 300,
        &kp,
    );
    let mut cache = NonceCache::new(1000);
    assert!(payload
        .verify(&pk_bytes, "quantumwallet.io", current_time(), &mut cache)
        .is_ok());
    assert_eq!(
        payload.verify(&pk_bytes, "quantumwallet.io", current_time(), &mut cache),
        Err(QrError::NonceReused)
    );
}

#[test]
fn test_qr_v2_rejects_phishing_rp_id() {
    let kp = DilithiumKeyPair::generate();
    let pk_bytes = kp.public_key_bytes();
    let payload = SecureQrPayload::new(
        1,
        "quantumwallet.io",
        b"x".to_vec(),
        current_time() + 300,
        &kp,
    );
    let mut cache = NonceCache::new(1000);
    assert_eq!(
        payload.verify(&pk_bytes, "phishing.com", current_time(), &mut cache),
        Err(QrError::RpIdMismatch)
    );
}

#[test]
fn test_qr_v2_rejects_expired() {
    let kp = DilithiumKeyPair::generate();
    let pk_bytes = kp.public_key_bytes();
    let payload = SecureQrPayload::new(
        1,
        "quantumwallet.io",
        b"x".to_vec(),
        current_time() - 1,
        &kp,
    );
    let mut cache = NonceCache::new(1000);
    assert_eq!(
        payload.verify(&pk_bytes, "quantumwallet.io", current_time(), &mut cache),
        Err(QrError::Expired)
    );
}

#[test]
fn test_qr_v2_transparency_log_commitment() {
    let kp = DilithiumKeyPair::generate();
    let payload = SecureQrPayload::new(
        1,
        "quantumwallet.io",
        b"x".to_vec(),
        current_time() + 300,
        &kp,
    );
    assert_eq!(
        transparency_commitment(&payload),
        transparency_commitment(&payload)
    );
}

// ============================================================================
// NFC
// ============================================================================

#[test]
fn test_nfc_get_public_key_command() {
    let kp = DilithiumKeyPair::generate();
    let pk_bytes = kp.public_key_bytes();
    let cmd = ApduCommand::new(CLA_TETRAQ, INS_GET_PUBLIC_KEY, 0, 0, vec![]);
    let decoded_cmd = ApduCommand::from_bytes(&cmd.to_bytes()).unwrap();
    assert_eq!(decoded_cmd.ins, INS_GET_PUBLIC_KEY);
    let resp = ApduResponse::success(pk_bytes.clone());
    let decoded_resp = ApduResponse::from_bytes(&resp.to_bytes()).unwrap();
    assert_eq!(decoded_resp.status, SW_OK);
}

#[test]
fn test_nfc_sign_transaction_command() {
    let kp = DilithiumKeyPair::generate();
    let tx_data = b"sign this transaction";
    let cmd = ApduCommand::new(CLA_TETRAQ, INS_SIGN_TRANSACTION, 0, 0, tx_data.to_vec());
    let decoded_cmd = ApduCommand::from_bytes(&cmd.to_bytes()).unwrap();
    let signature = kp.sign(&decoded_cmd.data);
    assert_eq!(signature.len(), 4627);
    assert!(kp.verify(tx_data, &signature));
}

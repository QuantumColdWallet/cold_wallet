#[cfg(feature = "qkd")]
mod qkd_tests {
    use quantum_wallet::qkd::QkdSession;

    #[test]
    fn test_qkd_establish() {
        let session = QkdSession::establish().unwrap();
        assert_eq!(session.key().len(), 32);
    }

    #[test]
    fn test_qkd_encrypt_decrypt() {
        let session = QkdSession::establish().unwrap();
        let plaintext = b"cold wallet transaction data";
        let encrypted = session.encrypt(plaintext);
        let decrypted = session.decrypt(&encrypted);
        assert_eq!(&decrypted[..], &plaintext[..]);
    }

    #[test]
    fn test_qkd_close() {
        let mut session = QkdSession::establish().unwrap();
        session.close();
        assert_eq!(session.key(), &[0u8; 32]);
    }
}

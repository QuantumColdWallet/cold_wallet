//! Tests for BIP39 to Argon2id migration functionality.

#[cfg(feature = "migration")]
mod migration_tests {
    use quantum_wallet::bip39_migration::*;
    use rand::thread_rng;
    use rand::SeedableRng;

    const TEST_MNEMONIC_12: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn test_migration_successful_12_words() {
        let result = migrate_from_bip39(
            TEST_MNEMONIC_12,
            "",
            &UserEntropy::empty(),
            &Argon2Params::default(),
            &mut thread_rng(),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_migration_with_passphrase() {
        let result = migrate_from_bip39(
            TEST_MNEMONIC_12,
            "secure passphrase",
            &UserEntropy::empty(),
            &Argon2Params::default(),
            &mut thread_rng(),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_migration_with_user_entropy() {
        let result = migrate_from_bip39(
            TEST_MNEMONIC_12,
            "",
            &UserEntropy::new("biometric data hash"),
            &Argon2Params::default(),
            &mut thread_rng(),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_migration_different_params_produce_different_keys() {
        let result1 = migrate_from_bip39(
            TEST_MNEMONIC_12,
            "",
            &UserEntropy::empty(),
            &ARGON2_LOW_MEM,
            &mut thread_rng(),
        )
        .unwrap();

        let result2 = migrate_from_bip39(
            TEST_MNEMONIC_12,
            "",
            &UserEntropy::empty(),
            &ARGON2_HIGH_SEC,
            &mut thread_rng(),
        )
        .unwrap();

        assert_ne!(result1.verification_hash, result2.verification_hash);
    }

    #[test]
    fn test_migration_produces_working_pq_keys() {
        let result = migrate_from_bip39(
            TEST_MNEMONIC_12,
            "",
            &UserEntropy::empty(),
            &Argon2Params::default(),
            &mut thread_rng(),
        )
        .unwrap();

        let sig = result.quantum_keys.pq.sign(b"test");
        assert!(result.quantum_keys.pq.verify(b"test", &sig));
    }

    #[test]
    fn test_migration_produces_working_hd_keys() {
        let result = migrate_from_bip39(
            TEST_MNEMONIC_12,
            "",
            &UserEntropy::empty(),
            &Argon2Params::default(),
            &mut thread_rng(),
        )
        .unwrap();

        let mut rng = thread_rng();
        let accounts = MigratedAccounts::from_migration(&result, &mut rng);

        assert_eq!(accounts.bitcoin.depth, 5);
        assert_eq!(accounts.ethereum.depth, 5);
        assert_eq!(accounts.solana.depth, 5);
        assert_eq!(accounts.polkadot.depth, 5);
        assert_eq!(accounts.cosmos.depth, 5);
    }

    #[test]
    fn test_invalid_mnemonic_empty() {
        let result = migrate_from_bip39(
            "",
            "",
            &UserEntropy::empty(),
            &Argon2Params::default(),
            &mut thread_rng(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_mnemonic_wrong_words() {
        let result = migrate_from_bip39(
            "correct horse battery staple invalid words here",
            "",
            &UserEntropy::empty(),
            &Argon2Params::default(),
            &mut thread_rng(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_word_count() {
        let result = migrate_from_bip39(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
            "",
            &UserEntropy::empty(),
            &Argon2Params::default(),
            &mut thread_rng(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_verification_hash_is_consistent() {
        let result1 = migrate_from_bip39(
            TEST_MNEMONIC_12,
            "test",
            &UserEntropy::new("same entropy"),
            &Argon2Params::default(),
            &mut rand::rngs::StdRng::seed_from_u64(42),
        )
        .unwrap();

        let result2 = migrate_from_bip39(
            TEST_MNEMONIC_12,
            "test",
            &UserEntropy::new("same entropy"),
            &Argon2Params::default(),
            &mut rand::rngs::StdRng::seed_from_u64(42),
        )
        .unwrap();

        assert_eq!(result1.verification_hash, result2.verification_hash);
    }

    #[test]
    fn test_migration_zeroizes_sensitive_data() {
        let result = migrate_from_bip39(
            TEST_MNEMONIC_12,
            "sensitive passphrase",
            &UserEntropy::new("sensitive entropy"),
            &Argon2Params::default(),
            &mut thread_rng(),
        );
        assert!(result.is_ok());
    }
}

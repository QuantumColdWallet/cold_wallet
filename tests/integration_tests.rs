//! Integration tests for the Quantum Wallet post-quantum cold wallet.

use quantum_wallet::*;
use rand::RngCore;

#[test]
fn test_full_wallet_workflow() {
    let mut rng = rand::thread_rng();

    let mut pq_seed = [0u8; 48];
    rng.fill_bytes(&mut pq_seed);

    let keys = generate_master_keys(&pq_seed, &mut rng);

    let tx_data = b"transfer 100 units to address 0x1234...";
    let signature = keys.pq.sign(tx_data);
    assert!(keys.pq.verify(tx_data, &signature));

    let btc_key = keys
        .classical_master
        .derive_path("m/44'/0'/0'/0/0", &mut rng)
        .expect("BTC derivation should work");
    let eth_key = keys
        .classical_master
        .derive_path("m/44'/60'/0'/0/0", &mut rng)
        .expect("ETH derivation should work");
    let sol_key = keys
        .classical_master
        .derive_path("m/44'/501'/0'/0/0", &mut rng)
        .expect("SOL derivation should work");

    assert_eq!(btc_key.depth, 5);
    assert_eq!(eth_key.depth, 5);
    assert_eq!(sol_key.depth, 5);
}

#[test]
fn test_tetrahedral_backup_and_recovery() {
    let mut rng = rand::thread_rng();

    let mut secret = [0u8; 48];
    rng.fill_bytes(&mut secret);

    let shares = shamir::split(&secret, &mut rng);

    assert_ne!(shares[0].data, shares[1].data);
    assert_ne!(shares[0].data, shares[2].data);
    assert_ne!(shares[0].data, shares[3].data);

    let recovered = shamir::combine(&shares).expect("Recovery should work with all 4 shares");
    assert_eq!(recovered, secret.to_vec());

    let three_shares = vec![shares[0].clone(), shares[1].clone(), shares[2].clone()];
    assert!(shamir::combine(&three_shares).is_none());

    let recovered_seed: [u8; 48] = recovered.try_into().unwrap();
    let keys = generate_master_keys(&recovered_seed, &mut rng);
    let sig = keys.pq.sign(b"test after recovery");
    assert!(keys.pq.verify(b"test after recovery", &sig));
}

/// Verifies that the classical HD master key is deterministic given a seed.
#[test]
fn test_deterministic_classical_key_generation() {
    let mut rng = rand::thread_rng();
    let seed = [0x42u8; 48];

    let keys1 = generate_master_keys(&seed, &mut rng);
    let keys2 = generate_master_keys(&seed, &mut rng);

    assert_eq!(
        keys1.classical_master.private_key,
        keys2.classical_master.private_key
    );
    assert_eq!(
        keys1.classical_master.chain_code.0,
        keys2.classical_master.chain_code.0
    );
}

/// Verifies that the post-quantum (Dilithium5) key is deterministic given a seed.
///
/// **Known limitation**: `pqcrypto-dilithium` v0.5 does not expose a
/// deterministic `keypair_from_seed` function, so the current implementation
/// uses `dilithium5::keypair()` (random). This test is ignored until either:
/// - `pqcrypto-dilithium` exposes deterministic key generation, OR
/// - We migrate to a crate that supports it (e.g. RustCrypto `ml-dsa`).
#[test]
#[ignore = "pqcrypto-dilithium v0.5 lacks deterministic keypair_from_seed"]
fn test_deterministic_pq_key_generation() {
    let mut rng = rand::thread_rng();
    let seed = [0x42u8; 48];

    let keys1 = generate_master_keys(&seed, &mut rng);
    let keys2 = generate_master_keys(&seed, &mut rng);

    assert_eq!(keys1.pq.public_key_bytes(), keys2.pq.public_key_bytes());
}

#[test]
fn test_multiple_signatures() {
    let mut rng = rand::thread_rng();
    let mut seed = [0u8; 48];
    rng.fill_bytes(&mut seed);
    let keys = generate_master_keys(&seed, &mut rng);

    for i in 0..100 {
        let msg = format!("message number {}", i);
        let sig = keys.pq.sign(msg.as_bytes());
        assert!(keys.pq.verify(msg.as_bytes(), &sig));
    }
}

#[test]
fn test_different_wallets_independence() {
    let mut rng = rand::thread_rng();

    let mut seed1 = [0u8; 48];
    let mut seed2 = [0u8; 48];
    rng.fill_bytes(&mut seed1);
    rng.fill_bytes(&mut seed2);

    let keys1 = generate_master_keys(&seed1, &mut rng);
    let keys2 = generate_master_keys(&seed2, &mut rng);

    let msg = b"cross-wallet test";
    let sig1 = keys1.pq.sign(msg);
    assert!(!keys2.pq.verify(msg, &sig1));

    let sig2 = keys2.pq.sign(msg);
    assert!(!keys1.pq.verify(msg, &sig2));
}

#[test]
fn test_bip44_derivation_paths() {
    let mut rng = rand::thread_rng();
    let mut seed = [0u8; 48];
    rng.fill_bytes(&mut seed);
    let keys = generate_master_keys(&seed, &mut rng);

    let chains = vec![
        ("Bitcoin", "m/44'/0'/0'/0/0"),
        ("Ethereum", "m/44'/60'/0'/0/0"),
        ("Solana", "m/44'/501'/0'/0/0"),
        ("Polkadot", "m/44'/354'/0'/0/0"),
        ("Cosmos", "m/44'/118'/0'/0/0"),
        ("Cardano", "m/1852'/1815'/0'/0/0"),
    ];

    for (chain, path) in chains {
        let derived = keys
            .classical_master
            .derive_path(path, &mut rng)
            .unwrap_or_else(|_| panic!("{} derivation should work", chain));
        assert!(derived.depth >= 5);
    }
}

#[test]
fn test_seed_entropy_quality() {
    let mut rng = rand::thread_rng();

    let mut seeds = Vec::new();
    for _ in 0..100 {
        let mut seed = [0u8; 48];
        rng.fill_bytes(&mut seed);
        seeds.push(seed);
    }

    for i in 0..seeds.len() {
        for j in (i + 1)..seeds.len() {
            assert_ne!(seeds[i], seeds[j], "Seeds should be unique");
        }
    }
}

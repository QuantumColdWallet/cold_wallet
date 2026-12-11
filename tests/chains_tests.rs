//! Integration tests for the multi-L1 chain engine.

use quantum_wallet::chains::transaction::sign_with_pq;
use quantum_wallet::chains::{bitcoin, ethereum, solana, Chain};
use quantum_wallet::dilithium::DilithiumKeyPair;

/// Construye un script P2WPKH de 22 bytes: OP_0 OP_PUSH20 <20 bytes>.
fn p2wpkh_script(hash_byte: u8) -> Vec<u8> {
    let mut script = Vec::with_capacity(22);
    script.push(0x00);
    script.push(0x14);
    for _ in 0..20 {
        script.push(hash_byte);
    }
    script
}

fn get_pq_key() -> DilithiumKeyPair {
    DilithiumKeyPair::from_seed(&[0x42u8; 48])
}

// ============================================================================
// Bitcoin
// ============================================================================

#[test]
fn test_bitcoin_segwit_sighash() {
    let mut tx = bitcoin::BitcoinTx::new();
    tx.add_input([0x11u8; 32], 0, 100_000, p2wpkh_script(0xAA));
    tx.add_output(90_000, p2wpkh_script(0xBB));
    let sighash = tx.segwit_sighash(0);
    assert_eq!(sighash.len(), 32);
}

#[test]
fn test_bitcoin_sign_p2wpkh() {
    let mut tx = bitcoin::BitcoinTx::new();
    tx.add_input([0x22u8; 32], 0, 50_000, p2wpkh_script(0xCC));
    tx.add_output(45_000, p2wpkh_script(0xDD));
    let key = [0x01u8; 32];
    let signed = tx.sign_p2wpkh(&key).unwrap();
    assert!(!signed.is_empty());
}

// ============================================================================
// Ethereum
// ============================================================================

#[test]
fn test_ethereum_rlp_signing_hash() {
    let to = Some([0x11u8; 20]);
    let tx = ethereum::EthereumTx::new(1, to, 1_000_000_000_000_000_000);
    let hash = tx.signing_hash();
    assert_eq!(hash.len(), 32);
}

#[test]
fn test_ethereum_sign() {
    let to = Some([0x22u8; 20]);
    let tx = ethereum::EthereumTx::new(1, to, 100);
    let key = [0x01u8; 32];
    let signed = tx.sign(&key).unwrap();
    assert!(!signed.is_empty());
    assert_eq!(signed[0], 0x02);
}

// ============================================================================
// Solana
// ============================================================================

#[test]
fn test_solana_message_data() {
    let from = [0xAAu8; 32];
    let to = [0xBBu8; 32];
    let tx = solana::SolanaTx::new(from, to, 1_000_000);
    let msg = tx.message_data();
    assert!(!msg.is_empty());
}

#[test]
fn test_solana_sign() {
    let from = [0xCCu8; 32];
    let to = [0xDDu8; 32];
    let tx = solana::SolanaTx::new(from, to, 500_000);
    let key = [0x01u8; 32];
    let signed = tx.sign(&key);
    assert!(signed.len() > 64);
}

// ============================================================================
// Firma con Dilithium5 (PQ)
// ============================================================================

#[test]
fn test_bitcoin_sign_with_pq() {
    let mut tx = bitcoin::BitcoinTx::new();
    tx.add_input([0x44u8; 32], 0, 50_000, p2wpkh_script(0xEE));
    tx.add_output(45_000, p2wpkh_script(0xFF));
    let pq_key = get_pq_key();
    let result = sign_with_pq(&tx, &pq_key).unwrap();
    assert_eq!(result.chain, Chain::Bitcoin);
}

#[test]
fn test_ethereum_sign_with_pq() {
    let to = Some([0x55u8; 20]);
    let tx = ethereum::EthereumTx::new(1, to, 100);
    let pq_key = get_pq_key();
    let result = sign_with_pq(&tx, &pq_key).unwrap();
    assert_eq!(result.chain, Chain::Ethereum);
}

#[test]
fn test_solana_sign_with_pq() {
    let from = [0x66u8; 32];
    let to = [0x77u8; 32];
    let tx = solana::SolanaTx::new(from, to, 750_000);
    let pq_key = get_pq_key();
    let result = sign_with_pq(&tx, &pq_key).unwrap();
    assert_eq!(result.chain, Chain::Solana);
}

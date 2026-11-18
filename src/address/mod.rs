//! Address encoders for all supported chains.

pub mod bitcoin;
pub mod btq;
pub mod ethereum;
pub mod solana;

use crate::chains::Chain;
use crate::network::Network;

pub fn receive_address(
    network: &Network,
    classical_key: &[u8; 32],
    pq_pubkey: &[u8],
) -> Result<String, String> {
    match network.chain() {
        Chain::Bitcoin if network.is_btq() => btq::address(pq_pubkey, network),
        Chain::Bitcoin => bitcoin::p2wpkh_address(classical_key, network.is_testnet()),
        Chain::Ethereum => ethereum::address(classical_key),
        Chain::Solana => Ok(solana::address(classical_key)),
        other => Err(format!("unsupported chain: {:?}", other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bitcoin_testnet() {
        let key = [0x42u8; 32];
        let addr = receive_address(&Network::BitcoinTestnet4, &key, &[]).unwrap();
        assert!(addr.starts_with("tb1q"), "got: {}", addr);
    }

    #[test]
    fn test_bitcoin_mainnet() {
        let key = [0x42u8; 32];
        let addr = receive_address(&Network::BitcoinMainnet, &key, &[]).unwrap();
        assert!(addr.starts_with("bc1q"), "got: {}", addr);
    }

    #[test]
    fn test_ethereum() {
        let key = [0x42u8; 32];
        let addr = receive_address(&Network::EthereumSepolia, &key, &[]).unwrap();
        assert!(addr.starts_with("0x"));
        assert_eq!(addr.len(), 42);
    }

    #[test]
    fn test_solana() {
        let key = [0x42u8; 32];
        let addr = receive_address(&Network::SolanaDevnet, &key, &[]).unwrap();
        assert!(!addr.starts_with("0x"));
        assert!(!addr.is_empty());
    }
}

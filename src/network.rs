//! Network configuration for mainnet, testnet, and devnet.

use crate::chains::Chain;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    BitcoinMainnet,
    BitcoinTestnet3,
    BitcoinTestnet4,
    BitcoinRegtest,
    BitcoinQuantumMainnet,
    BitcoinQuantumTestnet,
    EthereumMainnet,
    EthereumSepolia,
    EthereumHolesky,
    SolanaMainnet,
    SolanaDevnet,
    SolanaTestnet,
}

impl Network {
    pub fn chain(&self) -> Chain {
        match self {
            Network::BitcoinMainnet
            | Network::BitcoinTestnet3
            | Network::BitcoinTestnet4
            | Network::BitcoinRegtest
            | Network::BitcoinQuantumMainnet
            | Network::BitcoinQuantumTestnet => Chain::Bitcoin,

            Network::EthereumMainnet
            | Network::EthereumSepolia
            | Network::EthereumHolesky => Chain::Ethereum,

            Network::SolanaMainnet | Network::SolanaDevnet | Network::SolanaTestnet => {
                Chain::Solana
            }
        }
    }

    pub fn is_testnet(&self) -> bool {
        !matches!(
            self,
            Network::BitcoinMainnet
                | Network::BitcoinQuantumMainnet
                | Network::EthereumMainnet
                | Network::SolanaMainnet
        )
    }

    pub fn is_btq(&self) -> bool {
        matches!(
            self,
            Network::BitcoinQuantumMainnet | Network::BitcoinQuantumTestnet
        )
    }

    pub fn bip44_coin_type(&self) -> u32 {
        match self {
            Network::BitcoinMainnet => 0,
            Network::BitcoinTestnet3
            | Network::BitcoinTestnet4
            | Network::BitcoinRegtest
            | Network::BitcoinQuantumTestnet => 1,
            Network::BitcoinQuantumMainnet => 0,
            Network::EthereumMainnet
            | Network::EthereumSepolia
            | Network::EthereumHolesky => 60,
            Network::SolanaMainnet | Network::SolanaDevnet | Network::SolanaTestnet => 501,
        }
    }

    pub fn evm_chain_id(&self) -> Option<u64> {
        match self {
            Network::EthereumMainnet => Some(1),
            Network::EthereumSepolia => Some(11_155_111),
            Network::EthereumHolesky => Some(17000),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Network::BitcoinMainnet => "bitcoin-mainnet",
            Network::BitcoinTestnet3 => "bitcoin-testnet3",
            Network::BitcoinTestnet4 => "bitcoin-testnet4",
            Network::BitcoinRegtest => "bitcoin-regtest",
            Network::BitcoinQuantumMainnet => "bitcoin-quantum-mainnet",
            Network::BitcoinQuantumTestnet => "bitcoin-quantum-testnet",
            Network::EthereumMainnet => "ethereum-mainnet",
            Network::EthereumSepolia => "ethereum-sepolia",
            Network::EthereumHolesky => "ethereum-holesky",
            Network::SolanaMainnet => "solana-mainnet",
            Network::SolanaDevnet => "solana-devnet",
            Network::SolanaTestnet => "solana-testnet",
        }
    }

    pub fn rpc_endpoints(&self) -> &'static [&'static str] {
        match self {
            Network::BitcoinMainnet => &["https://blockstream.info/api"],
            Network::BitcoinTestnet3 => &["https://blockstream.info/testnet/api"],
            Network::BitcoinTestnet4 => &["https://mempool.space/testnet4/api"],
            Network::BitcoinRegtest => &["http://localhost:18443"],
            Network::BitcoinQuantumMainnet => &["https://rpc.bitcoinquantum.com"],
            Network::BitcoinQuantumTestnet => &["https://explorer.bitcoinquantum.com/api/v1"],
            Network::EthereumMainnet => &[
                "https://eth.llamarpc.com",
                "https://ethereum-rpc.publicnode.com",
                "https://cloudflare-eth.com",
            ],
            Network::EthereumSepolia => &[
                // Endpoints públicos sin API key, ordenados por fiabilidad observada
                "https://ethereum-sepolia-rpc.publicnode.com",
                "https://sepolia.gateway.tenderly.co",
                "https://1rpc.io/sepolia",
                "https://rpc2.sepolia.org",
                "https://rpc.sepolia.org",
            ],
            Network::EthereumHolesky => &[
                "https://ethereum-holesky-rpc.publicnode.com",
                "https://rpc.holesky.ethpandaops.io",
            ],
            Network::SolanaMainnet => &["https://api.mainnet-beta.solana.com"],
            Network::SolanaDevnet => &[
                "https://api.devnet.solana.com",
                "https://devnet.helius-rpc.com/?api-key=YOUR_KEY", // opcional
            ],
            Network::SolanaTestnet => &["https://api.testnet.solana.com"],
        }
    }

    pub fn explorer_url(&self) -> &'static str {
        match self {
            Network::BitcoinMainnet => "https://mempool.space",
            Network::BitcoinTestnet3 => "https://mempool.space/testnet",
            Network::BitcoinTestnet4 => "https://mempool.space/testnet4",
            Network::BitcoinRegtest => "",
            Network::BitcoinQuantumMainnet => "https://explorer.bitcoinquantum.com",
            Network::BitcoinQuantumTestnet => "https://explorer.bitcoinquantum.com",
            Network::EthereumMainnet => "https://etherscan.io",
            Network::EthereumSepolia => "https://sepolia.etherscan.io",
            Network::EthereumHolesky => "https://holesky.etherscan.io",
            Network::SolanaMainnet => "https://explorer.solana.com",
            Network::SolanaDevnet => "https://explorer.solana.com/?cluster=devnet",
            Network::SolanaTestnet => "https://explorer.solana.com/?cluster=testnet",
        }
    }

    pub fn faucet_url(&self) -> Option<&'static str> {
        match self {
            Network::BitcoinTestnet3 => Some("https://testnet-faucet.com/btc-testnet/"),
            Network::BitcoinTestnet4 => Some("https://mempool.space/testnet4/faucet"),
            Network::BitcoinQuantumTestnet => Some("https://btq-faucet.netlify.app/"),
            Network::EthereumSepolia => Some("https://sepoliafaucet.com"),
            Network::EthereumHolesky => Some("https://holesky-faucet.pk910.de"),
            Network::SolanaDevnet => Some("https://faucet.solana.com"),
            Network::SolanaTestnet => Some("https://faucet.solana.com"),
            _ => None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "bitcoin-mainnet" => Some(Network::BitcoinMainnet),
            "bitcoin-testnet3" => Some(Network::BitcoinTestnet3),
            "bitcoin-testnet4" => Some(Network::BitcoinTestnet4),
            "bitcoin-regtest" => Some(Network::BitcoinRegtest),
            "bitcoin-quantum-mainnet" => Some(Network::BitcoinQuantumMainnet),
            "bitcoin-quantum-testnet" => Some(Network::BitcoinQuantumTestnet),
            "ethereum-mainnet" => Some(Network::EthereumMainnet),
            "ethereum-sepolia" => Some(Network::EthereumSepolia),
            "ethereum-holesky" => Some(Network::EthereumHolesky),
            "solana-mainnet" => Some(Network::SolanaMainnet),
            "solana-devnet" => Some(Network::SolanaDevnet),
            "solana-testnet" => Some(Network::SolanaTestnet),
            _ => None,
        }
    }
}

pub fn default_testnet(chain: Chain) -> Network {
    match chain {
        Chain::Bitcoin => Network::BitcoinTestnet4,
        Chain::Ethereum => Network::EthereumSepolia,
        Chain::Solana => Network::SolanaDevnet,
        Chain::Polkadot => Network::EthereumSepolia,
        Chain::Cosmos => Network::EthereumSepolia,
    }
}

pub fn default_btq_testnet() -> Network {
    Network::BitcoinQuantumTestnet
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chain_mapping() {
        assert_eq!(Network::BitcoinMainnet.chain(), Chain::Bitcoin);
        assert_eq!(Network::BitcoinQuantumTestnet.chain(), Chain::Bitcoin);
        assert_eq!(Network::EthereumSepolia.chain(), Chain::Ethereum);
        assert_eq!(Network::SolanaDevnet.chain(), Chain::Solana);
    }

    #[test]
    fn test_testnet_detection() {
        assert!(!Network::BitcoinMainnet.is_testnet());
        assert!(Network::BitcoinTestnet4.is_testnet());
        assert!(Network::BitcoinQuantumTestnet.is_testnet());
        assert!(Network::EthereumSepolia.is_testnet());
        assert!(Network::SolanaDevnet.is_testnet());
    }

    #[test]
    fn test_btq_detection() {
        assert!(Network::BitcoinQuantumMainnet.is_btq());
        assert!(Network::BitcoinQuantumTestnet.is_btq());
        assert!(!Network::BitcoinMainnet.is_btq());
    }

    #[test]
    fn test_bip44_coin_types() {
        assert_eq!(Network::BitcoinMainnet.bip44_coin_type(), 0);
        assert_eq!(Network::BitcoinTestnet4.bip44_coin_type(), 1);
        assert_eq!(Network::EthereumMainnet.bip44_coin_type(), 60);
        assert_eq!(Network::SolanaMainnet.bip44_coin_type(), 501);
    }

    #[test]
    fn test_faucet_urls() {
        assert!(Network::BitcoinMainnet.faucet_url().is_none());
        assert!(Network::BitcoinTestnet4.faucet_url().is_some());
        assert!(Network::EthereumSepolia.faucet_url().is_some());
        assert!(Network::SolanaDevnet.faucet_url().is_some());
    }

    #[test]
    fn test_name_roundtrip() {
        for net in [
            Network::BitcoinMainnet,
            Network::BitcoinTestnet4,
            Network::BitcoinQuantumTestnet,
            Network::EthereumSepolia,
            Network::SolanaDevnet,
        ] {
            assert_eq!(Network::from_name(net.name()), Some(net));
        }
    }

    #[test]
    fn test_default_btq_testnet() {
        assert_eq!(default_btq_testnet(), Network::BitcoinQuantumTestnet);
    }
}

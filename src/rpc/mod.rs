//! RPC clients for balance queries and transaction broadcasting.

pub mod bitcoin;
pub mod btq;
pub mod btq_node;
pub mod ethereum;
pub mod solana;

use std::time::Duration;

pub trait RpcClient {
    fn get_balance(&self, address: &str) -> Result<u128, String>;

    fn get_nonce(&self, _address: &str) -> Result<u64, String> {
        Err("nonce not supported by this chain".into())
    }

    fn broadcast(&self, _tx: &[u8]) -> Result<String, String> {
        Err("broadcast not supported by this chain".into())
    }
}

pub(crate) fn http_client() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("qwallet-testnet/0.5.0")
        .build()
        .expect("reqwest client")
}

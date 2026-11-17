//! Ethereum EIP-1559 transaction serialization and signing.
//!
//! Implementa RLP encoding con canonical integer encoding (sin leading zeros),
//! Keccak-256 hashing y secp256k1 signing.
//!
//! **Nota sobre gas_limit**: el valor por defecto de `EthereumTx::new` es
//! 21,000 (el mínimo histórico). La ruta de envío (`src/tx/ethereum.rs`)
//! lo sobrescribe con el valor obtenido de `eth_estimateGas` más un margen
//! del 20%. En redes con EIP-8037, una transferencia a una cuenta nueva
//! requiere ~204,600 gas.

use super::transaction::{Chain, Transaction};
use rlp::RlpStream;
use secp256k1::{Message, Secp256k1, SecretKey};
use sha3::{Digest, Keccak256};

#[derive(Debug, Clone)]
pub struct EthereumTx {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u64,
    pub max_fee_per_gas: u64,
    pub gas_limit: u64,
    pub to: Option<[u8; 20]>,
    pub value: u128,
    pub data: Vec<u8>,
}

impl EthereumTx {
    pub fn new(chain_id: u64, to: Option<[u8; 20]>, value: u128) -> Self {
        EthereumTx {
            chain_id,
            nonce: 0,
            max_priority_fee_per_gas: 1_500_000_000,
            max_fee_per_gas: 50_000_000_000,
            gas_limit: 21_000,
            to,
            value,
            data: Vec::new(),
        }
    }

    pub fn rlp_unsigned(&self) -> Vec<u8> {
        let mut stream = RlpStream::new_list(9);
        stream.append(&self.chain_id);
        stream.append(&self.nonce);
        stream.append(&self.max_priority_fee_per_gas);
        stream.append(&self.max_fee_per_gas);
        stream.append(&self.gas_limit);
        match self.to {
            Some(addr) => {
                stream.append(&addr.to_vec());
            }
            None => {
                stream.append_empty_data();
            }
        }
        stream.append(&trim_leading_zeros(&self.value.to_be_bytes()));
        stream.append(&self.data);
        stream.begin_list(0);
        let mut encoded = vec![0x02];
        encoded.extend_from_slice(&stream.out());
        encoded
    }

    pub fn rlp_signed(&self, v: u64, r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
        let mut stream = RlpStream::new_list(12);
        stream.append(&self.chain_id);
        stream.append(&self.nonce);
        stream.append(&self.max_priority_fee_per_gas);
        stream.append(&self.max_fee_per_gas);
        stream.append(&self.gas_limit);
        match self.to {
            Some(addr) => {
                stream.append(&addr.to_vec());
            }
            None => {
                stream.append_empty_data();
            }
        }
        stream.append(&trim_leading_zeros(&self.value.to_be_bytes()));
        stream.append(&self.data);
        stream.begin_list(0);
        stream.append(&v);
        stream.append(&trim_leading_zeros(r));
        stream.append(&trim_leading_zeros(s));
        let mut encoded = vec![0x02];
        encoded.extend_from_slice(&stream.out());
        encoded
    }

    pub fn signing_hash(&self) -> [u8; 32] {
        let encoded = self.rlp_unsigned();
        let hash = Keccak256::digest(&encoded);
        let mut out = [0u8; 32];
        out.copy_from_slice(&hash);
        out
    }

    pub fn sign(&self, key: &[u8; 32]) -> Result<Vec<u8>, String> {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(key).map_err(|e| e.to_string())?;
        let hash = self.signing_hash();
        let msg = Message::from_digest_slice(&hash).map_err(|e| e.to_string())?;
        let sig = secp.sign_ecdsa_recoverable(&msg, &sk);
        let (rec_id, compact) = sig.serialize_compact();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&compact[..32]);
        s.copy_from_slice(&compact[32..]);
        let v = rec_id.to_i32() as u64;
        Ok(self.rlp_signed(v, &r, &s))
    }
}

fn trim_leading_zeros(bytes: &[u8]) -> Vec<u8> {
    if bytes.iter().all(|&b| b == 0) {
        return Vec::new();
    }
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    bytes[start..].to_vec()
}

impl Transaction for EthereumTx {
    fn chain(&self) -> Chain {
        Chain::Ethereum
    }
    fn encode_for_signing(&self) -> Vec<u8> {
        self.rlp_unsigned()
    }
    fn tx_hash(&self) -> [u8; 32] {
        self.signing_hash()
    }
    fn attach_signature(&self, _signature: &[u8]) -> Vec<u8> {
        self.rlp_unsigned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_value_encoded_canonically() {
        let to = Some([0x22u8; 20]);
        let mut tx = EthereumTx::new(1, to, 1_000_000_000_000_000);
        tx.nonce = 0;
        let encoded = tx.rlp_unsigned();
        let value_bytes: [u8; 16] = 1_000_000_000_000_000u128.to_be_bytes();
        let trimmed = trim_leading_zeros(&value_bytes);
        assert_eq!(trimmed.len(), 7);
        let needle = [0x87, 0x03, 0x8D, 0x7E, 0xA4, 0xC6, 0x80, 0x00];
        assert!(encoded.windows(needle.len()).any(|w| w == needle));
    }

    #[test]
    fn test_signing_hash_deterministic() {
        let to = Some([0x11u8; 20]);
        let tx = EthereumTx::new(1, to, 1_000_000_000_000_000_000);
        assert_eq!(tx.signing_hash(), tx.signing_hash());
    }

    #[test]
    fn test_sign_eip1559_starts_with_type_byte() {
        let to = Some([0x22u8; 20]);
        let tx = EthereumTx::new(1, to, 100);
        let key = [0x01u8; 32];
        let signed = tx.sign(&key).unwrap();
        assert_eq!(signed[0], 0x02);
    }
}

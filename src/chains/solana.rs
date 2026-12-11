//! Solana transaction serialization and ed25519 signing.
//!
//! Formato binario según `VersionedTransaction` legacy de Solana.
//! Las cuentas en `account_keys` se deduplican automáticamente, de modo que
//! `from == to` (auto-envío) genera una transacción válida con solo 2 claves.

use super::transaction::{Chain, Transaction};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];
const TRANSFER_DISCRIMINATOR: u32 = 2;

#[derive(Debug, Clone)]
pub struct SolanaTx {
    pub recent_blockhash: [u8; 32],
    pub from: [u8; 32],
    pub to: [u8; 32],
    pub lamports: u64,
}

impl SolanaTx {
    pub fn new(from: [u8; 32], to: [u8; 32], lamports: u64) -> Self {
        SolanaTx {
            recent_blockhash: [0u8; 32],
            from,
            to,
            lamports,
        }
    }

    /// Devuelve `true` si es auto-envío (`from == to`).
    pub fn is_self_transfer(&self) -> bool {
        self.from == self.to
    }

    /// Serializa el mensaje (payload firmado por ed25519).
    ///
    /// Las cuentas se deduplican: si `from == to`, `account_keys` contiene
    /// solo `[from, system_program]` y la instrucción apunta a `[0, 0]`.
    pub fn message_data(&self) -> Vec<u8> {
        // 1. Construir account_keys sin duplicados
        let mut account_keys: Vec<[u8; 32]> = Vec::with_capacity(3);

        let from_idx = {
            let idx = account_keys.len() as u8;
            account_keys.push(self.from);
            idx
        };

        let to_idx = if self.to == self.from {
            from_idx
        } else {
            let idx = account_keys.len() as u8;
            account_keys.push(self.to);
            idx
        };

        // System Program (0x00…00). Edge case: improbable que coincida con from/to.
        let program_idx =
            if let Some(pos) = account_keys.iter().position(|k| k == &SYSTEM_PROGRAM_ID) {
                pos as u8
            } else {
                let idx = account_keys.len() as u8;
                account_keys.push(SYSTEM_PROGRAM_ID);
                idx
            };

        // 2. Header
        let mut data = Vec::with_capacity(3 + 1 + account_keys.len() * 32 + 32 + 17);
        data.push(1); // num_required_signatures
        data.push(0); // num_readonly_signed_accounts
        data.push(1); // num_readonly_unsigned_accounts (system program readonly)

        // 3. Account keys
        data.push(account_keys.len() as u8);
        for key in &account_keys {
            data.extend_from_slice(key);
        }

        // 4. Recent blockhash
        data.extend_from_slice(&self.recent_blockhash);

        // 5. Instructions
        data.push(1); // num_instructions = 1
        data.push(program_idx);
        data.push(2); // num_accounts = 2
        data.push(from_idx);
        data.push(to_idx);
        data.push(12); // data_len
        data.extend_from_slice(&TRANSFER_DISCRIMINATOR.to_le_bytes());
        data.extend_from_slice(&self.lamports.to_le_bytes());

        data
    }

    /// Firma la transacción y devuelve el wire format completo.
    ///
    /// Wire format = `compact-u16(num_sigs) || signature[64] || message`.
    pub fn sign(&self, signing_key_bytes: &[u8; 32]) -> Vec<u8> {
        let signing_key = SigningKey::from_bytes(signing_key_bytes);
        let message = self.message_data();
        let signature = signing_key.sign(&message);

        let mut tx = Vec::with_capacity(1 + 64 + message.len());
        tx.push(1);
        tx.extend_from_slice(&signature.to_bytes());
        tx.extend_from_slice(&message);
        tx
    }

    /// El txid de Solana es la primera firma codificada en base58.
    pub fn extract_txid(signed_tx: &[u8]) -> Result<String, String> {
        if signed_tx.len() < 1 + 64 {
            return Err("signed tx too short".into());
        }
        let sig = &signed_tx[1..1 + 64];
        Ok(bs58::encode(sig).into_string())
    }
}

impl Transaction for SolanaTx {
    fn chain(&self) -> Chain {
        Chain::Solana
    }
    fn encode_for_signing(&self) -> Vec<u8> {
        self.message_data()
    }

    fn tx_hash(&self) -> [u8; 32] {
        let hash = Sha256::digest(self.message_data());
        let mut out = [0u8; 32];
        out.copy_from_slice(&hash);
        out
    }

    fn attach_signature(&self, _signature: &[u8]) -> Vec<u8> {
        self.message_data()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_message_data_deterministic() {
        let tx = SolanaTx::new([0xAAu8; 32], [0xBBu8; 32], 1_000_000);
        assert_eq!(tx.message_data(), tx.message_data());
    }

    #[test]
    fn test_message_data_size_distinct() {
        // header (3) + num_keys (1) + 3×32 (96) + blockhash (32) +
        // num_ix (1) + ix (17) = 150
        let tx = SolanaTx::new([0xAAu8; 32], [0xBBu8; 32], 1_000_000);
        assert_eq!(tx.message_data().len(), 150);
    }

    #[test]
    fn test_message_data_size_self_transfer() {
        // header (3) + num_keys (1) + 2×32 (64) + blockhash (32) +
        // num_ix (1) + ix (17) = 118
        let addr = [0xAAu8; 32];
        let tx = SolanaTx::new(addr, addr, 1_000_000);
        assert_eq!(tx.message_data().len(), 118);
        // Solo 2 account_keys en el header
        assert_eq!(tx.message_data()[3], 2);
    }

    #[test]
    fn test_self_transfer_dedup_indices() {
        let addr = [0xAAu8; 32];
        let tx = SolanaTx::new(addr, addr, 1_000_000);
        let data = tx.message_data();

        // account_keys_count en data[3] = 2
        assert_eq!(data[3], 2);

        // header: from_idx = 0 (writable signer), to_idx = 0 (deduplicado),
        // program_idx = 1 (system program readonly)
        // Offset de la instrucción: 3 + 1 + 2*32 + 32 = 100
        let ix_off = 3 + 1 + 2 * 32 + 32;
        assert_eq!(data[ix_off], 1); // num_instructions
        assert_eq!(data[ix_off + 1], 1); // program_id_index = 1 (system)
        assert_eq!(data[ix_off + 2], 2); // num_accounts
        assert_eq!(data[ix_off + 3], 0); // from = index 0
        assert_eq!(data[ix_off + 4], 0); // to   = index 0 (deduplicado)
    }

    #[test]
    fn test_sign_produces_correct_wire_format() {
        let tx = SolanaTx::new([0xCCu8; 32], [0xDDu8; 32], 500_000);
        let signed = tx.sign(&[0x01u8; 32]);
        assert_eq!(signed[0], 1);
        // 1 (num_sigs) + 64 (sig) + 150 (msg) = 215
        assert_eq!(signed.len(), 215);
    }

    #[test]
    fn test_different_keys_produce_different_signatures() {
        let tx = SolanaTx::new([0xEEu8; 32], [0xFFu8; 32], 1_000_000);
        let sig1 = tx.sign(&[0x01u8; 32]);
        let sig2 = tx.sign(&[0x02u8; 32]);
        assert_ne!(sig1, sig2);
    }
}

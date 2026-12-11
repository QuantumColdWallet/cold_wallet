//! Layout de bytes de las cuentas Anchor.
//!
//! El programa declara sus cuentas con `#[account]`, pero el layout es un
//! contrato público: lo leen el cliente de compra, el indexador y el backend
//! anti-sybil con offsets fijos. Aquí está la única definición ejecutable y
//! testeada de ese layout.
//!
//! `MultiplierRecord` (134 B en total, 126 B tras el discriminador):
//!
//! ```text
//! 0..8     discriminador Anchor = sha256("account:MultiplierRecord")[..8]
//! 8..12    longitud de btq_address (u32 LE)
//! 12..76   btq_address (UTF-8, máx. 64 B, zero-padded por el runtime)
//! 76       multiplier (u8)
//! 77..85   purchased_at (i64 LE)
//! 85..93   expires_at   (i64 LE)
//! 93..101  amount_paid  (u64 LE)
//! 101..133 last_challenge_hex ([u8; 32])
//! 133      bump (u8)
//! ```

use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

/// Longitud máxima reservada para `btq_address` (una P2MR testnet ocupa ~58 B).
pub const BTQ_ADDRESS_MAX_LEN: usize = 64;

/// Bytes de la cuenta sin el discriminador.
pub const DATA_LEN: usize = 4 + BTQ_ADDRESS_MAX_LEN + 1 + 8 + 8 + 8 + 32 + 1; // 126

/// Bytes totales de la cuenta (lo que se pasa a `space = 8 + ...`).
pub const ACCOUNT_LEN: usize = 8 + DATA_LEN; // 134

/// Registro de multiplicador tal como vive on-chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub btq_address: String,
    pub multiplier: u8,
    pub purchased_at: i64,
    pub expires_at: i64,
    pub amount_paid: u64,
    pub last_challenge_hex: [u8; 32],
    pub bump: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    TooShort,
    BadDiscriminator,
    AddressTooLong,
    BadAddressUtf8,
    Truncated,
    Overflow,
}

/// Discriminador Anchor de `MultiplierRecord`.
pub fn discriminator() -> [u8; 8] {
    let digest = Sha256::digest(b"account:MultiplierRecord");
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

/// `sha256(btq_address)`: semilla del PDA `["multiplier", hash]`.
///
/// Se calcula en el cliente y se pasa como argumento porque Anchor no admite
/// `Sha256(...)` dentro de `seeds`; el programa recalcula y compara.
pub fn hash_btq_address(btq_address: &str) -> [u8; 32] {
    Sha256::digest(btq_address.as_bytes()).into()
}

impl Record {
    /// Serializa la cuenta completa (discriminador incluido).
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let addr = self.btq_address.as_bytes();
        if addr.len() > BTQ_ADDRESS_MAX_LEN {
            return Err(RecordError::AddressTooLong);
        }
        let addr_len = u32::try_from(addr.len()).map_err(|_| RecordError::Overflow)?;

        let mut out = Vec::with_capacity(ACCOUNT_LEN);
        out.extend_from_slice(&discriminator());
        out.extend_from_slice(&addr_len.to_le_bytes());
        out.extend_from_slice(addr);
        out.push(self.multiplier);
        out.extend_from_slice(&self.purchased_at.to_le_bytes());
        out.extend_from_slice(&self.expires_at.to_le_bytes());
        out.extend_from_slice(&self.amount_paid.to_le_bytes());
        out.extend_from_slice(&self.last_challenge_hex);
        out.push(self.bump);
        Ok(out)
    }

    /// Deserializa la cuenta completa. El padding hasta `space` se ignora.
    pub fn decode(data: &[u8]) -> Result<Record, RecordError> {
        if data.len() < 12 + 1 + 8 + 8 + 8 + 32 + 1 {
            return Err(RecordError::TooShort);
        }
        if data[..8] != discriminator() {
            return Err(RecordError::BadDiscriminator);
        }

        let mut off = 8;
        let addr_len = u32::from_le_bytes(
            data[off..off + 4]
                .try_into()
                .map_err(|_| RecordError::Truncated)?,
        ) as usize;
        off += 4;
        if addr_len > BTQ_ADDRESS_MAX_LEN {
            return Err(RecordError::AddressTooLong);
        }
        let addr_end = off.checked_add(addr_len).ok_or(RecordError::Overflow)?;
        if data.len() < addr_end {
            return Err(RecordError::Truncated);
        }
        let btq_address = String::from_utf8(data[off..addr_end].to_vec())
            .map_err(|_| RecordError::BadAddressUtf8)?;
        off = addr_end;

        let multiplier = take(data, &mut off, 1)?[0];
        let purchased_at = i64::from_le_bytes(
            take(data, &mut off, 8)?
                .try_into()
                .map_err(|_| RecordError::Truncated)?,
        );
        let expires_at = i64::from_le_bytes(
            take(data, &mut off, 8)?
                .try_into()
                .map_err(|_| RecordError::Truncated)?,
        );
        let amount_paid = u64::from_le_bytes(
            take(data, &mut off, 8)?
                .try_into()
                .map_err(|_| RecordError::Truncated)?,
        );
        let mut last_challenge_hex = [0u8; 32];
        last_challenge_hex.copy_from_slice(take(data, &mut off, 32)?);
        let bump = take(data, &mut off, 1)?[0];

        Ok(Record {
            btq_address,
            multiplier,
            purchased_at,
            expires_at,
            amount_paid,
            last_challenge_hex,
            bump,
        })
    }
}

fn take<'a>(data: &'a [u8], off: &mut usize, n: usize) -> Result<&'a [u8], RecordError> {
    let end = off.checked_add(n).ok_or(RecordError::Overflow)?;
    let slice = data.get(*off..end).ok_or(RecordError::Truncated)?;
    *off = end;
    Ok(slice)
}

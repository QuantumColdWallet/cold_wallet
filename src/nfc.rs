//! NFC communication layer for cold wallet ↔ companion app.
//!
//! Implements a simplified APDU-like protocol (ISO 7816-4) suitable for
//! NFC type-4 tag emulation. The cold wallet acts as the responder (tag),
//! and the companion app is the initiator (reader).

use sha2::{Digest, Sha256};

/// APDU instruction classes.
pub const CLA_TETRAQ: u8 = 0x80;

/// APDU instruction codes.
pub const INS_GET_PUBLIC_KEY: u8 = 0x10;
pub const INS_SIGN_TRANSACTION: u8 = 0x20;
pub const INS_GET_STATUS: u8 = 0x30;
pub const INS_GET_FRAME: u8 = 0x40;

/// Status word: success.
pub const SW_OK: u16 = 0x9000;
/// Status word: wrong length.
pub const SW_WRONG_LENGTH: u16 = 0x6700;
/// Status word: unknown instruction.
pub const SW_UNKNOWN_INS: u16 = 0x6D00;
/// Status word: internal error.
pub const SW_INTERNAL_ERROR: u16 = 0x6F00;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NfcError {
    InvalidApdu,
    UnknownInstruction(u8),
    WrongLength,
    InternalError,
    NoPendingData,
    ChecksumMismatch,
}

/// A single APDU command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApduCommand {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: Vec<u8>,
}

impl ApduCommand {
    pub fn new(cla: u8, ins: u8, p1: u8, p2: u8, data: Vec<u8>) -> Self {
        ApduCommand {
            cla,
            ins,
            p1,
            p2,
            data,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(5 + self.data.len());
        bytes.push(self.cla);
        bytes.push(self.ins);
        bytes.push(self.p1);
        bytes.push(self.p2);
        bytes.push(self.data.len() as u8);
        bytes.extend_from_slice(&self.data);
        bytes
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, NfcError> {
        if data.len() < 5 {
            return Err(NfcError::InvalidApdu);
        }
        let cla = data[0];
        let ins = data[1];
        let p1 = data[2];
        let p2 = data[3];
        let len = data[4] as usize;
        if data.len() < 5 + len {
            return Err(NfcError::WrongLength);
        }
        let payload = data[5..5 + len].to_vec();
        Ok(ApduCommand {
            cla,
            ins,
            p1,
            p2,
            data: payload,
        })
    }
}

/// APDU response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApduResponse {
    pub data: Vec<u8>,
    pub status: u16,
}

impl ApduResponse {
    pub fn success(data: Vec<u8>) -> Self {
        ApduResponse {
            data,
            status: SW_OK,
        }
    }

    pub fn error(status: u16) -> Self {
        ApduResponse {
            data: Vec::new(),
            status,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.data.len() + 2);
        bytes.extend_from_slice(&self.data);
        bytes.extend_from_slice(&self.status.to_be_bytes());
        bytes
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, NfcError> {
        if data.len() < 2 {
            return Err(NfcError::InvalidApdu);
        }
        let payload = data[..data.len() - 2].to_vec();
        let status = u16::from_be_bytes([data[data.len() - 2], data[data.len() - 1]]);
        Ok(ApduResponse {
            data: payload,
            status,
        })
    }
}

/// Compute SHA-256 digest of APDU data for integrity.
pub fn compute_digest(data: &[u8]) -> [u8; 32] {
    let hash = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apdu_command_roundtrip() {
        let cmd = ApduCommand::new(CLA_TETRAQ, INS_GET_STATUS, 0, 0, vec![]);
        let bytes = cmd.to_bytes();
        let decoded = ApduCommand::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, cmd);
    }

    #[test]
    fn test_apdu_command_with_data() {
        let payload = vec![1u8, 2, 3, 4, 5];
        let cmd = ApduCommand::new(CLA_TETRAQ, INS_SIGN_TRANSACTION, 0, 0, payload.clone());
        let bytes = cmd.to_bytes();
        let decoded = ApduCommand::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.data, payload);
    }

    #[test]
    fn test_apdu_response_roundtrip() {
        let resp = ApduResponse::success(vec![0xAA, 0xBB, 0xCC]);
        let bytes = resp.to_bytes();
        let decoded = ApduResponse::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.data, vec![0xAA, 0xBB, 0xCC]);
        assert_eq!(decoded.status, SW_OK);
    }

    #[test]
    fn test_apdu_error_response() {
        let resp = ApduResponse::error(SW_UNKNOWN_INS);
        let bytes = resp.to_bytes();
        let decoded = ApduResponse::from_bytes(&bytes).unwrap();
        assert!(decoded.data.is_empty());
        assert_eq!(decoded.status, SW_UNKNOWN_INS);
    }

    #[test]
    fn test_invalid_apdu_rejected() {
        let result = ApduCommand::from_bytes(&[0x80, 0x10]);
        assert_eq!(result, Err(NfcError::InvalidApdu));
    }

    #[test]
    fn test_wrong_length_apdu_rejected() {
        // Claims 10 bytes of data but only provides 3
        let bytes = vec![0x80, 0x20, 0x00, 0x00, 10, 1, 2, 3];
        let result = ApduCommand::from_bytes(&bytes);
        assert_eq!(result, Err(NfcError::WrongLength));
    }
}

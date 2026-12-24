//! Bitcoin transaction serialization with SegWit support.
//!
//! Implementa BIP143 (SegWit v0) sighash y firma P2WPKH con secp256k1.
//!
//! **Nota sobre `scriptCode`**: para P2WPKH, el `scriptCode` es la expansión
//! P2PKH (`76 a9 14 <hash> 88 ac`), no el witness program (`00 14 <hash>`).
//!
//! **Nota sobre decoders**: `decode_segwit_script_pubkey` acepta cualquier
//! witness version (v0 a v16). `decode_p2wpkh_script` es un wrapper que solo
//! acepta v0 P2WPKH (para el firmante, que debe ser P2WPKH en esta ruta).

use super::transaction::{Chain, Transaction};
use crate::btq::compact_size;
use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct BitcoinTx {
    pub version: u32,
    pub inputs: Vec<BitcoinInput>,
    pub outputs: Vec<BitcoinOutput>,
    pub locktime: u32,
}

#[derive(Debug, Clone)]
pub struct BitcoinInput {
    pub txid: [u8; 32],
    pub vout: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub amount: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct BitcoinOutput {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

impl BitcoinTx {
    pub fn new() -> Self {
        BitcoinTx {
            version: 2,
            inputs: Vec::new(),
            outputs: Vec::new(),
            locktime: 0,
        }
    }

    pub fn add_input(&mut self, txid: [u8; 32], vout: u32, amount: u64, script_pubkey: Vec<u8>) {
        self.inputs.push(BitcoinInput {
            txid,
            vout,
            script_sig: Vec::new(),
            sequence: 0xffffffff,
            amount,
            script_pubkey,
        });
    }

    pub fn add_output(&mut self, value: u64, script_pubkey: Vec<u8>) {
        self.outputs.push(BitcoinOutput {
            value,
            script_pubkey,
        });
    }

    /// Fija la `sequence` de todas las entradas. Usar `0xffff_fffd` para
    /// señalizar BIP125 opt-in RBF (reemplazable) en todas las entradas.
    pub fn set_sequence(&mut self, sequence: u32) {
        for input in &mut self.inputs {
            input.sequence = sequence;
        }
    }

    fn serialize_without_witness(&self) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&self.version.to_le_bytes());
        data.extend_from_slice(&compact_size(self.inputs.len() as u64));
        for input in &self.inputs {
            data.extend_from_slice(&input.txid.iter().rev().cloned().collect::<Vec<_>>());
            data.extend_from_slice(&input.vout.to_le_bytes());
            data.extend_from_slice(&compact_size(input.script_sig.len() as u64));
            data.extend_from_slice(&input.script_sig);
            data.extend_from_slice(&input.sequence.to_le_bytes());
        }
        data.extend_from_slice(&compact_size(self.outputs.len() as u64));
        for output in &self.outputs {
            data.extend_from_slice(&output.value.to_le_bytes());
            data.extend_from_slice(&compact_size(output.script_pubkey.len() as u64));
            data.extend_from_slice(&output.script_pubkey);
        }
        data.extend_from_slice(&self.locktime.to_le_bytes());
        data
    }

    /// BIP143 sighash para SegWit v0 (P2WPKH).
    pub fn segwit_sighash(&self, input_index: usize) -> [u8; 32] {
        let input = &self.inputs[input_index];
        let mut data = Vec::new();

        data.extend_from_slice(&self.version.to_le_bytes());

        let mut prevouts = Vec::new();
        for inp in &self.inputs {
            prevouts.extend_from_slice(&inp.txid.iter().rev().cloned().collect::<Vec<_>>());
            prevouts.extend_from_slice(&inp.vout.to_le_bytes());
        }
        data.extend_from_slice(&double_sha256(&prevouts));

        let mut sequences = Vec::new();
        for inp in &self.inputs {
            sequences.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        data.extend_from_slice(&double_sha256(&sequences));

        data.extend_from_slice(&input.txid.iter().rev().cloned().collect::<Vec<_>>());
        data.extend_from_slice(&input.vout.to_le_bytes());

        let script_code: Vec<u8> = if input.script_pubkey.len() == 22
            && input.script_pubkey[0] == 0x00
            && input.script_pubkey[1] == 0x14
        {
            let mut sc = Vec::with_capacity(25);
            sc.push(0x76);
            sc.push(0xa9);
            sc.push(0x14);
            sc.extend_from_slice(&input.script_pubkey[2..22]);
            sc.push(0x88);
            sc.push(0xac);
            sc
        } else {
            input.script_pubkey.clone()
        };
        data.extend_from_slice(&compact_size(script_code.len() as u64));
        data.extend_from_slice(&script_code);

        data.extend_from_slice(&input.amount.to_le_bytes());
        data.extend_from_slice(&input.sequence.to_le_bytes());

        let mut outputs = Vec::new();
        for out in &self.outputs {
            outputs.extend_from_slice(&out.value.to_le_bytes());
            outputs.extend_from_slice(&compact_size(out.script_pubkey.len() as u64));
            outputs.extend_from_slice(&out.script_pubkey);
        }
        data.extend_from_slice(&double_sha256(&outputs));

        data.extend_from_slice(&self.locktime.to_le_bytes());
        data.extend_from_slice(&1u32.to_le_bytes());

        double_sha256(&data)
    }

    /// Firma la transacción con secp256k1 (P2WPKH).
    pub fn sign_p2wpkh(&self, key: &[u8; 32]) -> Result<Vec<u8>, String> {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(key).map_err(|e| e.to_string())?;
        let pk = PublicKey::from_secret_key(&secp, &sk);
        let pk_bytes = pk.serialize();

        let mut signatures = Vec::new();
        for i in 0..self.inputs.len() {
            let sighash = self.segwit_sighash(i);
            let msg = Message::from_digest_slice(&sighash).map_err(|e| e.to_string())?;
            let sig = secp.sign_ecdsa(&msg, &sk);
            let mut sig_der = sig.serialize_der().to_vec();
            sig_der.push(0x01);
            signatures.push(sig_der);
        }

        let mut data = Vec::new();
        data.extend_from_slice(&self.version.to_le_bytes());
        data.push(0x00);
        data.push(0x01);
        data.extend_from_slice(&compact_size(self.inputs.len() as u64));
        for input in &self.inputs {
            data.extend_from_slice(&input.txid.iter().rev().cloned().collect::<Vec<_>>());
            data.extend_from_slice(&input.vout.to_le_bytes());
            data.push(0);
            data.extend_from_slice(&input.sequence.to_le_bytes());
        }
        data.extend_from_slice(&compact_size(self.outputs.len() as u64));
        for output in &self.outputs {
            data.extend_from_slice(&output.value.to_le_bytes());
            data.extend_from_slice(&compact_size(output.script_pubkey.len() as u64));
            data.extend_from_slice(&output.script_pubkey);
        }
        for sig in &signatures {
            data.extend_from_slice(&compact_size(2));
            data.extend_from_slice(&compact_size(sig.len() as u64));
            data.extend_from_slice(sig);
            data.extend_from_slice(&compact_size(pk_bytes.len() as u64));
            data.extend_from_slice(&pk_bytes);
        }
        data.extend_from_slice(&self.locktime.to_le_bytes());
        Ok(data)
    }
}

impl Default for BitcoinTx {
    fn default() -> Self {
        Self::new()
    }
}

fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

impl Transaction for BitcoinTx {
    fn chain(&self) -> Chain {
        Chain::Bitcoin
    }

    fn encode_for_signing(&self) -> Vec<u8> {
        self.serialize_without_witness()
    }

    fn tx_hash(&self) -> [u8; 32] {
        double_sha256(&self.serialize_without_witness())
    }

    fn attach_signature(&self, _signature: &[u8]) -> Vec<u8> {
        self.serialize_without_witness()
    }
}

/// Decodifica cualquier dirección SegWit (v0 a v16) a su `scriptPubKey`.
///
/// Cubre:
/// - v0 P2WPKH: `0x00 0x14 <20 bytes>` (22 B)
/// - v0 P2WSH:  `0x00 0x20 <32 bytes>` (34 B)
/// - v1 P2TR:   `0x51 0x20 <32 bytes>` (34 B)
/// - v2 P2MR:   `0x52 0x20 <32 bytes>` (34 B) — BTQ P2MR/Dilithium
/// - v3..v16:   según BIP 141/341
///
/// HRP-agnostic: acepta `tb`, `bc`, `tbtq`, `qbtc`.
pub(crate) fn decode_segwit_script_pubkey(addr: &str) -> Result<Vec<u8>, String> {
    let (_hrp, version, program) =
        bech32::segwit::decode(addr).map_err(|e| format!("invalid bech32 address: {}", e))?;

    let v = version.to_u8();

    let valid_len = match v {
        0 => program.len() == 20 || program.len() == 32,
        1 => program.len() == 32,
        2 => program.len() == 32,
        _ => program.len() >= 2 && program.len() <= 40,
    };
    if !valid_len {
        return Err(format!(
            "invalid program length for witness v{}: {} bytes",
            v,
            program.len()
        ));
    }

    // OP_0 = 0x00, OP_1 = 0x51, ..., OP_16 = 0x60
    let version_opcode: u8 = if v == 0 { 0x00 } else { 0x50 + v };

    let mut script = Vec::with_capacity(2 + program.len());
    script.push(version_opcode);
    // Opcode de push, NO CompactSize: el programa witness mide 2..=40 B y
    // BIP-141/341 lo codifican como un único byte de longitud.
    script.push(program.len() as u8);
    script.extend_from_slice(&program);
    Ok(script)
}

/// Decodifica una dirección Bech32 SegWit v0 P2WPKH a su `scriptPubKey`.
///
/// Wrapper de `decode_segwit_script_pubkey` que exige witness v0 con
/// programa de 20 bytes. Se usa para el firmante (input), que debe ser
/// P2WPKH en la ruta ECDSA.
pub(crate) fn decode_p2wpkh_script(addr: &str) -> Result<Vec<u8>, String> {
    let script = decode_segwit_script_pubkey(addr)?;
    if script.len() != 22 || script[0] != 0x00 || script[1] != 0x14 {
        return Err("only P2WPKH (witness v0) supported".into());
    }
    Ok(script)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p2wpkh_script(hash_byte: u8) -> Vec<u8> {
        let mut script = Vec::with_capacity(22);
        script.push(0x00);
        script.push(0x14);
        for _ in 0..20 {
            script.push(hash_byte);
        }
        script
    }

    #[test]
    fn test_segwit_sighash_deterministic() {
        let mut tx = BitcoinTx::new();
        tx.add_input([0x11u8; 32], 0, 100_000, p2wpkh_script(0xAA));
        tx.add_output(90_000, p2wpkh_script(0xBB));
        assert_eq!(tx.segwit_sighash(0), tx.segwit_sighash(0));
    }

    #[test]
    fn test_sign_p2wpkh() {
        let mut tx = BitcoinTx::new();
        tx.add_input([0x22u8; 32], 0, 50_000, p2wpkh_script(0xCC));
        tx.add_output(45_000, p2wpkh_script(0xDD));
        let signed = tx.sign_p2wpkh(&[0x01u8; 32]).unwrap();
        assert_eq!(signed[4], 0x00);
        assert_eq!(signed[5], 0x01);
    }

    #[test]
    fn test_set_sequence_rbf() {
        let mut tx = BitcoinTx::new();
        tx.add_input([0x22u8; 32], 0, 50_000, p2wpkh_script(0xCC));
        tx.set_sequence(0xffff_fffd);
        assert_eq!(tx.inputs[0].sequence, 0xffff_fffd);
        let data = tx.serialize_without_witness();
        // version(4) + n_in(1) + txid(32) + vout(4) + script_len(1) = 42
        assert_eq!(&data[42..46], &[0xfd, 0xff, 0xff, 0xff]);
    }

    #[test]
    fn test_decode_p2wpkh_script() {
        let key = [0x42u8; 32];
        let addr = crate::address::btq::p2wpkh_address(&key, true).unwrap();
        let script = decode_p2wpkh_script(&addr).unwrap();
        assert_eq!(script.len(), 22);
        assert_eq!(script[0], 0x00);
        assert_eq!(script[1], 0x14);
    }

    #[test]
    fn test_decode_p2wpkh_invalid() {
        assert!(decode_p2wpkh_script("not-an-address").is_err());
    }

    #[test]
    fn test_decode_segwit_v0() {
        let key = [0x42u8; 32];
        let addr = crate::address::btq::p2wpkh_address(&key, true).unwrap();
        let script = decode_segwit_script_pubkey(&addr).unwrap();
        assert_eq!(script.len(), 22);
        assert_eq!(script[0], 0x00);
        assert_eq!(script[1], 0x14);
    }

    #[test]
    fn test_decode_segwit_v2_p2mr() {
        use crate::btq::{BtqDilithiumAddress, BtqNetwork};
        use crate::dilithium::BtqDilithiumKeyPair;

        let kp = BtqDilithiumKeyPair::from_seed(&[0x42u8; 48]);
        let addr =
            BtqDilithiumAddress::from_dilithium_pubkey(&kp.public_key_bytes(), BtqNetwork::Testnet)
                .to_bech32m()
                .unwrap();
        let script = decode_segwit_script_pubkey(&addr).unwrap();
        assert_eq!(script.len(), 34);
        assert_eq!(script[0], 0x52); // OP_2
        assert_eq!(script[1], 0x20); // PUSH32
    }

    #[test]
    fn test_serialize_uses_compact_size_for_large_scripts() {
        let mut tx = BitcoinTx::new();
        tx.add_input([0x11u8; 32], 0, 100_000, p2wpkh_script(0xAA));
        // 253 B: con `len as u8` se escribía 0xfd (el marcador de CompactSize)
        // como si fuera la longitud y la transacción quedaba corrupta.
        tx.inputs[0].script_sig = vec![0x00; 253];
        tx.add_output(90_000, vec![0x51; 253]);

        let data = tx.serialize_without_witness();
        let off = 4 + 1 + 32 + 4; // version + n_in + txid + vout
        assert_eq!(
            &data[off..off + 3],
            &[0xfd, 0xfd, 0x00],
            "la longitud del script_sig debe usar CompactSize"
        );

        // 4 + 1 + (32+4+3+253+4) + 1 + (8+3+253) + 4
        assert_eq!(data.len(), 4 + 1 + 296 + 1 + 264 + 4);
    }

    #[test]
    fn test_sighash_covers_large_output_script() {
        let mut a = BitcoinTx::new();
        a.add_input([0x22u8; 32], 1, 50_000, p2wpkh_script(0xCC));
        a.add_output(45_000, vec![0x51; 253]);

        let mut b = a.clone();
        b.outputs[0].script_pubkey = vec![0x52; 253];

        // Si la longitud se truncara a un byte, el prefijo sería idéntico y el
        // sighash solo cambiaría por el contenido; comprobamos que ambos
        // cubren el script completo produciendo hashes distintos.
        assert_ne!(a.segwit_sighash(0), b.segwit_sighash(0));
    }
}

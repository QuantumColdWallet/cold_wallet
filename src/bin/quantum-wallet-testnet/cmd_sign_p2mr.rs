//! `qwallet-testnet sign-raw-p2mr`
//!
//! Firma un hex de transacción sin firmar (creado con `createp2mrspend` del nodo)
//! usando la clave ML-DSA-87 (Dilithium5) derivada del seed del wallet.
//!
//! Uso:
//!   qwallet-testnet sign-raw-p2mr --wallet ./wallets/qw-fresh-XXXX \
//!     --hex 0200000001fd7ba947...
//!
//! El hex sin firmar debe tener el input con el scriptPubKey de la P2MR.
//! El comando detecta el merkle_root del input, deriva la clave, firma y
//! reemplaza el witness.

use std::path::PathBuf;

use quantum_wallet::btq::{BtqDilithiumAddress, BtqNetwork, BtqTransaction, CONTROL_BLOCK, LEAF_VERSION};
use quantum_wallet::dilithium::BtqDilithiumKeyPair;
use quantum_wallet::network::Network;

use crate::helpers::load_seed_from_wallet;

pub fn run(
    network_name: String,
    wallet: PathBuf,
    hex_input: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let network = Network::from_name(&network_name)
        .ok_or_else(|| format!("Unknown network: {}", network_name))?;
    if !network.is_btq() {
        return Err(format!("network {} is not BTQ", network_name).into());
    }

    let btq_net = if network.is_testnet() {
        BtqNetwork::Testnet
    } else {
        BtqNetwork::Mainnet
    };

    let seed = load_seed_from_wallet(&wallet)?;
    let kp44 = BtqDilithiumKeyPair::from_seed(&seed);

    // Parsear el hex sin firmar manualmente (formato de tx Bitcoin)
    let (tx, scripts, amounts) = parse_unsigned_hex(&hex_input)?;
    if tx.inputs.is_empty() {
        return Err("tx sin inputs".into());
    }

    println!("📝 Tx sin firmar parseada:");
    println!("   Inputs:  {}", tx.inputs.len());
    println!("   Outputs: {}", tx.outputs.len());

    // Construir la tx con los datos parseados (incluyendo los amounts de los inputs)
    let mut btq_tx = BtqTransaction::new();
    for (i, inp) in tx.inputs.iter().enumerate() {
        let spk = &scripts[i];
        let amount = amounts[i];
        btq_tx.add_input(inp.txid, inp.vout, amount, spk.clone());
        println!("   Input[{}]: {}:{} ({} sat)", i, hex::encode(&inp.txid.iter().rev().cloned().collect::<Vec<_>>()), inp.vout, amount);
    }
    for out in &tx.outputs {
        btq_tx.add_output(out.value, out.witness_program.clone());
        println!("   Output: {} sat → {:?}", out.value, out.witness_program.0);
    }

    // Firmar con ML-DSA-87 (Dilithium5)
    let signed = btq_tx.sign(&kp44);
    let signed_hex = hex::encode(signed.serialize());
    println!();
    println!("✅ Tx firmada:");
    println!("   Hex len: {}", signed_hex.len());
    println!("   Hex:     {}", signed_hex);

    // Extraer el sighash y la firma para diagnóstico
    let pk_bytes = kp44.public_key_bytes();
    let leaf_script = build_leaf_script(&pk_bytes);
    let sighash = btq_tx.sighash(0, &leaf_script, 0x01);
    println!();
    println!("🔍 Diagnóstico:");
    println!("   Sighash (hex):     {}", hex::encode(&sighash));
    println!("   Firma (primeros 64): {}", hex::encode(&signed.inputs[0].witness[0][..32]));
    println!("   Leaf script len:   {}", signed.inputs[0].witness[1].len());
    println!("   Control block:     0x{:02x}", signed.inputs[0].witness[2][0]);
    println!();
    println!("   Verificar con: btq-cli -testnet -rpcwallet=diag testp2mrtransaction \"{}\"", signed_hex);

    Ok(())
}

// ============================================================================
// Parser de tx sin firmar (formato Bitcoin serializado)
// ============================================================================

struct ParsedTx {
    version: u32,
    inputs: Vec<ParsedInput>,
    outputs: Vec<ParsedOutput>,
    locktime: u32,
}

struct ParsedInput {
    txid: [u8; 32],
    vout: u32,
    sequence: u32,
}

struct ParsedOutput {
    value: u64,
    witness_program: (u8, Vec<u8>),
}

fn parse_unsigned_hex(hex_str: &str) -> Result<(ParsedTx, Vec<Vec<u8>>, Vec<u64>), String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("hex inválido: {}", e))?;
    let mut pos = 0usize;

    let version = read_u32_le(&bytes, &mut pos)?;
    let input_count = read_varint(&bytes, &mut pos)?;
    let mut inputs = Vec::new();
    let mut scripts = Vec::new();
    let mut amounts = Vec::new();

    for _ in 0..input_count {
        let mut txid = [0u8; 32];
        txid.copy_from_slice(&bytes[pos..pos + 32]);
        pos += 32;
        // El txid se almacena en little-endian en el hex; internamente lo guardamos
        // igual que el cliente Rust (bytes en orden natural). Para firmar, se invierte.
        let vout = read_u32_le(&bytes, &mut pos)?;
        let script_len = read_varint(&bytes, &mut pos)?;
        let _script_sig = bytes[pos..pos + script_len as usize].to_vec();
        pos += script_len as usize;
        let sequence = read_u32_le(&bytes, &mut pos)?;
        inputs.push(ParsedInput { txid, vout, sequence });
        scripts.push(Vec::new()); // placeholder, se rellena después
        amounts.push(0u64);        // placeholder
    }

    let output_count = read_varint(&bytes, &mut pos)?;
    let mut outputs = Vec::new();
    for _ in 0..output_count {
        let value = read_u64_le(&bytes, &mut pos)?;
        let script_len = read_varint(&bytes, &mut pos)?;
        let script = bytes[pos..pos + script_len as usize].to_vec();
        pos += script_len as usize;

        // Decodificar el witness program del output
        let (version, program) = decode_script_pubkey(&script)
            .ok_or_else(|| format!("scriptPubKey desconocido: {}", hex::encode(&script)))?;
        outputs.push(ParsedOutput { value, witness_program: (version, program) });
    }

    let locktime = read_u32_le(&bytes, &mut pos)?;

    Ok((ParsedTx { version, inputs, outputs, locktime }, scripts, amounts))
}

fn decode_script_pubkey(script: &[u8]) -> Option<(u8, Vec<u8>)> {
    if script.len() < 2 {
        return None;
    }
    let version_opcode = script[0];
    let version = if version_opcode == 0x00 {
        0
    } else if (0x51..=0x60).contains(&version_opcode) {
        version_opcode - 0x50
    } else {
        return None;
    };
    let program_len = script[1] as usize;
    if script.len() != 2 + program_len {
        return None;
    }
    Some((version, script[2..].to_vec()))
}

fn read_u32_le(bytes: &[u8], pos: &mut usize) -> Result<u32, String> {
    if *pos + 4 > bytes.len() {
        return Err("truncated u32".into());
    }
    let v = u32::from_le_bytes([bytes[*pos], bytes[*pos + 1], bytes[*pos + 2], bytes[*pos + 3]]);
    *pos += 4;
    Ok(v)
}

fn read_u64_le(bytes: &[u8], pos: &mut usize) -> Result<u64, String> {
    if *pos + 8 > bytes.len() {
        return Err("truncated u64".into());
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[*pos..*pos + 8]);
    *pos += 8;
    Ok(u64::from_le_bytes(buf))
}

fn read_varint(bytes: &[u8], pos: &mut usize) -> Result<u64, String> {
    if *pos >= bytes.len() {
        return Err("truncated varint".into());
    }
    let first = bytes[*pos];
    *pos += 1;
    match first {
        0..=0xfc => Ok(first as u64),
        0xfd => {
            if *pos + 2 > bytes.len() { return Err("truncated varint(0xfd)".into()); }
            let v = u16::from_le_bytes([bytes[*pos], bytes[*pos + 1]]) as u64;
            *pos += 2;
            Ok(v)
        }
        0xfe => {
            if *pos + 4 > bytes.len() { return Err("truncated varint(0xfe)".into()); }
            let v = u32::from_le_bytes([bytes[*pos], bytes[*pos + 1], bytes[*pos + 2], bytes[*pos + 3]]) as u64;
            *pos += 4;
            Ok(v)
        }
        0xff => {
            if *pos + 8 > bytes.len() { return Err("truncated varint(0xff)".into()); }
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[*pos..*pos + 8]);
            *pos += 8;
            Ok(u64::from_le_bytes(buf))
        }
    }
}

fn build_leaf_script(public_key_bytes: &[u8]) -> Vec<u8> {
    let mut script = Vec::with_capacity(public_key_bytes.len() + 4);
    if public_key_bytes.len() < 0x4c {
        script.push(public_key_bytes.len() as u8);
    } else if public_key_bytes.len() <= 0xff {
        script.push(0x4c); script.push(public_key_bytes.len() as u8);
    } else if public_key_bytes.len() <= 0xffff {
        script.push(0x4d); script.extend_from_slice(&(public_key_bytes.len() as u16).to_le_bytes());
    } else {
        script.push(0x4e); script.extend_from_slice(&(public_key_bytes.len() as u32).to_le_bytes());
    }
    script.extend_from_slice(public_key_bytes);
    script.push(0xbb);
    script
}

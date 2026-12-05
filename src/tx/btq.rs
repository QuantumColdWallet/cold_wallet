//! BTQ (Bitcoin Quantum) send — P2WPKH (ECDSA) y P2MR (Dilithium ML-DSA-87).

use crate::btq::{BtqDilithiumAddress, BtqNetwork, BtqTransaction};
use crate::chains::bitcoin::{decode_segwit_script_pubkey, BitcoinTx};
use crate::dilithium::BtqDilithiumKeyPair;
use crate::network::Network;
use crate::rpc::btq::BtqRpc;
use crate::rpc::RpcClient;
use rand_core::{CryptoRng, RngCore};

use super::{SendParams, SendResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtqSource {
    Auto,
    P2mr,
    P2wpkh,
}

const DEBUG_HEX_PATH: &str = "/tmp/last_btq_tx.hex";

pub fn send<R: RngCore + CryptoRng>(
    network: &Network,
    params: &SendParams,
    master_seed: &[u8; 48],
    classical_key: &[u8; 32],
    rpc_endpoint: &str,
    source: BtqSource,
    rng: &mut R,
) -> Result<SendResult, String> {
    match source {
        BtqSource::P2wpkh => send_p2wpkh(network, params, classical_key, rpc_endpoint, rng),
        BtqSource::P2mr => send_p2mr(network, params, master_seed, rpc_endpoint, rng),
        BtqSource::Auto => match send_p2wpkh(network, params, classical_key, rpc_endpoint, rng) {
            Ok(r) => Ok(r),
            Err(e_p2wpkh) => {
                eprintln!("ℹ️  P2WPKH path failed: {}", e_p2wpkh);
                eprintln!("   Falling back to P2MR (ML-DSA-87)...");
                send_p2mr(network, params, master_seed, rpc_endpoint, rng).map_err(|e| {
                    format!(
                        "both paths failed:\n  P2WPKH: {}\n  P2MR:   {}",
                        e_p2wpkh, e
                    )
                })
            }
        },
    }
}

fn send_p2wpkh<R: RngCore + CryptoRng>(
    network: &Network,
    params: &SendParams,
    classical_key: &[u8; 32],
    rpc_endpoint: &str,
    _rng: &mut R,
) -> Result<SendResult, String> {
    let from_addr = crate::address::btq::p2wpkh_address(classical_key, network.is_testnet())?;
    let sender_script = crate::chains::bitcoin::decode_p2wpkh_script(&from_addr)?;
    let recipient_script = decode_segwit_script_pubkey(&params.to)?;

    let rpc = BtqRpc {
        endpoint: rpc_endpoint.to_string(),
        testnet: network.is_testnet(),
    };
    let utxos = rpc.get_utxos(&from_addr)?;
    if utxos.is_empty() {
        return Err(format!("no UTXOs for P2WPKH address {}", from_addr));
    }

    let target = params.amount as u64 + params.fee as u64;
    let mut selected = Vec::new();
    let mut total_in = 0u64;
    for u in utxos {
        total_in += u.value;
        selected.push(u);
        if total_in >= target {
            break;
        }
    }
    if total_in < target {
        return Err(format!(
            "insufficient funds in {}: have {} sat, need {}",
            from_addr, total_in, target
        ));
    }

    let mut tx = BitcoinTx::new();
    for u in &selected {
        tx.add_input(u.txid, u.vout, u.value, sender_script.clone());
    }
    tx.add_output(params.amount as u64, recipient_script);
    let change = total_in - target;
    if change > 0 {
        tx.add_output(change, sender_script);
    }

    let wire = tx.sign_p2wpkh(classical_key)?;
    println!("   Using P2WPKH address: {}", from_addr);
    let _ = std::fs::write(DEBUG_HEX_PATH, hex::encode(&wire));
    println!(
        "   [DEBUG] hex guardado en {} ({} bytes)",
        DEBUG_HEX_PATH,
        wire.len()
    );

    let txid = rpc.broadcast(&wire).map_err(|e| {
        format!(
            "{}\n\n\
             ⚠️  Si el broadcast falla, prueba con el nodo local:\n   \
             btq-cli -testnet sendrawtransaction \"$(cat {})\"",
            e, DEBUG_HEX_PATH
        )
    })?;
    Ok(SendResult { txid, raw_tx: wire })
}

fn send_p2mr<R: RngCore + CryptoRng>(
    network: &Network,
    params: &SendParams,
    master_seed: &[u8; 48],
    rpc_endpoint: &str,
    _rng: &mut R,
) -> Result<SendResult, String> {
    let btq_net = if network.is_testnet() {
        BtqNetwork::Testnet
    } else {
        BtqNetwork::Mainnet
    };

    let kp87 = BtqDilithiumKeyPair::from_seed(master_seed);
    let from_addr = BtqDilithiumAddress::from_dilithium_pubkey(&kp87.public_key_bytes(), btq_net);
    let from_str = from_addr.to_bech32m()?;

    let mut from_spk = vec![0x52, 0x20];
    from_spk.extend_from_slice(&from_addr.merkle_root);

    let to_script = decode_segwit_script_pubkey(&params.to)?;
    let to_version = if to_script[0] == 0x00 {
        0
    } else {
        to_script[0] - 0x50
    };
    let to_program = to_script[2..].to_vec();

    let rpc = BtqRpc {
        endpoint: rpc_endpoint.to_string(),
        testnet: network.is_testnet(),
    };
    let utxos = rpc.get_utxos(&from_str)?;
    if utxos.is_empty() {
        return Err(format!("no UTXOs for P2MR address {}", from_str));
    }

    let target = params.amount as u64 + params.fee as u64;
    let mut selected = Vec::new();
    let mut total_in = 0u64;
    for u in utxos {
        total_in += u.value;
        selected.push(u);
        if total_in >= target {
            break;
        }
    }
    if total_in < target {
        return Err(format!(
            "insufficient funds in {}: have {} sat, need {}",
            from_str, total_in, target
        ));
    }

    let mut tx = BtqTransaction::new();
    for u in &selected {
        tx.add_input(u.txid, u.vout, u.value, from_spk.clone());
    }
    tx.add_output(params.amount as u64, (to_version, to_program));
    let change = total_in - target;
    if change > 0 {
        tx.add_output(change, from_addr.witness_program());
    }

    let signed = tx.sign(&kp87);
    let wire = signed.serialize();
    println!("   Using P2MR address: {}", from_str);
    println!(
        "   Witness: sig={} B, script={} B, control_block=0x{:02x}",
        signed.inputs[0].witness[0].len(),
        signed.inputs[0].witness[1].len(),
        signed.inputs[0].witness[2][0]
    );

    let _ = std::fs::write(DEBUG_HEX_PATH, hex::encode(&wire));
    println!(
        "   [DEBUG] hex guardado en {} ({} bytes)",
        DEBUG_HEX_PATH,
        wire.len()
    );

    let txid = rpc.broadcast(&wire).map_err(|e| {
        if e.contains("Witness program hash mismatch") || e.contains("Taproot version reserved") {
            format!(
                "{}\n\n\
                 ⚠️  El explorador público rechaza la transacción P2MR.\n\
                 Prueba con el nodo local:\n   \
                 btq-cli -testnet sendrawtransaction \"$(cat {})\"",
                e, DEBUG_HEX_PATH
            )
        } else {
            e
        }
    })?;

    Ok(SendResult { txid, raw_tx: wire })
}

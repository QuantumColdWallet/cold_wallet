//! Bitcoin send: P2WPKH (bech32 v0).

use crate::chains::bitcoin::{decode_p2wpkh_script, decode_segwit_script_pubkey, BitcoinTx};
use crate::network::Network;
use crate::rpc::bitcoin::BitcoinRpc;
use crate::rpc::RpcClient;
use rand_core::{CryptoRng, RngCore};

use super::{SendParams, SendResult};

pub fn send<R: RngCore + CryptoRng>(
    network: &Network,
    params: &SendParams,
    classical_key: &[u8; 32],
    rpc_endpoint: &str,
    _rng: &mut R,
) -> Result<SendResult, String> {
    let from_addr = crate::address::bitcoin::p2wpkh_address(classical_key, network.is_testnet())?;
    let sender_script = decode_p2wpkh_script(&from_addr)?;
    let recipient_script = decode_segwit_script_pubkey(&params.to)?;

    let rpc = BitcoinRpc {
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
    println!("   Using BTC P2WPKH address: {}", from_addr);
    // ⚠️ TEMPORAL: dump del hex para diagnóstico
    let hex_tx = hex::encode(&wire);
    let _ = std::fs::write("/tmp/last_btc_tx.hex", &hex_tx);
    println!(
        "   [DEBUG] hex guardado en /tmp/last_btc_tx.hex ({} bytes)",
        wire.len()
    );

    let txid = rpc.broadcast(&wire)?;
    Ok(SendResult { txid, raw_tx: wire })
}

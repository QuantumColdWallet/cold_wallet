//! Solana send: System Program Transfer (ed25519 signatures).

use crate::chains::solana::SolanaTx;
use crate::network::Network;
use crate::rpc::solana::SolanaRpc;
use crate::rpc::RpcClient;
use rand_core::{CryptoRng, RngCore};

use super::{SendParams, SendResult};

/// Envía lamports a una cuenta de Solana.
///
/// `_network` no se usa: las direcciones ed25519 y el wire format de las
/// transacciones son idénticos en devnet/mainnet/testnet. La red solo
/// determina el endpoint RPC (que llega por `rpc_endpoint`), no la
/// construcción de la transacción. Se mantiene en la firma por
/// consistencia con `bitcoin::send` / `ethereum::send` / `btq::send`,
/// para que `dispatch_send` los trate uniformemente.
pub fn send<R: RngCore + CryptoRng>(
    _network: &Network,
    params: &SendParams,
    classical_key: &[u8; 32],
    rpc_endpoint: &str,
    _rng: &mut R,
) -> Result<SendResult, String> {
    let from = sol_pubkey(classical_key);
    let to = parse_sol_address(&params.to)?;

    let rpc = SolanaRpc {
        endpoint: rpc_endpoint.to_string(),
    };
    let recent_blockhash = rpc.get_recent_blockhash()?;

    let mut tx = SolanaTx::new(from, to, params.amount as u64);
    tx.recent_blockhash = recent_blockhash;

    let wire = tx.sign(classical_key);
    let from_str = bs58::encode(from).into_string();
    println!("   Using SOL address: {}", from_str);
    println!(
        "   Lamports: {} | Recent blockhash: {}",
        params.amount,
        bs58::encode(recent_blockhash).into_string()
    );

    let txid = rpc.broadcast(&wire)?;
    Ok(SendResult { txid, raw_tx: wire })
}

fn parse_sol_address(s: &str) -> Result<[u8; 32], String> {
    let bytes = bs58::decode(s.trim())
        .into_vec()
        .map_err(|e| format!("invalid Solana address base58: {}", e))?;
    if bytes.len() != 32 {
        return Err(format!(
            "invalid Solana address length: expected 32 bytes, got {}",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn sol_pubkey(privkey: &[u8; 32]) -> [u8; 32] {
    use ed25519_dalek::SigningKey;
    let sk = SigningKey::from_bytes(privkey);
    *sk.verifying_key().as_bytes()
}

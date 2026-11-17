//! Ethereum send: EIP-1559 (type 2 transactions).
//!
//! El `gas_limit` se obtiene dinámicamente vía `eth_estimateGas` y se le
//! aplica un margen de seguridad del 20%. Esto es necesario en redes con
//! EIP-8037 (Glamsterdam), donde una transferencia a una cuenta nueva
//! requiere ~204,600 gas en lugar de los 21,000 históricos.

use crate::chains::ethereum::EthereumTx;
use crate::network::Network;
use crate::rpc::ethereum::EthereumRpc;
use crate::rpc::RpcClient;
use rand_core::{CryptoRng, RngCore};

use super::{SendParams, SendResult};

/// Margen de seguridad aplicado al gas estimado.
/// Recomendado 10-20% para cubrir cambios de estado entre la estimación
/// y la inclusión en bloque.
const GAS_BUFFER_PERCENT: u64 = 20;

pub fn send<R: RngCore + CryptoRng>(
    network: &Network,
    params: &SendParams,
    classical_key: &[u8; 32],
    rpc_endpoint: &str,
    _rng: &mut R,
) -> Result<SendResult, String> {
    let chain_id = network
        .evm_chain_id()
        .ok_or_else(|| format!("network {} has no EVM chain_id", network.name()))?;

    let to_addr = parse_eth_address(&params.to)?;
    let from_addr = crate::address::ethereum::address(classical_key)?;

    let rpc = EthereumRpc {
        endpoint: rpc_endpoint.to_string(),
    };

    // 1. Estimar gas dinámicamente con eth_estimateGas.
    //    En Sepolia post-Glamsterdam, esto devuelve ~204,600 para una
    //    transferencia a una cuenta nueva (vs 21,000 históricos).
    let estimated_gas = rpc
        .estimate_gas(&from_addr, &params.to, params.amount)
        .map_err(|e| format!("eth_estimateGas failed: {}", e))?;
    println!("   Estimated gas:   {} units", estimated_gas);

    // 2. Aplicar margen de seguridad (20%).
    let gas_limit = estimated_gas.saturating_mul(100 + GAS_BUFFER_PERCENT) / 100;
    println!(
        "   Gas limit:       {} units (+{}% buffer)",
        gas_limit, GAS_BUFFER_PERCENT
    );

    let nonce = rpc.get_nonce(&from_addr)?;

    let mut tx = EthereumTx::new(chain_id, Some(to_addr), params.amount);
    tx.nonce = nonce;
    tx.gas_limit = gas_limit;

    // 3. Calcular max_fee_per_gas y max_priority_fee_per_gas coherentes.
    //    EIP-1559 requiere priority <= max_fee.
    if params.fee > 0 {
        let max_fee_wei = params.fee / gas_limit as u128;
        if max_fee_wei > 0 && max_fee_wei <= u64::MAX as u128 {
            let max_fee = max_fee_wei as u64;
            let priority_fee = std::cmp::max(max_fee * 15 / 100, 1);
            tx.max_fee_per_gas = max_fee;
            tx.max_priority_fee_per_gas = priority_fee;
        }
    }

    let wire = tx.sign(classical_key)?;
    println!("   Using ETH EOA address: {}", from_addr);
    println!(
        "   Chain ID: {} | Nonce: {} | Gas limit: {} | Max fee: {} wei/gas | Priority: {} wei/gas",
        chain_id, nonce, tx.gas_limit, tx.max_fee_per_gas, tx.max_priority_fee_per_gas
    );

    let txid = rpc.broadcast(&wire)?;
    Ok(SendResult { txid, raw_tx: wire })
}

fn parse_eth_address(s: &str) -> Result<[u8; 20], String> {
    let trimmed = s.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_part.len() != 40 {
        return Err(format!(
            "invalid Ethereum address: expected 40 hex chars, got {}",
            hex_part.len()
        ));
    }
    let bytes = hex::decode(hex_part)
        .map_err(|e| format!("invalid Ethereum address hex: {}", e))?;
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    Ok(out)
}

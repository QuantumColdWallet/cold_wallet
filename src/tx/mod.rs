//! Multi-chain transaction dispatcher.
//!
//! - `dispatch_send` enruta un envío a la cadena correcta según la red.
//! - `SendParams` / `SendResult` / `KeyMaterial` son los tipos comunes.
//! - `BtqSource` se re-exporta desde `btq` para conveniencia.
//!
//! Compatibilidad con código histórico: los tipos `Chain`, `SignResult`,
//! `Transaction`, `sign_with_classical`, `sign_with_pq` se re-exportan
//! desde `crate::chains` (donde realmente viven). Antes se intentaba
//! re-exportar desde `tx::transaction`, un módulo que no existe en el
//! crate y que por tanto rompía la compilación (E0583).

pub mod bitcoin;
pub mod ethereum;
pub mod solana;
pub mod btq;

// Re-export chain primitives desde su ubicación real (`crate::chains`).
// Mismo conjunto de nombres que antes exponía `tx::*` para compatibilidad.
pub use crate::chains::{
    Chain, SignResult, Transaction,
    sign_with_classical, sign_with_pq,
};

use crate::dilithium::DilithiumKeyPair;
use crate::network::Network;
use rand_core::{CryptoRng, RngCore};

pub use btq::BtqSource;

/// Parámetros de una transacción de envío.
#[derive(Debug, Clone)]
pub struct SendParams {
    pub to: String,
    pub amount: u128,
    pub fee: u128,
}

impl SendParams {
    pub fn new(to: String, amount: u128, fee: u128) -> Self {
        Self { to, amount, fee }
    }
}

/// Resultado de un envío exitoso.
#[derive(Debug)]
pub struct SendResult {
    pub txid: String,
    pub raw_tx: Vec<u8>,
}

/// Material criptográfico del wallet (referencias para evitar clones).
pub struct KeyMaterial<'a> {
    pub classical: &'a [u8; 32],
    pub pq: &'a DilithiumKeyPair,
    pub master_seed: &'a [u8; 48],
}

/// Dispatcher: enruta el envío a la cadena correcta según la red.
pub fn dispatch_send<R: RngCore + CryptoRng>(
    network: &Network,
    params: &SendParams,
    material: &KeyMaterial,
    endpoint: &str,
    btq_source: BtqSource,
    rng: &mut R,
) -> Result<SendResult, String> {
    match network.chain() {
        Chain::Bitcoin if network.is_btq() => btq::send(
            network,
            params,
            material.master_seed,
            material.classical,
            endpoint,
            btq_source,
            rng,
        ),
        Chain::Bitcoin => bitcoin::send(network, params, material.classical, endpoint, rng),
        Chain::Ethereum => ethereum::send(network, params, material.classical, endpoint, rng),
        Chain::Solana => solana::send(network, params, material.classical, endpoint, rng),
        other => Err(format!("unsupported chain: {:?}", other)),
    }
}

//! Router G10: enruta cada transacción a FastPath, AggregateBatch o
//! AggregateAsync según la resistencia efectiva y la cadena.
//!
//! G10 no decide qué firma es válida: decide dónde y cuándo se paga el coste
//! de la verificación PQC. La resistencia efectiva R_ij de G10 actúa como
//! métrica de "distancia de verificación".

use serde::{Deserialize, Serialize};

use crate::laplacian::SpectralState;
use crate::topology::N_VERTICES;

/// Cadena destino.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Chain {
    Bitcoin,
    Ethereum,
    Solana,
}

impl Chain {
    pub const ALL: [Chain; 3] = [Chain::Bitcoin, Chain::Ethereum, Chain::Solana];

    pub const fn name(self) -> &'static str {
        match self {
            Chain::Bitcoin => "bitcoin",
            Chain::Ethereum => "ethereum",
            Chain::Solana => "solana",
        }
    }
}

/// Ruta PQC decidida por el router.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PqcRoute {
    FastPath,
    AggregateAsync,
    AggregateBatch,
}

impl PqcRoute {
    pub const fn name(self) -> &'static str {
        match self {
            PqcRoute::FastPath => "FastPath",
            PqcRoute::AggregateAsync => "AggregateAsync",
            PqcRoute::AggregateBatch => "AggregateBatch",
        }
    }
}

/// Transacción abstracta para el router (sin criptografía: solo rol y valor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tx {
    pub src: usize,
    pub dst: usize,
    pub value_sat: u64,
    pub payload_bytes: u32,
    pub program_id: Option<u32>,
}

impl Tx {
    pub fn new(src: usize, dst: usize, value_sat: u64) -> Self {
        Self {
            src: src.min(N_VERTICES - 1),
            dst: dst.min(N_VERTICES - 1),
            value_sat,
            payload_bytes: 0,
            program_id: None,
        }
    }
}

/// Umbrales de decisión por cadena (calibrados con pesos de media 1).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Thresholds {
    /// Solana: R_ij < r_sol → FastPath; en otro caso AggregateAsync.
    pub r_sol: f64,
    /// Bitcoin/Ethereum: R_ij > r_thresh → AggregateBatch; en otro caso FastPath.
    pub r_thresh: f64,
}

impl Default for Thresholds {
    fn default() -> Self {
        // R de las aristas con pesos uniformes va de 0,261 a 0,461. R_SOL =
        // 0,43 se calibró en Fase 4 para que el ratio Aggregate/FastPath en
        // Solana quede ≤ 0,8 (~40 % de tx en Lemur+ asíncrono).
        Self {
            r_sol: 0.43,
            r_thresh: 0.38,
        }
    }
}

/// Decisión de ruteo según el pseudo-código del plan (§4).
///
/// ```text
/// match chain {
///     Solana if r < R_SOL => FastPath,
///     Solana => AggregateAsync, // Lemur+ fuera del slot
///     Bitcoin | Ethereum if r > R_THRESH => AggregateBatch,
///     _ => FastPath,
/// }
/// ```
pub fn route(tx: &Tx, state: &SpectralState, chain: Chain, th: &Thresholds) -> PqcRoute {
    let r = state.effective_resistance[tx.src][tx.dst];
    match chain {
        Chain::Solana if r < th.r_sol => PqcRoute::FastPath,
        Chain::Solana => PqcRoute::AggregateAsync,
        Chain::Bitcoin | Chain::Ethereum if r > th.r_thresh => PqcRoute::AggregateBatch,
        Chain::Bitcoin | Chain::Ethereum => PqcRoute::FastPath,
    }
}

/// Clave de prioridad de scheduling: las transacciones FastPath (R baja) se
/// atienden antes; a igualdad de ruta, menor distancia de Fiedler primero.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScheduleKey {
    pub route: PqcRoute,
    pub resistance: f64,
    pub fiedler_distance: f64,
}

impl ScheduleKey {
    /// Menor clave = mayor prioridad.
    pub fn priority_rank(&self) -> (u8, f64, f64) {
        let class = match self.route {
            PqcRoute::FastPath => 0,
            PqcRoute::AggregateBatch => 1,
            PqcRoute::AggregateAsync => 2,
        };
        (class, self.resistance, self.fiedler_distance)
    }
}

/// Calcula la clave de scheduling de una transacción.
pub fn schedule_key(tx: &Tx, state: &SpectralState, chain: Chain, th: &Thresholds) -> ScheduleKey {
    ScheduleKey {
        route: route(tx, state, chain, th),
        resistance: state.effective_resistance[tx.src][tx.dst],
        fiedler_distance: state.fiedler_distance(tx.src, tx.dst),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::{EDGES, N_EDGES};

    fn edge_txs() -> Vec<(Tx, f64)> {
        let state = SpectralState::uniform();
        EDGES
            .iter()
            .map(|&(u, v)| (Tx::new(u, v, 10_000), state.resistance(u, v)))
            .collect()
    }

    #[test]
    fn solana_routes_by_resistance_threshold() {
        let state = SpectralState::uniform();
        let th = Thresholds::default();
        let txs = edge_txs();
        let fast = txs
            .iter()
            .filter(|(tx, _)| route(tx, &state, Chain::Solana, &th) == PqcRoute::FastPath)
            .count();
        let async_agg = txs.len() - fast;
        assert!(
            fast > 0 && async_agg > 0,
            "fast={} async={}",
            fast,
            async_agg
        );
        // La decisión coincide exactamente con el umbral en cada arista.
        for (tx, r) in &txs {
            let expected = if *r < th.r_sol {
                PqcRoute::FastPath
            } else {
                PqcRoute::AggregateAsync
            };
            assert_eq!(route(tx, &state, Chain::Solana, &th), expected);
        }
    }

    #[test]
    fn bitcoin_and_ethereum_batch_only_above_threshold() {
        let state = SpectralState::uniform();
        let th = Thresholds::default();
        for (tx, r) in edge_txs() {
            for chain in [Chain::Bitcoin, Chain::Ethereum] {
                let expected = if r > th.r_thresh {
                    PqcRoute::AggregateBatch
                } else {
                    PqcRoute::FastPath
                };
                assert_eq!(route(&tx, &state, chain, &th), expected);
            }
        }
        // Ninguna cadena BTC/ETH produce AggregateAsync.
        for (tx, _) in edge_txs() {
            for chain in [Chain::Bitcoin, Chain::Ethereum] {
                assert_ne!(route(&tx, &state, chain, &th), PqcRoute::AggregateAsync);
            }
        }
    }

    #[test]
    fn extreme_thresholds_collapse_route() {
        let state = SpectralState::uniform();
        let tx = Tx::new(0, 1, 1);
        let always_fast = Thresholds {
            r_sol: 10.0,
            r_thresh: 10.0,
        };
        assert_eq!(
            route(&tx, &state, Chain::Bitcoin, &always_fast),
            PqcRoute::FastPath
        );
        assert_eq!(
            route(&tx, &state, Chain::Ethereum, &always_fast),
            PqcRoute::FastPath
        );
        assert_eq!(
            route(&tx, &state, Chain::Solana, &always_fast),
            PqcRoute::FastPath
        );

        let never_fast = Thresholds {
            r_sol: 0.0,
            r_thresh: 0.0,
        };
        assert_eq!(
            route(&tx, &state, Chain::Bitcoin, &never_fast),
            PqcRoute::AggregateBatch
        );
        assert_eq!(
            route(&tx, &state, Chain::Ethereum, &never_fast),
            PqcRoute::AggregateBatch
        );
        assert_eq!(
            route(&tx, &state, Chain::Solana, &never_fast),
            PqcRoute::AggregateAsync
        );
    }

    #[test]
    fn schedule_key_orders_fastpath_before_aggregate() {
        let state = SpectralState::uniform();
        let th = Thresholds::default();
        let keys: Vec<ScheduleKey> = edge_txs()
            .iter()
            .map(|(tx, _)| schedule_key(tx, &state, Chain::Bitcoin, &th))
            .collect();
        let fast_min = keys
            .iter()
            .filter(|k| k.route == PqcRoute::FastPath)
            .map(ScheduleKey::priority_rank)
            .min_by(|a, b| a.partial_cmp(b).expect("sin NaN"))
            .expect("hay FastPath");
        let batch_max = keys
            .iter()
            .filter(|k| k.route == PqcRoute::AggregateBatch)
            .map(ScheduleKey::priority_rank)
            .min_by(|a, b| a.partial_cmp(b).expect("sin NaN"))
            .expect("hay AggregateBatch");
        assert!(fast_min < batch_max);
        let _ = N_EDGES;
    }
}

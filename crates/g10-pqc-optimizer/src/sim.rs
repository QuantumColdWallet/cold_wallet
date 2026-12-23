//! Simulador determinista de las tres configuraciones del plan (Fase 4):
//!   (a) sin G10: cola FIFO por cadena, sin agregación;
//!   (b) G10 solo scheduling: prioridad espectral, sin agregación;
//!   (c) G10 + agregación: scheduling espectral + ruta AggregateBatch con
//!       coste amortizado.
//!
//! Modelo: colas discretas por slot de cadena (BTC 600 s / 100 000 vB por
//! bloque; ETH 12 s / 30 M gas; SOL 0,4 s / 48 M CU), llegadas de Poisson con
//! utilización nominal 0,7 sobre el coste FastPath, pesos de G10 actualizados
//! a 0,1 Hz por el bucle de control. Todo es determinista a partir de la
//! semilla: no hay reloj real ni red.

use std::cmp::Ordering;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::control_loop::{ControlConfig, ControlLoop, DemandSignal};
use crate::laplacian::SpectralState;
use crate::metrics::{
    delta_pct, ledger_growth_bytes_per_year, reduction_pct, summarize, summarize_gaps,
    FalsifierRow, GapSummary, LatencySummary, BTC_AGG_REDUCTION_TARGET_PCT,
    COST_REDUCTION_TARGET_PCT, ETH_DISABLE_FACTOR, LAMBDA2_FLOOR, LATENCY_TOLERANCE_PCT,
    LEDGER_REDUCTION_TARGET_PCT, SOL_AGG_RATIO_LIMIT,
};
use crate::pqc::bitcoin::{self, BtcScheme};
use crate::pqc::ethereum::{self, EthParams};
use crate::pqc::solana::{self, AsyncAggregationCheck, SolSig};
use crate::pqc::LemurPlusParams;
use crate::router::{route, schedule_key, Chain, PqcRoute, Thresholds, Tx};
use crate::topology::{EDGES, N_EDGES, N_VERTICES};

/// Semilla por defecto ("g10PQC26").
pub const DEFAULT_SEED: u64 = 0x6731_3050_5143_3236;
/// Número de transacciones simuladas por defecto.
pub const DEFAULT_N_TXS: usize = 10_000;
/// Utilización nominal de cada cadena respecto a su capacidad por slot
/// (congestión de referencia; el informe incluye sensibilidad 0,70–0,98).
pub const DEFAULT_UTILIZATION: f64 = 0.90;
/// Reparto de transacciones BTC / ETH / SOL: 30 % / 40 % / 30 %.
pub const BTC_SHARE: usize = 30;
pub const ETH_SHARE: usize = 40;
/// Lote SNARK de referencia en Ethereum.
pub const DEFAULT_ETH_BATCH: u32 = 64;
/// Lote de agregación de UTXOs en Bitcoin.
pub const DEFAULT_BTC_BATCH: u32 = 8;
/// Periodo del bucle de control en la simulación (s).
pub const CONTROL_PERIOD_S: f64 = 10.0;
/// Escala de envejecimiento del scheduler (en slots): una tx Aggregate que
/// espera este número de slots alcanza la prioridad de una FastPath recién
/// llegada. Con prioridad estricta (sin envejecimiento) el falsador de p99 de
/// Ethereum falló (+108,8 % a ρ=0,70; +31,8 % con 4 slots a ρ=0,90). Con el
/// gas limit real de Sepolia (200 M gas/bloque, EIP-7935/Glamsterdam) el
/// envejecimiento debe ser ≤0,25 slot para que el delta de p99 quede dentro
/// del +10 %; con 0,25 el delta es +7,2 % y con 1 slot sería +23,2 %.
pub const SCHEDULER_AGING_SLOTS: f64 = 0.25;
/// Capacidad de Bitcoin: 10 % de ~1 M vB por bloque ≈ 100 000 vB.
pub const BTC_SLOT_SECS: f64 = 600.0;
pub const BTC_BLOCK_VBYTES_ALLOC: f64 = 100_000.0;
/// Capacidad de Ethereum: gas limit medido en Sepolia (dic. 2026, post-
/// Glamsterdam) = 200 M gas por bloque; el slot observado es de 12 s.
pub const ETH_SLOT_SECS: f64 = 12.0;
pub const ETH_BLOCK_GAS: f64 = 200_000_000.0;
/// Capacidad de Solana: 48 M CU por slot de 400 ms.
pub const SOL_SLOT_SECS: f64 = 0.4;
pub const SOL_BLOCK_CU: f64 = 48_000_000.0;

/// Configuración de la simulación.
#[derive(Debug, Clone, PartialEq)]
pub struct SimConfig {
    pub seed: u64,
    pub n_txs: usize,
    pub utilization: f64,
    pub alpha: f64,
    pub thresholds: Thresholds,
    pub btc_scheme: BtcScheme,
    pub btc_batch_size: u32,
    pub eth_batch_size: u32,
    pub sol_vectorized: bool,
    pub scheduler_aging_slots: f64,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            seed: DEFAULT_SEED,
            n_txs: DEFAULT_N_TXS,
            utilization: DEFAULT_UTILIZATION,
            alpha: crate::control_loop::PHI_INV,
            thresholds: Thresholds::default(),
            btc_scheme: BtcScheme::P521,
            btc_batch_size: DEFAULT_BTC_BATCH,
            eth_batch_size: DEFAULT_ETH_BATCH,
            sol_vectorized: false,
            scheduler_aging_slots: SCHEDULER_AGING_SLOTS,
        }
    }
}

/// Generador SplitMix64 (determinista, sin dependencias).
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniforme en [0, 1).
    pub fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / (1_u64 << 53) as f64
    }

    /// Exponencial de media `mean` (tiempo entre llegadas de Poisson).
    pub fn next_exp(&mut self, mean: f64) -> f64 {
        let u = 1.0 - self.next_f64();
        -u.max(f64::MIN_POSITIVE).ln() * mean
    }
}

/// Llegada de una transacción a una cadena.
#[derive(Debug, Clone, Copy)]
pub struct Arrival {
    pub time: f64,
    pub edge: usize,
    pub tx: Tx,
}

/// Configuración experimental de la simulación.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigKind {
    Baseline,
    G10Scheduling,
    G10Aggregation,
}

impl ConfigKind {
    pub const ALL: [ConfigKind; 3] = [
        ConfigKind::Baseline,
        ConfigKind::G10Scheduling,
        ConfigKind::G10Aggregation,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            ConfigKind::Baseline => "sin G10",
            ConfigKind::G10Scheduling => "G10 solo scheduling",
            ConfigKind::G10Aggregation => "G10 + agregación",
        }
    }
}

struct ChainModel {
    chain: Chain,
    unit: &'static str,
    slot_secs: f64,
    capacity_per_slot: f64,
    fastpath_cost: f64,
    aggregate_cost: f64,
}

/// Resultado de una configuración en una cadena.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainConfigResult {
    pub latency: LatencySummary,
    pub fastpath_txs: usize,
    pub aggregate_batch_txs: usize,
    pub aggregate_async_txs: usize,
    pub control_ticks: usize,
    #[serde(with = "crate::metrics::nan_f64")]
    pub spectral_gap_min: f64,
    #[serde(with = "crate::metrics::nan_f64")]
    pub spectral_gap_mean: f64,
    #[serde(with = "crate::metrics::nan_f64")]
    pub spectral_gap_max: f64,
    pub spectral_gap_below_floor: usize,
    pub horizon_s: f64,
    pub work_units_total: f64,
    pub work_units_per_tx: f64,
}

/// Resultado comparado por cadena.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainReport {
    pub chain: String,
    pub unit: String,
    pub baseline: ChainConfigResult,
    pub scheduling: ChainConfigResult,
    pub aggregation: ChainConfigResult,
    /// Variación porcentual de p99 de (b) frente a (a); negativa = mejora.
    pub scheduling_p99_delta_pct: f64,
    /// Variación porcentual de p99 de (c) frente a (a); negativa = mejora.
    pub aggregation_p99_delta_pct: f64,
    pub scheduling_p99_falsifier_pass: bool,
    pub aggregation_p99_falsifier_pass: bool,
    /// Ratio Aggregate/FastPath en la configuración (c).
    pub aggregate_to_fastpath_ratio: f64,
}

/// Fila de coste amortizado por firma/UTXO.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CostRow {
    pub chain: String,
    pub scheme: String,
    pub unit: String,
    pub fastpath_cost_per_sig: f64,
    pub aggregate_cost_per_sig: f64,
    pub reduction_pct: f64,
    pub target_pct: f64,
    pub passed: bool,
    pub note: String,
}

/// Fila de crecimiento del ledger (bytes por transacción/firma).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LedgerRow {
    pub chain: String,
    pub scheme: String,
    pub fastpath_bytes_per_tx: f64,
    pub aggregate_bytes_per_tx: f64,
    pub reduction_pct: f64,
    pub target_pct: f64,
    pub passed: bool,
    pub note: String,
}

/// Resumen del estado uniforme de G10 (pesos a 1).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct UniformInfo {
    pub lambda2: f64,
    pub mean_edge_resistance: f64,
    pub min_edge_resistance: f64,
    pub max_edge_resistance: f64,
    pub resistance_to_malkut: [f64; N_VERTICES],
}

/// Informe completo de la simulación (serializable a JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationReport {
    pub seed: u64,
    pub n_txs: usize,
    pub utilization: f64,
    pub alpha: f64,
    pub thresholds: Thresholds,
    pub uniform: UniformInfo,
    pub chains: Vec<ChainReport>,
    pub cost_rows: Vec<CostRow>,
    pub ledger_rows: Vec<LedgerRow>,
    pub falsifiers: Vec<FalsifierRow>,
    /// Traza de λ2 agregada de los ticks de control de todas las cadenas.
    pub simulation_gap: GapSummary,
    /// Traza de λ2 de 1 hora (360 ticks) con demanda Poisson(6) por arista.
    pub long_horizon_gap: GapSummary,
    pub lemur_plus: LemurPlusParams,
    pub sol_async: AsyncAggregationCheck,
}

struct Pending {
    arrival: f64,
    edge: usize,
    tx: Tx,
}

fn chain_model(chain: Chain, cfg: &SimConfig) -> ChainModel {
    match chain {
        Chain::Bitcoin => {
            let individual = bitcoin::estimate_migration_tx(1, 1, cfg.btc_scheme, 0);
            let batch =
                bitcoin::estimate_migration_tx(cfg.btc_batch_size.max(2), 1, cfg.btc_scheme, 0);
            ChainModel {
                chain,
                unit: "vB",
                slot_secs: BTC_SLOT_SECS,
                capacity_per_slot: BTC_BLOCK_VBYTES_ALLOC,
                fastpath_cost: individual.vsize as f64,
                aggregate_cost: batch.vsize as f64 / f64::from(cfg.btc_batch_size.max(2)),
            }
        }
        Chain::Ethereum => {
            let p = EthParams::falcon_nist();
            let batch = ethereum::snark_batch_cost(&p, cfg.eth_batch_size);
            ChainModel {
                chain,
                unit: "gas",
                slot_secs: ETH_SLOT_SECS,
                capacity_per_slot: ETH_BLOCK_GAS,
                fastpath_cost: p.fastpath_gas() as f64,
                aggregate_cost: batch.amortized_gas_per_sig,
            }
        }
        Chain::Solana => {
            let cu = SolSig::Falcon512.verify_cu(cfg.sol_vectorized) as f64;
            ChainModel {
                chain,
                unit: "CU",
                slot_secs: SOL_SLOT_SECS,
                capacity_per_slot: SOL_BLOCK_CU,
                fastpath_cost: cu,
                // Lemur+ asíncrono: fuera del camino crítico, el slot sigue
                // pagando la verificación individual.
                aggregate_cost: cu,
            }
        }
    }
}

fn make_arrivals(seed: u64, n: usize, lambda: f64) -> Vec<Arrival> {
    let mut rng = SplitMix64::new(seed);
    let mut time = 0.0_f64;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        time += rng.next_exp(1.0 / lambda);
        let edge = (rng.next_u64() % N_EDGES as u64) as usize;
        let (u, v) = EDGES[edge];
        let value = 10_000 + rng.next_u64() % 1_000_000;
        out.push(Arrival {
            time,
            edge,
            tx: Tx::new(u, v, value),
        });
    }
    out
}

fn tx_cost(model: &ChainModel, route: PqcRoute, kind: ConfigKind) -> f64 {
    match (kind, route) {
        (ConfigKind::G10Aggregation, PqcRoute::AggregateBatch) => model.aggregate_cost,
        _ => model.fastpath_cost,
    }
}

/// Prioridad del scheduler con envejecimiento: (clase - antigüedad/escala,
/// resistencia, distancia de Fiedler). Menor = se atiende antes.
fn scheduler_score(
    key: &crate::router::ScheduleKey,
    age_slots: f64,
    aging_slots: f64,
) -> (f64, f64, f64) {
    let (class, resistance, fiedler_distance) = key.priority_rank();
    (
        f64::from(class) - age_slots / aging_slots.max(f64::MIN_POSITIVE),
        resistance,
        fiedler_distance,
    )
}

fn simulate(
    model: &ChainModel,
    arrivals: &[Arrival],
    cfg: &SimConfig,
    kind: ConfigKind,
) -> ChainConfigResult {
    let control_cfg = ControlConfig {
        alpha: cfg.alpha,
        ..ControlConfig::default()
    };
    let mut ctrl = ControlLoop::new(control_cfg).expect("config de control válida");
    let base_instant = Instant::now();
    let period = control_cfg.period.as_secs_f64();
    let mut state: SpectralState = ctrl.state().clone();

    let mut pending: Vec<Pending> = Vec::new();
    let mut next_arrival = 0_usize;
    let mut next_ctrl = CONTROL_PERIOD_S;
    let mut slot: u64 = 0;
    let mut latencies: Vec<f64> = Vec::with_capacity(arrivals.len());
    let mut gaps: Vec<f64> = Vec::new();
    let mut ticks = 0_usize;
    let mut fastpath_txs = 0_usize;
    let mut aggregate_batch_txs = 0_usize;
    let mut aggregate_async_txs = 0_usize;
    let mut work_units_total = 0.0_f64;
    let mut horizon_s = 0.0_f64;

    loop {
        if next_arrival >= arrivals.len() && pending.is_empty() {
            break;
        }
        if pending.is_empty() && next_arrival < arrivals.len() {
            let target = arrivals[next_arrival].time;
            let jump = (target / model.slot_secs).floor() as u64;
            if jump > slot {
                slot = jump;
            }
        }
        let slot_end = (slot as f64 + 1.0) * model.slot_secs;
        horizon_s = slot_end;

        while next_arrival < arrivals.len() && arrivals[next_arrival].time < slot_end {
            let a = arrivals[next_arrival];
            pending.push(Pending {
                arrival: a.time,
                edge: a.edge,
                tx: a.tx,
            });
            next_arrival += 1;
        }

        // Ticks del plano de control (0,1 Hz) dentro del slot.
        while next_ctrl <= slot_end {
            let mut demand = [1.0_f64; N_EDGES];
            for p in &pending {
                demand[p.edge] += 1.0;
            }
            let signal = DemandSignal {
                edge_demand: demand,
                queue_depth: pending.len(),
                lambda2: ctrl.state().spectral_gap,
            };
            let now = base_instant + Duration::from_secs_f64(next_ctrl);
            if ctrl.poll(now, &signal).is_some() {
                ticks += 1;
                state = ctrl.state().clone();
                gaps.push(state.spectral_gap);
            }
            next_ctrl += period;
        }

        if !pending.is_empty() {
            match kind {
                ConfigKind::Baseline => pending.sort_by(|a, b| a.arrival.total_cmp(&b.arrival)),
                ConfigKind::G10Scheduling | ConfigKind::G10Aggregation => {
                    pending.sort_by(|a, b| {
                        let ka = schedule_key(&a.tx, &state, model.chain, &cfg.thresholds);
                        let kb = schedule_key(&b.tx, &state, model.chain, &cfg.thresholds);
                        let aging = cfg.scheduler_aging_slots;
                        let sa =
                            scheduler_score(&ka, (slot_end - a.arrival) / model.slot_secs, aging);
                        let sb =
                            scheduler_score(&kb, (slot_end - b.arrival) / model.slot_secs, aging);
                        sa.partial_cmp(&sb)
                            .unwrap_or(Ordering::Equal)
                            .then_with(|| a.arrival.total_cmp(&b.arrival))
                    })
                }
            }

            let mut used = 0.0_f64;
            let mut keep: Vec<Pending> = Vec::with_capacity(pending.len());
            for p in pending.drain(..) {
                let r = route(&p.tx, &state, model.chain, &cfg.thresholds);
                let cost = tx_cost(model, r, kind);
                if used + cost <= model.capacity_per_slot {
                    used += cost;
                    work_units_total += cost;
                    latencies.push(slot_end - p.arrival);
                    if kind == ConfigKind::G10Aggregation {
                        match r {
                            PqcRoute::FastPath => fastpath_txs += 1,
                            PqcRoute::AggregateBatch => aggregate_batch_txs += 1,
                            PqcRoute::AggregateAsync => aggregate_async_txs += 1,
                        }
                    }
                } else {
                    keep.push(p);
                }
            }
            pending = keep;
        }
        slot += 1;
    }

    let mut lat = latencies;
    let latency = summarize(&mut lat);
    let gap_summary = summarize_gaps(&gaps, LAMBDA2_FLOOR);
    let processed = fastpath_txs + aggregate_batch_txs + aggregate_async_txs;
    let work_units_per_tx = if processed > 0 {
        work_units_total / processed as f64
    } else {
        0.0
    };
    ChainConfigResult {
        latency,
        fastpath_txs,
        aggregate_batch_txs,
        aggregate_async_txs,
        control_ticks: ticks,
        spectral_gap_min: if gap_summary.samples == 0 {
            f64::NAN
        } else {
            gap_summary.min
        },
        spectral_gap_mean: gap_summary.mean,
        spectral_gap_max: if gap_summary.samples == 0 {
            f64::NAN
        } else {
            gap_summary.max
        },
        spectral_gap_below_floor: gap_summary.below_floor,
        horizon_s,
        work_units_total,
        work_units_per_tx,
    }
}

/// Traza de λ2 de 1 hora (360 ticks a 0,1 Hz) con demanda Poisson(6) por arista.
pub fn long_horizon_gap_check(seed: u64, ticks: usize, alpha: f64) -> GapSummary {
    let mut rng = SplitMix64::new(seed ^ 0x004c_4f4e_4748_4f52_u64);
    let control_cfg = ControlConfig {
        alpha,
        ..ControlConfig::default()
    };
    let mut ctrl = ControlLoop::new(control_cfg).expect("config de control válida");
    let base = Instant::now();
    let mut gaps = Vec::with_capacity(ticks);
    for i in 1..=ticks {
        let mut demand = [1.0_f64; N_EDGES];
        for d in demand.iter_mut() {
            // Poisson(6) por transformación de Knuth.
            let lambda = 6.0_f64;
            let limit = (-lambda).exp();
            let mut product = 1.0_f64;
            let mut k = 0_u64;
            loop {
                product *= rng.next_f64();
                if product <= limit {
                    break;
                }
                k += 1;
            }
            *d = 1.0 + k as f64;
        }
        let signal = DemandSignal {
            edge_demand: demand,
            queue_depth: 0,
            lambda2: ctrl.state().spectral_gap,
        };
        let now = base + Duration::from_secs_f64(i as f64 * CONTROL_PERIOD_S);
        let _ = ctrl.poll(now, &signal);
        gaps.push(ctrl.state().spectral_gap);
    }
    summarize_gaps(&gaps, LAMBDA2_FLOOR)
}

fn uniform_info() -> UniformInfo {
    let state = SpectralState::uniform();
    let mut sum = 0.0_f64;
    let mut min = f64::INFINITY;
    let mut max = f64::NEG_INFINITY;
    for &(u, v) in &EDGES {
        let r = state.resistance(u, v);
        sum += r;
        min = min.min(r);
        max = max.max(r);
    }
    UniformInfo {
        lambda2: state.spectral_gap,
        mean_edge_resistance: sum / N_EDGES as f64,
        min_edge_resistance: min,
        max_edge_resistance: max,
        resistance_to_malkut: state.resistance_to_malkut(),
    }
}

fn btc_ledger_bytes_per_utxo(n: u32, scheme: BtcScheme) -> (f64, f64) {
    let out = bitcoin::evaluate_utxo_aggregation(n, scheme);
    (
        out.vbytes_per_utxo_individual,
        out.vbytes_per_utxo_consolidated,
    )
}

fn build_cost_rows(cfg: &SimConfig) -> Vec<CostRow> {
    let mut rows = Vec::new();
    for scheme in BtcScheme::ALL {
        let out = bitcoin::evaluate_utxo_aggregation(cfg.btc_batch_size.max(2), scheme);
        rows.push(CostRow {
            chain: "bitcoin".to_string(),
            scheme: scheme.name().to_string(),
            unit: "vB/UTXO".to_string(),
            fastpath_cost_per_sig: out.vbytes_per_utxo_individual,
            aggregate_cost_per_sig: out.vbytes_per_utxo_consolidated,
            reduction_pct: out.savings_consolidated_pct,
            target_pct: BTC_AGG_REDUCTION_TARGET_PCT,
            passed: out.savings_consolidated_pct >= BTC_AGG_REDUCTION_TARGET_PCT,
            note: format!("lote de {} UTXOs consolidado a 1 salida P2MR", out.n_utxos),
        });
    }
    let p = EthParams::falcon_nist();
    let batch = ethereum::snark_batch_cost(&p, cfg.eth_batch_size);
    let fastpath = p.fastpath_gas() as f64;
    let reduction = reduction_pct(fastpath, batch.amortized_gas_per_sig);
    rows.push(CostRow {
        chain: "ethereum".to_string(),
        scheme: "Falcon-512 FastPath vs lote SNARK hash-based".to_string(),
        unit: "gas/firma".to_string(),
        fastpath_cost_per_sig: fastpath,
        aggregate_cost_per_sig: batch.amortized_gas_per_sig,
        reduction_pct: reduction,
        target_pct: COST_REDUCTION_TARGET_PCT,
        passed: reduction >= COST_REDUCTION_TARGET_PCT,
        note: format!(
            "lote N={} (break-even N={:?}, objetivo 20 % N={:?}, desactivar si N<={:?})",
            batch.batch_size,
            ethereum::break_even_batch_size(&p),
            ethereum::target_reduction_batch_size(&p),
            ethereum::disable_batch_size(&p).map(|n| n.saturating_sub(1))
        ),
    });
    let sol_cu = SolSig::Falcon512.verify_cu(cfg.sol_vectorized) as f64;
    rows.push(CostRow {
        chain: "solana".to_string(),
        scheme: "Falcon-512 FastPath vs Lemur+ asíncrono".to_string(),
        unit: "CU/firma".to_string(),
        fastpath_cost_per_sig: sol_cu,
        aggregate_cost_per_sig: sol_cu,
        reduction_pct: 0.0,
        target_pct: COST_REDUCTION_TARGET_PCT,
        passed: false,
        note: "AggregateAsync va fuera del slot: no reduce el CU de la ruta crítica".to_string(),
    });
    rows
}

fn build_ledger_rows(cfg: &SimConfig) -> Vec<LedgerRow> {
    let mut rows = Vec::new();
    for scheme in [BtcScheme::P521, BtcScheme::ShrincsStateless] {
        let (fast, agg) = btc_ledger_bytes_per_utxo(cfg.btc_batch_size.max(2), scheme);
        let reduction = reduction_pct(fast, agg);
        rows.push(LedgerRow {
            chain: "bitcoin".to_string(),
            scheme: scheme.name().to_string(),
            fastpath_bytes_per_tx: fast,
            aggregate_bytes_per_tx: agg,
            reduction_pct: reduction,
            target_pct: LEDGER_REDUCTION_TARGET_PCT,
            passed: reduction >= LEDGER_REDUCTION_TARGET_PCT,
            note: format!("vB por UTXO migrado; lote {}", cfg.btc_batch_size.max(2)),
        });
    }
    let xmss = EthParams::xmss_hash_based();
    let cmp = ethereum::ledger_comparison(&xmss, cfg.eth_batch_size);
    rows.push(LedgerRow {
        chain: "ethereum".to_string(),
        scheme: "XMSS-TS vs lote SNARK hash-based".to_string(),
        fastpath_bytes_per_tx: f64::from(cmp.fastpath_bytes_per_tx),
        aggregate_bytes_per_tx: cmp.snark_bytes_per_sig,
        reduction_pct: cmp.reduction_pct,
        target_pct: LEDGER_REDUCTION_TARGET_PCT,
        passed: cmp.reduction_pct >= LEDGER_REDUCTION_TARGET_PCT,
        note: format!(
            "bytes de calldata por firma; prueba de {} B / lote {}",
            EthParams::falcon_nist().proof_bytes,
            cfg.eth_batch_size
        ),
    });
    let falcon_tx = f64::from(SolSig::Falcon512.tx_bytes(0));
    rows.push(LedgerRow {
        chain: "solana".to_string(),
        scheme: "Falcon-512 vs Lemur+ asíncrono".to_string(),
        fastpath_bytes_per_tx: falcon_tx,
        aggregate_bytes_per_tx: falcon_tx,
        reduction_pct: 0.0,
        target_pct: LEDGER_REDUCTION_TARGET_PCT,
        passed: false,
        note: format!(
            "las tx individuales siguen en el ledger; Lemur+ ({} B) es estado final asíncrono",
            LemurPlusParams::default().aggregate_bytes
        ),
    });
    rows
}

/// Ejecuta la simulación completa de las tres configuraciones y evalúa la
/// matriz de falsadores.
pub fn run(cfg: &SimConfig) -> SimulationReport {
    let uniform = uniform_info();
    let mut chain_reports = Vec::new();
    let mut gap_samples = 0_usize;
    let mut gap_min = f64::INFINITY;
    let mut gap_max = f64::NEG_INFINITY;
    let mut gap_weighted_sum = 0.0_f64;
    let mut gap_below_floor = 0_usize;

    for (idx, chain) in Chain::ALL.iter().copied().enumerate() {
        let model = chain_model(chain, cfg);
        let n_chain = match chain {
            Chain::Bitcoin => cfg.n_txs * BTC_SHARE / 100,
            Chain::Ethereum => cfg.n_txs * ETH_SHARE / 100,
            Chain::Solana => cfg.n_txs - cfg.n_txs * BTC_SHARE / 100 - cfg.n_txs * ETH_SHARE / 100,
        };
        // λ para utilización nominal sobre el coste FastPath:
        // ρ = λ · T · cost / capacity  ⇒  λ = ρ · capacity / (T · cost).
        let lambda =
            cfg.utilization * model.capacity_per_slot / (model.slot_secs * model.fastpath_cost);
        let seed = cfg
            .seed
            .wrapping_add((idx as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let arrivals = make_arrivals(seed, n_chain, lambda);

        let baseline = simulate(&model, &arrivals, cfg, ConfigKind::Baseline);
        let scheduling = simulate(&model, &arrivals, cfg, ConfigKind::G10Scheduling);
        let aggregation = simulate(&model, &arrivals, cfg, ConfigKind::G10Aggregation);

        // Las trazas de λ2 son las mismas para (b) y (c) con la misma
        // semilla; agregamos las de la configuración de agregación.
        if aggregation.control_ticks > 0 {
            gap_samples += aggregation.control_ticks;
            gap_min = gap_min.min(aggregation.spectral_gap_min);
            gap_max = gap_max.max(aggregation.spectral_gap_max);
            gap_weighted_sum += aggregation.spectral_gap_mean * aggregation.control_ticks as f64;
            gap_below_floor += aggregation.spectral_gap_below_floor;
        }

        let sched_delta = delta_pct(baseline.latency.p99_s, scheduling.latency.p99_s);
        let agg_delta = delta_pct(baseline.latency.p99_s, aggregation.latency.p99_s);
        let aggregate_total = aggregation.aggregate_batch_txs + aggregation.aggregate_async_txs;
        let ratio = if aggregation.fastpath_txs > 0 {
            aggregate_total as f64 / aggregation.fastpath_txs as f64
        } else if aggregate_total == 0 {
            0.0
        } else {
            f64::INFINITY
        };
        chain_reports.push(ChainReport {
            chain: chain.name().to_string(),
            unit: model.unit.to_string(),
            baseline,
            scheduling,
            aggregation,
            scheduling_p99_delta_pct: sched_delta,
            aggregation_p99_delta_pct: agg_delta,
            scheduling_p99_falsifier_pass: sched_delta <= LATENCY_TOLERANCE_PCT,
            aggregation_p99_falsifier_pass: agg_delta <= LATENCY_TOLERANCE_PCT,
            aggregate_to_fastpath_ratio: ratio,
        });
    }

    let cost_rows = build_cost_rows(cfg);
    let ledger_rows = build_ledger_rows(cfg);
    let long_gap = long_horizon_gap_check(cfg.seed, 360, cfg.alpha);
    let simulation_gap = if gap_samples == 0 {
        GapSummary {
            samples: 0,
            min: f64::NAN,
            mean: f64::NAN,
            max: f64::NAN,
            below_floor: 0,
        }
    } else {
        GapSummary {
            samples: gap_samples,
            min: gap_min,
            mean: gap_weighted_sum / gap_samples as f64,
            max: gap_max,
            below_floor: gap_below_floor,
        }
    };

    let mut falsifiers: Vec<FalsifierRow> = Vec::new();
    for cr in &chain_reports {
        falsifiers.push(FalsifierRow {
            id: format!("p99_latencia_{}", cr.chain),
            chain: cr.chain.clone(),
            observable: "latencia p99 de inclusión (b vs a, c vs a)".to_string(),
            threshold: format!("≤ +{:.1} %", LATENCY_TOLERANCE_PCT),
            observed: format!(
                "scheduling {:+.1} %, agregación {:+.1} %",
                cr.scheduling_p99_delta_pct, cr.aggregation_p99_delta_pct
            ),
            passed: cr.scheduling_p99_falsifier_pass && cr.aggregation_p99_falsifier_pass,
        });
    }
    for row in &cost_rows {
        falsifiers.push(FalsifierRow {
            id: format!("coste_{}_{}", row.chain, row.scheme.replace(' ', "_")),
            chain: row.chain.clone(),
            observable: format!("coste amortizado ({})", row.unit),
            threshold: format!("reducción ≥ {:.0} %", row.target_pct),
            observed: format!("{:.1} %", row.reduction_pct),
            passed: row.passed,
        });
    }
    for row in &ledger_rows {
        falsifiers.push(FalsifierRow {
            id: format!("ledger_{}_{}", row.chain, row.scheme.replace(' ', "_")),
            chain: row.chain.clone(),
            observable: "crecimiento del ledger (bytes por tx/firma)".to_string(),
            threshold: format!("reducción ≥ {:.0} %", row.target_pct),
            observed: format!("{:.1} %", row.reduction_pct),
            passed: row.passed,
        });
    }
    let sol = chain_reports
        .iter()
        .find(|c| c.chain == "solana")
        .expect("solana presente");
    falsifiers.push(FalsifierRow {
        id: "ratio_agregacion_solana".to_string(),
        chain: "solana".to_string(),
        observable: "ratio Aggregate/FastPath".to_string(),
        threshold: format!("≤ {:.2}", SOL_AGG_RATIO_LIMIT),
        observed: format!("{:.3}", sol.aggregate_to_fastpath_ratio),
        passed: sol.aggregate_to_fastpath_ratio <= SOL_AGG_RATIO_LIMIT,
    });
    let min_gap = long_gap.min;
    falsifiers.push(FalsifierRow {
        id: "spectral_gap_lambda2".to_string(),
        chain: "g10".to_string(),
        observable: "λ2 mínimo en 1 hora (360 ticks) + simulación".to_string(),
        threshold: format!("≥ {LAMBDA2_FLOOR} sin ticks por debajo"),
        observed: format!(
            "min {:.3}, media {:.3}, {} muestras, {} bajo el suelo",
            long_gap.min, long_gap.mean, long_gap.samples, long_gap.below_floor
        ),
        passed: min_gap >= LAMBDA2_FLOOR && long_gap.below_floor == 0,
    });
    let p = EthParams::falcon_nist();
    let one = ethereum::snark_batch_cost(&p, 1);
    let target_n = cfg.eth_batch_size;
    let at_target = ethereum::snark_batch_cost(&p, target_n);
    falsifiers.push(FalsifierRow {
        id: "eth_regla_desactivacion".to_string(),
        chain: "ethereum".to_string(),
        observable: format!(
            "coste amortizado > {:.0}x FastPath ⇒ desactivar",
            ETH_DISABLE_FACTOR
        ),
        threshold: "N=1 desactivado; N=64 activo".to_string(),
        observed: format!(
            "N=1 ratio {:.2} (disable={}), N={} ratio {:.3}",
            one.ratio_vs_fastpath, one.falsifier_disable, target_n, at_target.ratio_vs_fastpath
        ),
        passed: one.falsifier_disable && !at_target.falsifier_disable,
    });

    let lemur_plus = LemurPlusParams::default();
    let sol_async = solana::check_async_aggregation(&lemur_plus);

    SimulationReport {
        seed: cfg.seed,
        n_txs: cfg.n_txs,
        utilization: cfg.utilization,
        alpha: cfg.alpha,
        thresholds: cfg.thresholds,
        uniform,
        chains: chain_reports,
        cost_rows,
        ledger_rows,
        falsifiers,
        simulation_gap,
        long_horizon_gap: long_gap,
        lemur_plus,
        sol_async,
    }
}

/// Proyección anual del ledger para una cadena a partir de bytes por
/// transacción (helpers para el informe).
pub fn yearly_growth(bytes_per_tx: f64, txs_per_year: f64) -> f64 {
    ledger_growth_bytes_per_year(bytes_per_tx, txs_per_year)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix_is_deterministic_and_uniform() {
        let mut a = SplitMix64::new(42);
        let mut b = SplitMix64::new(42);
        let mut sum = 0.0_f64;
        for _ in 0..10_000 {
            let va = a.next_f64();
            let vb = b.next_f64();
            assert_eq!(va, vb);
            assert!((0.0..1.0).contains(&va));
            sum += va;
            let ea = a.next_exp(2.0);
            let eb = b.next_exp(2.0);
            assert_eq!(ea, eb);
            assert!(ea > 0.0);
        }
        assert!((sum / 10_000.0 - 0.5).abs() < 0.02);
    }

    #[test]
    fn small_simulation_respects_fifo_and_slot_timing() {
        let cfg = SimConfig {
            n_txs: 100,
            utilization: 0.5,
            ..SimConfig::default()
        };
        let model = chain_model(Chain::Solana, &cfg);
        let arrivals = make_arrivals(7, 50, 100.0);
        let res = simulate(&model, &arrivals, &cfg, ConfigKind::Baseline);
        assert_eq!(res.latency.count, 50);
        // Cada tx espera al menos hasta el fin de su slot: latencia > 0.
        assert!(res.latency.p50_s > 0.0);
        assert!(res.latency.max_s >= res.latency.p99_s);
        assert_eq!(
            res.fastpath_txs + res.aggregate_batch_txs + res.aggregate_async_txs,
            0
        );
        assert!(res.work_units_total > 0.0);
    }

    #[test]
    fn full_report_is_consistent() {
        let cfg = SimConfig {
            n_txs: 2_000,
            ..SimConfig::default()
        };
        let report = run(&cfg);
        assert_eq!(report.chains.len(), 3);
        for cr in &report.chains {
            assert_eq!(cr.baseline.latency.count, cr.scheduling.latency.count);
            assert_eq!(cr.baseline.latency.count, cr.aggregation.latency.count);
            assert!(cr.baseline.latency.p99_s > 0.0);
            assert!(
                cr.scheduling_p99_delta_pct <= LATENCY_TOLERANCE_PCT,
                "{}",
                cr.chain
            );
        }
        assert!(report.uniform.lambda2 > LAMBDA2_FLOOR);
        assert!(report.long_horizon_gap.min > LAMBDA2_FLOOR);
        assert_eq!(report.long_horizon_gap.below_floor, 0);
        assert_eq!(report.long_horizon_gap.samples, 360);
        assert!(!report.falsifiers.is_empty());
        // El informe es serializable a JSON.
        let json = serde_json::to_string(&report).expect("serializa");
        assert!(json.contains("\"falsifiers\""));
        let round: SimulationReport = serde_json::from_str(&json).expect("deserializa");
        assert_eq!(round.seed, report.seed);
    }

    #[test]
    fn deterministic_across_runs() {
        let cfg = SimConfig {
            n_txs: 500,
            ..SimConfig::default()
        };
        let a = run(&cfg);
        let b = run(&cfg);
        assert_eq!(
            a.chains[0].baseline.latency.p99_s,
            b.chains[0].baseline.latency.p99_s
        );
        assert_eq!(
            a.chains[1].aggregation.latency.p99_s,
            b.chains[1].aggregation.latency.p99_s
        );
        assert_eq!(a.falsifiers.len(), b.falsifiers.len());
    }

    #[test]
    fn btc_shrincs_stateless_cost_row_fails_while_p521_passes() {
        let cfg = SimConfig::default();
        let rows = build_cost_rows(&cfg);
        let p521 = rows
            .iter()
            .find(|r| r.chain == "bitcoin" && r.scheme == "P-521")
            .expect("fila P-521");
        let shrincs = rows
            .iter()
            .find(|r| r.chain == "bitcoin" && r.scheme == "SHRINCS-stateless")
            .expect("fila SHRINCS");
        assert!(p521.passed);
        assert!(!shrincs.passed);
        let eth = rows
            .iter()
            .find(|r| r.chain == "ethereum")
            .expect("fila ETH");
        assert!(eth.passed);
        let sol = rows.iter().find(|r| r.chain == "solana").expect("fila SOL");
        assert!(!sol.passed);
    }

    #[test]
    fn ledger_rows_match_expectations() {
        let cfg = SimConfig::default();
        let rows = build_ledger_rows(&cfg);
        let eth = rows
            .iter()
            .find(|r| r.chain == "ethereum")
            .expect("fila ETH");
        assert!(eth.passed);
        assert!(eth.reduction_pct > 20.0);
        let sol = rows.iter().find(|r| r.chain == "solana").expect("fila SOL");
        assert!(!sol.passed);
        assert_eq!(sol.reduction_pct, 0.0);
    }

    #[test]
    fn yearly_growth_projection() {
        let growth = yearly_growth(1_550.0, 365.0 * 12.0 * 100.0);
        assert!(growth > 0.0);
    }
}

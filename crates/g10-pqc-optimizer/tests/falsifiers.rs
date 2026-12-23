//! Pruebas de integración de la API pública: topología → Laplaciano →
//! control → router → adaptadores → simulación → falsadores.

use g10_pqc_optimizer::control_loop::{ControlConfig, ControlLoop, PHI_INV};
use g10_pqc_optimizer::laplacian::SpectralState;
use g10_pqc_optimizer::pqc::bitcoin::{evaluate_utxo_aggregation, BtcScheme};
use g10_pqc_optimizer::pqc::ethereum::{snark_batch_cost, EthParams};
use g10_pqc_optimizer::pqc::solana::{aggregation_ratio, SolSig};
use g10_pqc_optimizer::router::{route, Chain, PqcRoute, Thresholds, Tx};
use g10_pqc_optimizer::sim::{self, SimConfig};
use g10_pqc_optimizer::topology::G10Topology;

#[test]
fn end_to_end_pipeline() {
    let topo = G10Topology::new();
    let report = topo.planarity_check().expect("G10 planar maximal");
    assert_eq!((report.vertices, report.edges, report.faces), (10, 24, 16));

    let state = SpectralState::uniform();
    assert!(state.spectral_gap > 0.1);
    assert_eq!(state.weights.len(), 24);
    assert_eq!(state.effective_resistance.len(), 10);

    let mut ctrl = ControlLoop::new(ControlConfig::default()).expect("config válida");
    let demand = [1.0_f64; 24];
    ctrl.set_target(&demand);
    let state = ctrl.step();
    assert_eq!(ctrl.iterations(), 1);
    assert!((ctrl.config().alpha - PHI_INV).abs() < 1e-15);
    assert!(state.spectral_gap > 0.1);

    let th = Thresholds::default();
    let tx = Tx::new(0, 1, 50_000);
    assert!(matches!(
        route(&tx, &state, Chain::Bitcoin, &th),
        PqcRoute::FastPath | PqcRoute::AggregateBatch
    ));
    assert!(matches!(
        route(&tx, &state, Chain::Solana, &th),
        PqcRoute::FastPath | PqcRoute::AggregateAsync
    ));

    let p521 = evaluate_utxo_aggregation(8, BtcScheme::P521);
    assert!(p521.falsifier_pass);
    let eth = snark_batch_cost(&EthParams::falcon_nist(), 64);
    assert!(eth.reduction_pct > 90.0);
    assert!(!eth.falsifier_disable);
    assert!(SolSig::Falcon512.verify_cu(true) < SolSig::Falcon512.verify_cu(false));
    assert!(aggregation_ratio(1, 2) < 0.8);
}

#[test]
fn simulation_report_exposes_all_falsifiers_and_roundtrips_json() {
    let cfg = SimConfig {
        n_txs: 3_000,
        ..SimConfig::default()
    };
    let report = sim::run(&cfg);
    let ids: Vec<&str> = report.falsifiers.iter().map(|f| f.id.as_str()).collect();
    for expected in [
        "p99_latencia_bitcoin",
        "p99_latencia_ethereum",
        "p99_latencia_solana",
        "ratio_agregacion_solana",
        "spectral_gap_lambda2",
        "eth_regla_desactivacion",
    ] {
        assert!(ids.contains(&expected), "falta falsador {expected}");
    }
    // Latencia: los tres falsadores de p99 pasan con el scheduler con aging.
    for chain in &report.chains {
        assert!(
            chain.scheduling_p99_falsifier_pass,
            "{} scheduling p99 {:+.2} %",
            chain.chain, chain.scheduling_p99_delta_pct
        );
        assert!(
            chain.aggregation_p99_falsifier_pass,
            "{} aggregation p99 {:+.2} %",
            chain.chain, chain.aggregation_p99_delta_pct
        );
    }
    // El ratio de Solana queda bajo 0,8 y λ2 nunca cae del suelo.
    assert!(report
        .falsifiers
        .iter()
        .all(|f| { f.id != "ratio_agregacion_solana" || f.passed }));
    assert!(report.long_horizon_gap.min > 0.1);
    assert_eq!(report.long_horizon_gap.below_floor, 0);

    let json = serde_json::to_string_pretty(&report).expect("serializa");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("JSON válido");
    assert_eq!(parsed["n_txs"], 3_000);
    assert!(parsed["falsifiers"]
        .as_array()
        .is_some_and(|a| !a.is_empty()));
    assert!(parsed["uniform"]["lambda2"]
        .as_f64()
        .is_some_and(|v| v > 1.0));
}

//! Adaptador Bitcoin: migración de UTXOs vulnerables a P2MR (BIP-360) con
//! agregación de entradas y scheduling espectral.
//!
//! Estado real (dic. 2026): BIP-360 sigue en draft; candidatos de firma P-521
//! y SHRINCS; activación estimada ~2027. El adaptador opera en simulación.
//!
//! Modelo de peso (reglas de consensus):
//!   weight = 4·bytes_no_witness + bytes_witness; vsize = ⌈weight/4⌉.
//! Salida P2MR: OP_2 OP_PUSHBYTES_32 <raíz> = 34 B de scriptPubKey, 43 B
//! serializada (valor 8 + longitud 1 + scriptPubKey 34), 172 WU.
//! Witness P2MR = `[count][push(sig)][push(leaf script)][push(control block)]`,
//! con control block de 1 + 32·m bytes (sin la clave interna de Taproot).
//! Calibración: el ejemplo OP_CHECKSIG de BIP-360 (firma Schnorr de 64 B,
//! hoja de 34 B, m = 0) debe dar 103 + 32·m bytes para m ≤ 7 y 105 + 32·m
//! para 8 ≤ m ≤ 128.

use serde::{Deserialize, Serialize};

/// scriptPubKey P2MR: OP_2 (1) + OP_PUSHBYTES_32 (1) + raíz (32).
pub const P2MR_SCRIPT_PUBKEY_BYTES: u32 = 34;
/// Salida P2MR serializada: valor (8) + longitud (1) + scriptPubKey (34).
pub const P2MR_OUTPUT_BYTES: u32 = 43;
/// Peso de una salida P2MR: 43·4 = 172 WU (igual que una salida P2TR).
pub const P2MR_OUTPUT_WEIGHT: u64 = 172;
/// Version (4) + marker/flag (2) + locktime (4). Los recuentos de entradas y
/// salidas se añaden con su CompactSize.
pub const TX_FIXED_OVERHEAD_BYTES: u32 = 10;
/// Outpoint (36) + sequence (4) por entrada, fuera del witness.
pub const INPUT_NON_WITNESS_BYTES: u32 = 40;
/// Profundidad máxima del árbol de scripts en P2MR (BIP-360).
pub const P2MR_MAX_DEPTH: u32 = 128;
/// Calibración BIP-360: firma Schnorr de 64 B + hoja OP_CHECKSIG de 34 B.
pub const BIP360_REGRESSION_SIG_BYTES: u32 = 64;
/// Hoja de la calibración BIP-360: OP_PUSHBYTES_32 <32 B> OP_CHECKSIG = 34 B.
pub const BIP360_REGRESSION_LEAF_BYTES: u32 = 34;

/// Esquema de firma candidato para P2MR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BtcScheme {
    /// ECDSA P-521 en hoja P2MR: firma DER máxima 139 B + 1 B de sighash.
    P521,
    /// SHRINCS con estado: 548–638 B; se usa el extremo conservador 638 B.
    ShrincsStateful,
    /// SHRINCS sin estado: 5 777 B. Clave pública/raíz de 32 B.
    ShrincsStateless,
}

impl BtcScheme {
    pub const ALL: [BtcScheme; 3] = [
        BtcScheme::P521,
        BtcScheme::ShrincsStateful,
        BtcScheme::ShrincsStateless,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            BtcScheme::P521 => "P-521",
            BtcScheme::ShrincsStateful => "SHRINCS-stateful",
            BtcScheme::ShrincsStateless => "SHRINCS-stateless",
        }
    }

    /// Bytes de la firma tal como se apilan en el witness (incluye sighash).
    pub const fn signature_bytes(self) -> u32 {
        match self {
            BtcScheme::P521 => 140,
            BtcScheme::ShrincsStateful => 638,
            BtcScheme::ShrincsStateless => 5_777,
        }
    }

    /// Script de hoja con la clave pública / raíz.
    pub const fn leaf_script_bytes(self) -> u32 {
        match self {
            // OP_PUSHBYTES_65 <clave comprimida P-521 de 65 B> OP_CHECKSIG
            BtcScheme::P521 => 1 + 65 + 1,
            // OP_PUSHBYTES_32 <raíz hash-based de 32 B> OP_CHECKSIG
            BtcScheme::ShrincsStateful | BtcScheme::ShrincsStateless => 1 + 32 + 1,
        }
    }
}

/// Longitud del CompactSize de Bitcoin para un entero.
pub const fn compact_size_len(n: u64) -> u32 {
    if n < 0xfd {
        1
    } else if n <= 0xffff {
        3
    } else if n <= 0xffff_ffff {
        5
    } else {
        9
    }
}

/// Bytes del witness de UNA entrada P2MR: push(firma) + push(hoja) +
/// push(control block de 1 + 32·profundidad). No incluye el prefijo `count`
/// del witness, que es único por transacción.
pub fn witness_input_item_bytes(sig_bytes: u32, leaf_bytes: u32, depth: u32) -> u64 {
    let control_len = 1 + 32 * depth as u64;
    let sig_item = u64::from(compact_size_len(sig_bytes as u64)) + u64::from(sig_bytes);
    let leaf_item = u64::from(compact_size_len(leaf_bytes as u64)) + u64::from(leaf_bytes);
    let control_item = u64::from(compact_size_len(control_len)) + control_len;
    sig_item + leaf_item + control_item
}

/// Peso y vsize estimados de una transacción de migración P2MR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationTx {
    pub inputs: u32,
    pub outputs: u32,
    pub scheme: BtcScheme,
    pub depth: u32,
    pub base_bytes: u64,
    pub witness_bytes: u64,
    pub weight: u64,
    pub vsize: u64,
}

/// Estima la transacción de migración con `inputs` entradas P2MR firmadas con
/// `scheme` y `outputs` salidas P2MR, a profundidad de árbol `depth`.
pub fn estimate_migration_tx(
    inputs: u32,
    outputs: u32,
    scheme: BtcScheme,
    depth: u32,
) -> MigrationTx {
    let depth = depth.min(P2MR_MAX_DEPTH);
    let base_bytes = u64::from(TX_FIXED_OVERHEAD_BYTES)
        + u64::from(compact_size_len(u64::from(inputs)))
        + u64::from(compact_size_len(u64::from(outputs)))
        + u64::from(inputs) * u64::from(INPUT_NON_WITNESS_BYTES)
        + u64::from(outputs) * u64::from(P2MR_OUTPUT_BYTES);
    let item =
        witness_input_item_bytes(scheme.signature_bytes(), scheme.leaf_script_bytes(), depth);
    let witness_bytes = u64::from(compact_size_len(u64::from(inputs))) + u64::from(inputs) * item;
    let weight = base_bytes * 4 + witness_bytes;
    MigrationTx {
        inputs,
        outputs,
        scheme,
        depth,
        base_bytes,
        witness_bytes,
        weight,
        vsize: weight.div_ceil(4),
    }
}

/// Witness del ejemplo firmado de BIP-360 (firma Schnorr de 64 B) a
/// profundidad `depth`: 103 + 32·m para m ≤ 7, 105 + 32·m para 8 ≤ m ≤ 128.
pub fn bip360_regression_witness(depth: u32) -> u64 {
    let depth = depth.min(P2MR_MAX_DEPTH);
    u64::from(compact_size_len(1))
        + witness_input_item_bytes(
            BIP360_REGRESSION_SIG_BYTES,
            BIP360_REGRESSION_LEAF_BYTES,
            depth,
        )
}

/// Resultado de evaluar la agregación de UTXOs frente a transacciones
/// individuales, con su falsador económico.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AggregationOutcome {
    pub scheme: BtcScheme,
    pub n_utxos: u32,
    pub individual_vbytes: u64,
    pub batched_consolidated_vbytes: u64,
    pub batched_multi_output_vbytes: u64,
    pub vbytes_per_utxo_individual: f64,
    pub vbytes_per_utxo_consolidated: f64,
    pub savings_consolidated_pct: f64,
    pub savings_multi_output_pct: f64,
    pub falsifier_target_pct: f64,
    /// true si la agregación reduce los vbytes por BTC migrado ≥ 30 %
    /// (caso consolidado: n entradas → 1 salida P2MR).
    pub falsifier_pass: bool,
}

/// Tamaño de lote de referencia para la agregación de UTXOs.
pub const DEFAULT_UTXO_BATCH: u32 = 8;

/// Compara `n_utxos` migraciones individuales (1-in/1-out cada una) contra una
/// única transacción de migración con `n_utxos` entradas (consolidada a 1
/// salida, o conservando `n_utxos` salidas).
pub fn evaluate_utxo_aggregation(n_utxos: u32, scheme: BtcScheme) -> AggregationOutcome {
    let n = n_utxos.max(2);
    let individual = estimate_migration_tx(1, 1, scheme, 0);
    let consolidated = estimate_migration_tx(n, 1, scheme, 0);
    let multi_output = estimate_migration_tx(n, n, scheme, 0);
    let individual_vbytes = individual.vsize * u64::from(n);
    let savings_consolidated_pct =
        100.0 * (1.0 - consolidated.vsize as f64 / individual_vbytes as f64);
    let savings_multi_output_pct =
        100.0 * (1.0 - multi_output.vsize as f64 / individual_vbytes as f64);
    AggregationOutcome {
        scheme,
        n_utxos: n,
        individual_vbytes,
        batched_consolidated_vbytes: consolidated.vsize,
        batched_multi_output_vbytes: multi_output.vsize,
        vbytes_per_utxo_individual: individual.vsize as f64,
        vbytes_per_utxo_consolidated: consolidated.vsize as f64 / f64::from(n),
        savings_consolidated_pct,
        savings_multi_output_pct,
        falsifier_target_pct: 30.0,
        falsifier_pass: savings_consolidated_pct >= 30.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip360_witness_formula_is_reproduced() {
        for depth in 0..=P2MR_MAX_DEPTH {
            let observed = bip360_regression_witness(depth);
            let expected = if depth <= 7 {
                103 + 32 * u64::from(depth)
            } else {
                105 + 32 * u64::from(depth)
            };
            assert_eq!(observed, expected, "depth {}", depth);
        }
        // Ejemplos publicados en BIP-360.
        assert_eq!(bip360_regression_witness(0), 103);
        assert_eq!(bip360_regression_witness(1), 135);
        assert_eq!(bip360_regression_witness(7), 327);
        assert_eq!(bip360_regression_witness(8), 361);
    }

    #[test]
    fn p2mr_output_is_172_weight_units() {
        assert_eq!(P2MR_OUTPUT_BYTES * 4, P2MR_OUTPUT_WEIGHT as u32);
        assert_eq!(P2MR_SCRIPT_PUBKEY_BYTES, 34);
    }

    #[test]
    fn migration_tx_shapes_and_weights() {
        // 1-in/2-out con Schnorr (calibración): base 138 B, witness 103 B.
        let tx = estimate_migration_tx(1, 2, BtcScheme::ShrincsStateless, 0);
        assert_eq!(tx.base_bytes, 10 + 1 + 1 + 40 + 2 * 43);
        assert_eq!(tx.witness_bytes, 1 + witness_input_item_bytes(5_777, 34, 0));
        assert_eq!(tx.weight, tx.base_bytes * 4 + tx.witness_bytes);
        assert_eq!(tx.vsize, tx.weight.div_ceil(4));
        // P-521: firma 140 B, hoja 67 B, control 1 B, cuenta 1 B.
        let p521 = estimate_migration_tx(1, 1, BtcScheme::P521, 0);
        assert_eq!(p521.witness_bytes, 1 + (1 + 140) + (1 + 67) + 2);
        assert_eq!(p521.base_bytes, 10 + 1 + 1 + 40 + 43);
        // Profundidad de árbol: cada nivel suma 32 B al witness.
        let deep = estimate_migration_tx(1, 1, BtcScheme::P521, 3);
        assert_eq!(deep.witness_bytes - p521.witness_bytes, 96);
    }

    #[test]
    fn p521_aggregation_passes_falsifier() {
        let out8 = evaluate_utxo_aggregation(DEFAULT_UTXO_BATCH, BtcScheme::P521);
        assert!(
            out8.falsifier_pass,
            "P-521 lote 8: {}%",
            out8.savings_consolidated_pct
        );
        assert!(out8.savings_consolidated_pct >= 30.0);
        assert!(out8.vbytes_per_utxo_consolidated < out8.vbytes_per_utxo_individual);
        // Lotes mayores amortizan más el overhead no-witness.
        let out64 = evaluate_utxo_aggregation(64, BtcScheme::P521);
        assert!(out64.savings_consolidated_pct > out8.savings_consolidated_pct);
        assert!(out64.savings_consolidated_pct >= 35.0);
    }

    #[test]
    fn shrincs_schemes_fail_falsifier_via_input_aggregation() {
        // El witness de SHRINCS domina el peso: la agregación de entradas
        // apenas amortiza el overhead no-witness. Solo P-521 supera el 30 %.
        for scheme in [BtcScheme::ShrincsStateful, BtcScheme::ShrincsStateless] {
            let out = evaluate_utxo_aggregation(64, scheme);
            assert!(
                !out.falsifier_pass,
                "{}: {}%",
                scheme.name(),
                out.savings_consolidated_pct
            );
            assert!(out.savings_consolidated_pct < 30.0);
            assert!(out.savings_consolidated_pct > 0.0);
            // Consolidar a 1 salida ahorra más que conservar n salidas.
            assert!(out.savings_consolidated_pct > out.savings_multi_output_pct);
        }
    }

    #[test]
    fn compact_size_boundaries() {
        assert_eq!(compact_size_len(0), 1);
        assert_eq!(compact_size_len(252), 1);
        assert_eq!(compact_size_len(253), 3);
        assert_eq!(compact_size_len(0xffff), 3);
        assert_eq!(compact_size_len(0x1_0000), 5);
        assert_eq!(compact_size_len(0x1_0000_0000), 9);
    }

    #[test]
    fn depth_is_clamped_to_bip360_max() {
        let a = estimate_migration_tx(1, 1, BtcScheme::ShrincsStateful, P2MR_MAX_DEPTH);
        let b = estimate_migration_tx(1, 1, BtcScheme::ShrincsStateful, 999);
        assert_eq!(a, b);
    }
}

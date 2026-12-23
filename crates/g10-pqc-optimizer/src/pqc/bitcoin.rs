//! Adaptador Bitcoin: migración de UTXOs vulnerables a P2MR (BIP-360) con
//! agregación de entradas y scheduling espectral.
//!
//! Estado real (dic. 2026): BIP-360 sigue en draft; candidatos de firma P-521
//! y SHRINCS; activación estimada ~2027. El adaptador opera en simulación.
//!
//! Modelo de peso (BIP-141): para transacciones SegWit,
//!   weight = 4·base_size + total_witness_bytes + 2 (marker/flag);
//!   vsize = ⌈weight/4⌉.
//! `base_size` excluye marker/flag y witness; el marker/flag (2 B) pesa 1 WU
//! por byte (no 4), detalle que corregimos tras medir una tx real en
//! testnet4 (peso 561 WU frente a 567 WU estimados con el modelo anterior).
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
/// Version (4) + locktime (4). Los recuentos de entradas/salidas y el
/// marker/flag SegWit se contabilizan aparte.
pub const TX_FIXED_OVERHEAD_BYTES: u32 = 8;
/// Marker/flag SegWit (0x00 0x01): 2 bytes que pesan 1 WU cada uno.
pub const SEGWIT_MARKER_FLAG_BYTES: u64 = 2;
/// Outpoint (36) + sequence (4) por entrada, fuera del witness.
pub const INPUT_NON_WITNESS_BYTES: u32 = 40;
/// Profundidad máxima del árbol de scripts en P2MR (BIP-360).
pub const P2MR_MAX_DEPTH: u32 = 128;
/// Calibración BIP-360: firma Schnorr de 64 B + hoja OP_CHECKSIG de 34 B.
pub const BIP360_REGRESSION_SIG_BYTES: u32 = 64;
/// Hoja de la calibración BIP-360: OP_PUSHBYTES_32 <32 B> OP_CHECKSIG = 34 B.
pub const BIP360_REGRESSION_LEAF_BYTES: u32 = 34;
/// Límite de peso por bloque (consenso): 4 000 000 WU.
pub const MAX_BLOCK_WEIGHT_WU: u64 = 4_000_000;
/// Equivalente en vbytes del límite por bloque: 1 000 000 vB.
pub const MAX_BLOCK_VSIZE_VB: u64 = 1_000_000;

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

/// Bytes base (sin witness) de una transacción con los scripts indicados:
/// `[version][marker/flag][count inputs][inputs][count outputs][outputs][locktime]`.
/// Cada entrada ocupa 36 B de outpoint + 4 B de sequence + su scriptSig
/// (vacío en SegWit nativo); cada salida 8 B de valor + su scriptPubKey.
pub fn base_tx_bytes(input_script_sig_lens: &[u32], output_script_lens: &[u32]) -> u64 {
    let mut total = u64::from(TX_FIXED_OVERHEAD_BYTES)
        + u64::from(compact_size_len(input_script_sig_lens.len() as u64))
        + u64::from(compact_size_len(output_script_lens.len() as u64));
    for &ss in input_script_sig_lens {
        total += u64::from(INPUT_NON_WITNESS_BYTES)
            + u64::from(compact_size_len(u64::from(ss)))
            + u64::from(ss);
    }
    for &spk in output_script_lens {
        total += 8 + u64::from(compact_size_len(u64::from(spk))) + u64::from(spk);
    }
    total
}

/// Peso de una transacción SegWit a partir de bytes base (sin marker/flag ni
/// witness) y bytes witness totales (incluidos sus CompactSize):
/// `weight = 4·base + witness + 2` (BIP-141). Para una tx sin witness el
/// marker/flag no existe; todos los spends P2MR son SegWit v2.
pub fn serialized_weight(base_bytes: u64, witness_bytes: u64) -> u64 {
    base_bytes * 4 + witness_bytes + SEGWIT_MARKER_FLAG_BYTES
}

/// vsize = ⌈weight / 4⌉.
pub fn vsize_from_weight(weight: u64) -> u64 {
    weight.div_ceil(4)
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
    let input_script_sigs = vec![0_u32; inputs as usize];
    // base_tx_bytes recibe longitudes de scriptPubKey (34 B en P2MR); los
    // 43 B de P2MR_OUTPUT_BYTES son la salida serializada (8 + 1 + 34).
    let outputs: Vec<u32> = vec![P2MR_SCRIPT_PUBKEY_BYTES; outputs as usize];
    let base_bytes = base_tx_bytes(&input_script_sigs, &outputs);
    let item =
        witness_input_item_bytes(scheme.signature_bytes(), scheme.leaf_script_bytes(), depth);
    let witness_bytes = u64::from(compact_size_len(u64::from(inputs))) + u64::from(inputs) * item;
    let weight = serialized_weight(base_bytes, witness_bytes);
    MigrationTx {
        inputs,
        outputs: outputs.len() as u32,
        scheme,
        depth,
        base_bytes,
        witness_bytes,
        weight,
        vsize: vsize_from_weight(weight),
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
    fn generic_base_tx_matches_model_and_block_limit() {
        assert_eq!(MAX_BLOCK_WEIGHT_WU, MAX_BLOCK_VSIZE_VB * 4);
        // 1-in/2-out P2MR: base = 8 + 1 + 1 + 41 + 2·43 = 137 B (cada entrada
        // 36+4+1 de scriptSig vacío; cada salida 8 valor + 1 len + 34 script).
        assert_eq!(base_tx_bytes(&[0], &[34, 34]), 137);
        // Witness 103 B + marker/flag 2 B: weight = 137·4 + 103 + 2 = 653.
        assert_eq!(serialized_weight(137, 103), 653);
        assert_eq!(vsize_from_weight(653), 164);
        // Tx real de testnet4 (1-in/2-out P2WPKH, scripts de 22 B): base 113,
        // witness 107, weight 561 WU, vsize 141 vB.
        assert_eq!(base_tx_bytes(&[0], &[22, 22]), 113);
        assert_eq!(serialized_weight(113, 107), 561);
        assert_eq!(vsize_from_weight(561), 141);
        // Un scriptSig no vacío se contabiliza con su CompactSize.
        assert_eq!(base_tx_bytes(&[2], &[]), 8 + 1 + 1 + 40 + 1 + 2);
    }

    #[test]
    fn p2mr_output_is_172_weight_units() {
        assert_eq!(P2MR_OUTPUT_BYTES * 4, P2MR_OUTPUT_WEIGHT as u32);
        assert_eq!(P2MR_SCRIPT_PUBKEY_BYTES, 34);
    }

    #[test]
    fn migration_tx_shapes_and_weights() {
        // 1-in/2-out P2MR: base 137 B, witness 1 + 5 817 B.
        let tx = estimate_migration_tx(1, 2, BtcScheme::ShrincsStateless, 0);
        assert_eq!(tx.base_bytes, 8 + 1 + 1 + 41 + 2 * 43);
        assert_eq!(tx.witness_bytes, 1 + witness_input_item_bytes(5_777, 34, 0));
        assert_eq!(
            tx.weight,
            serialized_weight(tx.base_bytes, tx.witness_bytes)
        );
        assert_eq!(tx.vsize, vsize_from_weight(tx.weight));
        // P-521: firma 140 B, hoja 67 B, control 1 B, cuenta 1 B.
        let p521 = estimate_migration_tx(1, 1, BtcScheme::P521, 0);
        assert_eq!(p521.witness_bytes, 1 + (1 + 140) + (1 + 67) + 2);
        assert_eq!(p521.base_bytes, 8 + 1 + 1 + 41 + 43);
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

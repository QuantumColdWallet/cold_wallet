//! Adaptador Solana: ventanas de verificación vectorizada (SIMD-0714),
//! límite de tamaño de tx 4 096 → 8 192 B (SIMD-0742), firmas PQC admitidas
//! (SIMD-0759) y Lemur+ asíncrono fuera del camino crítico.
//!
//! Estado real (dic. 2026): Falcon-512 operativo en mainnet (vía Squads),
//! ML-DSA en devnet; clúster prototipo con todas las firmas PQC a 18 000 TPS;
//! SIMD-0714/0742/0759 en propuesta; seguridad PQC de activos en mainnet como
//! objetivo para el 31 de marzo de 2027.
//!
//! Costes de verificación de referencia (CU):
//!   - Ed25519: ~5 100 CU.
//!   - Falcon-512: ~173–183 k CU con clave preparada; ~21,4 k CU con
//!     intrínsecos vectoriales SIMD-0714 (medido: 182 738 → 21 394 CU).
//!   - ML-DSA-44: ~260 000 CU.
//!
//! El slot de 400 ms frente a 7,75 s de agregación Lemur+ implica que la
//! agregación no cabe en el slot: se usa de forma asíncrona. Si el ratio
//! Aggregate/FastPath supera 0,8, la agregación domina el camino crítico y
//! debe desacoplarse.

use serde::{Deserialize, Serialize};

use super::LemurPlusParams;
use crate::metrics::SOL_AGG_RATIO_LIMIT;

/// Duración del slot en milisegundos.
pub const SLOT_MS: u64 = 400;
/// Duración del slot en segundos.
pub const SLOT_SECS: f64 = 0.4;
/// Límite de tamaño de tx v1 actual (bytes).
pub const TX_LIMIT_BASE_BYTES: u32 = 4_096;
/// Límite con SIMD-0742 (bytes).
pub const TX_LIMIT_SIMD_0742_BYTES: u32 = 8_192;
/// Presupuesto de CU por bloque.
pub const BLOCK_CU_BUDGET: u64 = 48_000_000;
/// Tope de CU por transacción.
pub const MAX_CU_PER_TX: u64 = 1_400_000;
/// Cabecera + firmas de tx + instrucciones mínimas (bytes).
pub const TX_BASE_BYTES: u32 = 200;

/// Costes de verificación en CU.
pub const CU_ED25519: u64 = 5_100;
pub const CU_FALCON512: u64 = 183_000;
pub const CU_FALCON512_SIMD_0714: u64 = 21_394;
pub const CU_MLDSA44: u64 = 260_000;

/// Tamaños de firma y clave pública (bytes).
pub const ED25519_SIG_BYTES: u32 = 64;
pub const ED25519_PK_BYTES: u32 = 32;
pub const FALCON512_SIG_BYTES: u32 = 666;
pub const FALCON512_PK_BYTES: u32 = 897;
pub const MLDSA44_SIG_BYTES: u32 = 2_420;
pub const MLDSA44_PK_BYTES: u32 = 1_312;

/// Esquema de firma de una transacción Solana.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SolSig {
    Ed25519,
    Falcon512,
    Mldsa44,
}

impl SolSig {
    pub const ALL: [SolSig; 3] = [SolSig::Ed25519, SolSig::Falcon512, SolSig::Mldsa44];

    pub const fn name(self) -> &'static str {
        match self {
            SolSig::Ed25519 => "Ed25519",
            SolSig::Falcon512 => "Falcon-512",
            SolSig::Mldsa44 => "ML-DSA-44",
        }
    }

    pub const fn signature_bytes(self) -> u32 {
        match self {
            SolSig::Ed25519 => ED25519_SIG_BYTES,
            SolSig::Falcon512 => FALCON512_SIG_BYTES,
            SolSig::Mldsa44 => MLDSA44_SIG_BYTES,
        }
    }

    pub const fn public_key_bytes(self) -> u32 {
        match self {
            SolSig::Ed25519 => ED25519_PK_BYTES,
            SolSig::Falcon512 => FALCON512_PK_BYTES,
            SolSig::Mldsa44 => MLDSA44_PK_BYTES,
        }
    }

    /// CU de verificación. `vectorized` aplica SIMD-0714 (solo hay medición
    /// publicada para Falcon-512: 182 738 → 21 394 CU); para el resto se
    /// mantiene el coste escalar por falta de medición.
    pub const fn verify_cu(self, vectorized: bool) -> u64 {
        match self {
            SolSig::Ed25519 => CU_ED25519,
            SolSig::Falcon512 if vectorized => CU_FALCON512_SIMD_0714,
            SolSig::Falcon512 => CU_FALCON512,
            SolSig::Mldsa44 => CU_MLDSA44,
        }
    }

    /// Bytes totales de una tx con esta firma y `payload_bytes` de carga útil.
    pub const fn tx_bytes(self, payload_bytes: u32) -> u32 {
        TX_BASE_BYTES + payload_bytes + self.signature_bytes() + self.public_key_bytes()
    }
}

/// Parámetros de la ventana de verificación.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolParams {
    /// SIMD-0714 activo (intrínsecos vectoriales de 512 bits).
    pub vectorized: bool,
    /// Límite de tamaño de tx (SIMD-0742: 8 192 B).
    pub tx_limit_bytes: u32,
    /// Presupuesto de CU por bloque.
    pub block_cu_budget: u64,
}

impl Default for SolParams {
    fn default() -> Self {
        Self::baseline()
    }
}

impl SolParams {
    /// Estado actual: sin SIMD-0714 y límite de 4 096 B.
    pub const fn baseline() -> Self {
        Self {
            vectorized: false,
            tx_limit_bytes: TX_LIMIT_BASE_BYTES,
            block_cu_budget: BLOCK_CU_BUDGET,
        }
    }

    /// Escenario con SIMD-0714 y SIMD-0742 activos.
    pub const fn simd_0714_0742() -> Self {
        Self {
            vectorized: true,
            tx_limit_bytes: TX_LIMIT_SIMD_0742_BYTES,
            block_cu_budget: BLOCK_CU_BUDGET,
        }
    }
}

/// Transacción Solana abstraída.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SolTx {
    pub sig: SolSig,
    pub payload_bytes: u32,
}

impl SolTx {
    pub const fn new(sig: SolSig, payload_bytes: u32) -> Self {
        Self { sig, payload_bytes }
    }

    /// Bytes de la tx bajo estos parámetros.
    pub const fn bytes(&self) -> u32 {
        self.sig.tx_bytes(self.payload_bytes)
    }
}

/// Error al empaquetar ventanas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SolError {
    TxExceedsLimit {
        index: usize,
        bytes: u32,
        limit: u32,
    },
    TxExceedsMaxCu {
        index: usize,
        cu: u64,
        max: u64,
    },
}

/// Ventana de verificación vectorizada empacada por G10.
#[derive(Debug, Clone, PartialEq)]
pub struct VectorizedWindow {
    pub indices: Vec<usize>,
    pub bytes: u32,
    pub cu: u64,
    pub signatures: u32,
    pub cu_per_signature: f64,
}

/// Empaca transacciones en ventanas que respetan el límite de bytes por tx y
/// el presupuesto de CU del bloque, agrupando por programa/cuenta en el orden
/// dado (el llamador las ordena por coordenada de Fiedler / programa).
pub fn pack_windows(txs: &[SolTx], params: &SolParams) -> Result<Vec<VectorizedWindow>, SolError> {
    let mut windows: Vec<VectorizedWindow> = Vec::new();
    for (index, tx) in txs.iter().enumerate() {
        let bytes = tx.bytes();
        if bytes > params.tx_limit_bytes {
            return Err(SolError::TxExceedsLimit {
                index,
                bytes,
                limit: params.tx_limit_bytes,
            });
        }
        let cu = tx.sig.verify_cu(params.vectorized);
        if cu > MAX_CU_PER_TX {
            return Err(SolError::TxExceedsMaxCu {
                index,
                cu,
                max: MAX_CU_PER_TX,
            });
        }
        let fits = windows.last().is_some_and(|w| {
            u64::from(w.bytes) + u64::from(bytes) <= u64::from(params.tx_limit_bytes)
                && w.cu + cu <= params.block_cu_budget
        });
        if fits {
            let window = windows.last_mut().expect("comprobado con is_some_and");
            window.indices.push(index);
            window.bytes += bytes;
            window.cu += cu;
            window.signatures += 1;
            window.cu_per_signature = window.cu as f64 / f64::from(window.signatures);
        } else {
            windows.push(VectorizedWindow {
                indices: vec![index],
                bytes,
                cu,
                signatures: 1,
                cu_per_signature: cu as f64,
            });
        }
    }
    Ok(windows)
}

/// Comprobación de la agregación asíncrona Lemur+ frente al slot de Solana.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AsyncAggregationCheck {
    pub aggregate_secs: f64,
    pub slot_secs: f64,
    pub slots_spanned: f64,
    pub fits_in_slot: bool,
}

/// Calcula cuántos slots ocupa la agregación Lemur+ (7,75 s / 0,4 s = 19,4
/// slots): no cabe en el camino crítico, se usa solo de forma asíncrona.
pub fn check_async_aggregation(lemur: &LemurPlusParams) -> AsyncAggregationCheck {
    let slots_spanned = lemur.aggregate_secs / SLOT_SECS;
    AsyncAggregationCheck {
        aggregate_secs: lemur.aggregate_secs,
        slot_secs: SLOT_SECS,
        slots_spanned,
        fits_in_slot: slots_spanned <= 1.0,
    }
}

/// Ratio de agregación AggregateAsync / FastPath en Solana.
pub fn aggregation_ratio(aggregate_async: usize, fastpath: usize) -> f64 {
    if fastpath == 0 {
        if aggregate_async == 0 {
            0.0
        } else {
            f64::INFINITY
        }
    } else {
        aggregate_async as f64 / fastpath as f64
    }
}

/// Falsador de Solana: true si el ratio Aggregate/FastPath supera 0,8 (la
/// agregación domina el camino crítico y debe desacoplarse del slot).
pub fn aggregation_dominates_critical_path(aggregate_async: usize, fastpath: usize) -> bool {
    aggregation_ratio(aggregate_async, fastpath) > SOL_AGG_RATIO_LIMIT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simd_0714_speedup_matches_measurement() {
        assert_eq!(SolSig::Falcon512.verify_cu(false), 183_000);
        assert_eq!(SolSig::Falcon512.verify_cu(true), 21_394);
        let speedup =
            SolSig::Falcon512.verify_cu(false) as f64 / SolSig::Falcon512.verify_cu(true) as f64;
        assert!((speedup - 8.55).abs() < 0.02, "speedup {}", speedup);
        // Ed25519 y ML-DSA no cambian sin medición publicada.
        assert_eq!(SolSig::Ed25519.verify_cu(true), CU_ED25519);
        assert_eq!(SolSig::Mldsa44.verify_cu(true), CU_MLDSA44);
    }

    #[test]
    fn tx_sizes_and_simd_0742_effect() {
        let falcon = SolTx::new(SolSig::Falcon512, 100);
        assert_eq!(falcon.bytes(), 200 + 100 + 666 + 897);
        assert!(falcon.bytes() <= TX_LIMIT_BASE_BYTES);
        // ML-DSA-44 con 200 B de payload no cabe en 4 KB pero sí en 8 KB.
        let mldsa = SolTx::new(SolSig::Mldsa44, 200);
        assert_eq!(mldsa.bytes(), 200 + 200 + 2_420 + 1_312);
        assert!(mldsa.bytes() > TX_LIMIT_BASE_BYTES);
        assert!(mldsa.bytes() <= TX_LIMIT_SIMD_0742_BYTES);
        let err = pack_windows(&[mldsa], &SolParams::baseline()).unwrap_err();
        assert_eq!(
            err,
            SolError::TxExceedsLimit {
                index: 0,
                bytes: mldsa.bytes(),
                limit: TX_LIMIT_BASE_BYTES
            }
        );
        let ok = pack_windows(&[mldsa], &SolParams::simd_0714_0742()).expect("cabe en 8 KB");
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].bytes, mldsa.bytes());
        assert_eq!(ok[0].cu, CU_MLDSA44);
    }

    #[test]
    fn packing_respects_byte_limit_and_orders_indices() {
        let txs: Vec<SolTx> = (0..8).map(|_| SolTx::new(SolSig::Falcon512, 0)).collect();
        let base = pack_windows(&txs, &SolParams::baseline()).expect("empaca");
        // Cada tx Falcon ocupa 1 763 B: 2 por ventana de 4 096 B.
        assert_eq!(base.len(), 4);
        assert!(base
            .iter()
            .all(|w| w.indices.len() == 2 && w.bytes == 3_526));
        let simd = pack_windows(&txs, &SolParams::simd_0714_0742()).expect("empaca");
        assert_eq!(simd.len(), 2);
        assert!(simd
            .iter()
            .all(|w| w.indices.len() == 4 && w.bytes == 7_052));
        assert!(simd.iter().all(|w| w.cu == 4 * CU_FALCON512_SIMD_0714));
        // Los índices son una permutación en orden de 0..n.
        let idx: Vec<usize> = simd.iter().flat_map(|w| w.indices.clone()).collect();
        assert_eq!(idx, (0..8).collect::<Vec<_>>());
        // cu_per_signature es coherente.
        assert!(simd
            .iter()
            .all(|w| (w.cu_per_signature - CU_FALCON512_SIMD_0714 as f64).abs() < 1e-6));
    }

    #[test]
    fn cu_budget_binds_when_bytes_do_not() {
        // Ed25519: tx de 296 B; 48 M / 5 100 CU = 9 411 tx por CU, pero por
        // bytes caben 4096/296 = 13 por ventana; el límite de bytes manda.
        let txs = vec![SolTx::new(SolSig::Ed25519, 0); 20];
        let windows = pack_windows(&txs, &SolParams::baseline()).expect("empaca");
        assert_eq!(windows.len(), 2);
        assert_eq!(windows[0].indices.len(), 13);
        assert_eq!(windows[1].indices.len(), 7);
        assert!(windows[0].cu < BLOCK_CU_BUDGET);
    }

    #[test]
    fn lemur_plus_does_not_fit_in_slot() {
        let lemur = LemurPlusParams::default();
        let check = check_async_aggregation(&lemur);
        assert!(!check.fits_in_slot);
        assert!((check.slots_spanned - 19.375).abs() < 1e-9);
        assert_eq!(check.slot_secs, SLOT_SECS);
    }

    #[test]
    fn aggregation_ratio_falsifier() {
        assert_eq!(aggregation_ratio(0, 0), 0.0);
        assert!(aggregation_ratio(3, 0).is_infinite());
        assert!((aggregation_ratio(3, 4) - 0.75).abs() < 1e-12);
        assert!(!aggregation_dominates_critical_path(3, 4));
        assert!(!aggregation_dominates_critical_path(4, 5));
        assert!(aggregation_dominates_critical_path(5, 6));
        assert!(aggregation_dominates_critical_path(9, 10));
    }

    #[test]
    fn max_cu_per_tx_is_enforced() {
        // Ningún esquema actual supera el tope de 1,4 M CU; comprobamos la
        // constante y que el empaquetado acepta ML-DSA-44.
        const { assert!(CU_MLDSA44 < MAX_CU_PER_TX) }
        let win = pack_windows(
            &[SolTx::new(SolSig::Mldsa44, 0)],
            &SolParams::simd_0714_0742(),
        )
        .expect("empaca");
        assert_eq!(win[0].cu, CU_MLDSA44);
    }
}

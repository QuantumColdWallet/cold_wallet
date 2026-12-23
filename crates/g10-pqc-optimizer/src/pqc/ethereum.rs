//! Adaptador Ethereum: lotes SNARK hash-based y adaptador Lemur+ para la capa
//! multifirma lattice.
//!
//! Estado real (dic. 2026): el plan de agregación SNARK hash-based está en
//! investigación; EIP-8288 apunta a integrar agregación de firmas y pruebas en
//! la mempool. G10 particiona la txpool espectralmente y decide la composición
//! del lote para mantener la prueba dentro del gas budget del bloque.
//!
//! Costes de referencia (medidos/publicados):
//!   - Falcon-512 (NIST-compliant) en EVM: ~3,9 M gas (rango 1,5–3,9 M);
//!     variante EVM-friendly (Keccak): ~1,55 M gas.
//!   - STARK/SNARK hash-based: ~5 M gas de verificación; con prueba de
//!     ~100 KB de calldata a 40 gas/B (suelo EIP-7623) añade ~4 M gas.
//!   - XMSS-TS (Drake et al.): firma de 3 116 B (hashing-opt) o 2 092 B
//!     (size-opt), pk 52 B.
//!   - Lemur+ (multifirma lattice): ~56 KB, 7,75 s agregación / 0,29 s
//!     verificación con 8 192 firmantes.

use serde::{Deserialize, Serialize};

use super::LemurPlusParams;
use crate::metrics::{COST_REDUCTION_TARGET_PCT, ETH_DISABLE_FACTOR};

/// Firma Falcon-512 (categoría 1) en formato comprimido.
pub const FALCON512_SIG_BYTES: u32 = 666;
/// Clave pública Falcon-512.
pub const FALCON512_PK_BYTES: u32 = 897;
/// Firma XMSS-TS hashing-opt (Drake et al.).
pub const XMSS_TS_SIG_BYTES: u32 = 3_116;
/// Clave pública XMSS-TS.
pub const XMSS_TS_PK_BYTES: u32 = 52;
/// Tamaño de la prueba hash-based (calldata).
pub const SNARK_PROOF_BYTES: u32 = 100_000;
/// Gas de verificación de la prueba (STARK/hash-based; sin pairing).
pub const SNARK_VERIFY_GAS: u64 = 5_000_000;
/// Overhead fijo del lote (gestión, eventos, contabilidad).
pub const BATCH_OVERHEAD_GAS: u64 = 500_000;
/// Verificación Falcon-512 NIST-compliant en EVM.
pub const FALCON_NIST_VERIFY_GAS: u64 = 3_900_000;
/// Verificación Falcon-512 EVM-friendly (Keccak, no interoperable).
pub const FALCON_EVM_FRIENDLY_VERIFY_GAS: u64 = 1_550_000;
/// Verificación XMSS en EVM (Kysil et al., Keccak).
pub const XMSS_EVM_VERIFY_GAS: u64 = 4_360_000;
/// Gas por byte de calldata con el suelo EIP-7976 (Glamsterdam): 64 gas/B
/// para bytes cero y no cero por igual (sustituye al 10/40 de EIP-7623).
pub const CALLDATA_GAS_PER_BYTE: u64 = 64;
/// Suelo anterior de EIP-7623 (no-cero) para comparativas.
pub const EIP7623_CALLDATA_GAS_PER_BYTE: u64 = 40;
/// Gas intrínseco medido en Sepolia post-Glamsterdam (EIP-8037/2780):
/// transferencia a cuenta existente sin valor (15 000), con valor (21 000),
/// a la propia cuenta (12 000) y a cuenta nueva con valor (~204 600).
pub const TRANSFER_GAS_EXISTING_NO_VALUE: u64 = 15_000;
pub const TRANSFER_GAS_EXISTING: u64 = 21_000;
pub const TRANSFER_GAS_SELF: u64 = 12_000;
pub const TRANSFER_GAS_NEW_ACCOUNT: u64 = 204_600;
/// Calldata base de una tx individual (cabecera + destino + datos mínimos).
pub const TX_BASE_CALLDATA_BYTES: u32 = 200;

/// Parámetros del adaptador Ethereum.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EthParams {
    /// Gas de verificar una firma individual en FastPath.
    pub fastpath_verify_gas: u64,
    /// Bytes de firma individual (para crecimiento del ledger).
    pub fastpath_sig_bytes: u32,
    /// Gas de verificar la prueba agregada.
    pub snark_verify_gas: u64,
    /// Bytes de calldata de la prueba.
    pub proof_bytes: u32,
    /// Gas por byte de calldata.
    pub calldata_gas_per_byte: u64,
    /// Overhead fijo del lote.
    pub batch_overhead_gas: u64,
    /// Tamaño máximo de lote.
    pub max_batch_size: u32,
}

impl EthParams {
    /// Falcon-512 NIST-compliant como FastPath y lote SNARK hash-based.
    pub fn falcon_nist() -> Self {
        Self {
            fastpath_verify_gas: FALCON_NIST_VERIFY_GAS,
            fastpath_sig_bytes: FALCON512_SIG_BYTES,
            snark_verify_gas: SNARK_VERIFY_GAS,
            proof_bytes: SNARK_PROOF_BYTES,
            calldata_gas_per_byte: CALLDATA_GAS_PER_BYTE,
            batch_overhead_gas: BATCH_OVERHEAD_GAS,
            max_batch_size: 4_096,
        }
    }

    /// Variante con el suelo EIP-7623 (40 gas/byte no-cero) para comparar con
    /// el estado previo a Glamsterdam.
    pub fn falcon_nist_eip7623() -> Self {
        Self {
            calldata_gas_per_byte: EIP7623_CALLDATA_GAS_PER_BYTE,
            ..Self::falcon_nist()
        }
    }

    /// Variante EVM-friendly de Falcon-512 (Keccak).
    pub fn falcon_evm_friendly() -> Self {
        Self {
            fastpath_verify_gas: FALCON_EVM_FRIENDLY_VERIFY_GAS,
            ..Self::falcon_nist()
        }
    }

    /// Ruta hash-based: XMSS-TS como firma hoja individual.
    pub fn xmss_hash_based() -> Self {
        Self {
            fastpath_verify_gas: XMSS_EVM_VERIFY_GAS,
            fastpath_sig_bytes: XMSS_TS_SIG_BYTES,
            ..Self::falcon_nist()
        }
    }

    /// Gas de una transacción FastPath (verificación + calldata de la firma).
    pub fn fastpath_gas(&self) -> u64 {
        self.fastpath_verify_gas + u64::from(self.fastpath_sig_bytes) * self.calldata_gas_per_byte
    }

    /// Gas total de verificar un lote SNARK de cualquier tamaño.
    pub fn batch_total_gas(&self) -> u64 {
        self.snark_verify_gas
            + u64::from(self.proof_bytes) * self.calldata_gas_per_byte
            + self.batch_overhead_gas
    }
}

/// Coste amortizado de un lote SNARK de `batch_size` firmas.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SnarkBatchCost {
    pub batch_size: u32,
    pub total_batch_gas: u64,
    pub amortized_gas_per_sig: f64,
    pub fastpath_gas_per_sig: u64,
    /// amortizado / FastPath (> 1 = más caro que FastPath).
    pub ratio_vs_fastpath: f64,
    /// Reducción porcentual frente a FastPath (negativa = sobrecoste).
    pub reduction_pct: f64,
    /// Falsador de Ethereum: amortizado > 2x FastPath ⇒ desactivar la ruta.
    pub falsifier_disable: bool,
}

/// Evalúa el coste amortizado de un lote SNARK de `batch_size` firmas.
pub fn snark_batch_cost(params: &EthParams, batch_size: u32) -> SnarkBatchCost {
    let n = batch_size.max(1);
    let total = params.batch_total_gas();
    let amortized = total as f64 / f64::from(n);
    let fastpath = params.fastpath_gas();
    let ratio = amortized / fastpath as f64;
    SnarkBatchCost {
        batch_size: n,
        total_batch_gas: total,
        amortized_gas_per_sig: amortized,
        fastpath_gas_per_sig: fastpath,
        ratio_vs_fastpath: ratio,
        reduction_pct: 100.0 * (1.0 - ratio),
        falsifier_disable: ratio > ETH_DISABLE_FACTOR,
    }
}

fn min_batch_size(params: &EthParams, factor: f64) -> Option<u32> {
    let total = params.batch_total_gas() as f64;
    let target = params.fastpath_gas() as f64 * factor;
    if total <= 0.0 || target <= 0.0 {
        return None;
    }
    let needed = (total / target).ceil() as u32;
    if (1..=params.max_batch_size).contains(&needed) {
        Some(needed.max(1))
    } else {
        None
    }
}

/// Tamaño mínimo de lote en el que el SNARK es más barato que FastPath.
pub fn break_even_batch_size(params: &EthParams) -> Option<u32> {
    min_batch_size(params, 1.0)
}

/// Tamaño mínimo de lote que ya no dispara el falsador (amortizado ≤ 2x
/// FastPath): por debajo, la ruta AggregateBatch se desactiva.
pub fn disable_batch_size(params: &EthParams) -> Option<u32> {
    min_batch_size(params, ETH_DISABLE_FACTOR)
}

/// Tamaño mínimo de lote que logra la reducción objetivo del 20 % frente a
/// FastPath (falsador de coste amortizado de la matriz BIQF).
pub fn target_reduction_batch_size(params: &EthParams) -> Option<u32> {
    min_batch_size(params, 1.0 - COST_REDUCTION_TARGET_PCT / 100.0)
}

/// Comparación de crecimiento del ledger entre firma individual hash-based y
/// lote SNARK (bytes de calldata por firma).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EthLedgerComparison {
    pub fastpath_bytes_per_tx: u32,
    pub snark_bytes_per_sig: f64,
    pub reduction_pct: f64,
    pub target_20_pass: bool,
}

/// Compara bytes por firma: FastPath (firma individual) frente a lote SNARK
/// con `batch_size` firmas (prueba de `proof_bytes` + overhead de tx).
pub fn ledger_comparison(params: &EthParams, batch_size: u32) -> EthLedgerComparison {
    let n = batch_size.max(1);
    let fastpath_bytes = params.fastpath_sig_bytes + TX_BASE_CALLDATA_BYTES;
    let snark_bytes =
        (f64::from(params.proof_bytes) + f64::from(TX_BASE_CALLDATA_BYTES)) / f64::from(n);
    let reduction = 100.0 * (1.0 - snark_bytes / f64::from(fastpath_bytes));
    EthLedgerComparison {
        fastpath_bytes_per_tx: fastpath_bytes,
        snark_bytes_per_sig: snark_bytes,
        reduction_pct: reduction,
        target_20_pass: reduction >= 20.0,
    }
}

/// ¿Lemur+ aplica a esta carga? Solo para multifirma lattice (varios
/// firmantes); un lote de transacciones de firmantes distintos no es una
/// multifirma y usa el circuito SNARK.
pub fn lemur_plus_applies(lemur: &LemurPlusParams, signers: u32) -> bool {
    lemur.applicable_to(signers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::reduction_pct;

    #[test]
    fn batch_gas_and_amortization() {
        let p = EthParams::falcon_nist();
        // EIP-7976: prueba 100 000 B × 64 + verificación 5 M + overhead 0,5 M.
        assert_eq!(p.batch_total_gas(), 11_900_000);
        assert_eq!(p.fastpath_gas(), 3_942_624);
        let small = snark_batch_cost(&p, 4);
        let large = snark_batch_cost(&p, 64);
        assert!(large.amortized_gas_per_sig < small.amortized_gas_per_sig);
        assert!((small.amortized_gas_per_sig - 2_975_000.0).abs() < 1e-6);
        let one = snark_batch_cost(&p, 1);
        assert!(one.falsifier_disable, "lote de 1 debe desactivarse");
        assert!(one.reduction_pct < 0.0);
        assert!(!snark_batch_cost(&p, 2).falsifier_disable);
        // El constructor EIP-7623 conserva el comportamiento anterior (40 gas/B).
        let old = EthParams::falcon_nist_eip7623();
        assert_eq!(old.batch_total_gas(), 9_500_000);
        assert_eq!(old.fastpath_gas(), 3_926_640);
        assert_eq!(
            old.fastpath_gas(),
            FALCON_NIST_VERIFY_GAS + u64::from(FALCON512_SIG_BYTES) * EIP7623_CALLDATA_GAS_PER_BYTE
        );
    }

    #[test]
    fn break_even_and_target_batch_sizes() {
        let p = EthParams::falcon_nist();
        assert_eq!(disable_batch_size(&p), Some(2));
        assert_eq!(break_even_batch_size(&p), Some(4));
        let target = target_reduction_batch_size(&p).expect("alcanzable");
        assert_eq!(target, 4);
        let cost = snark_batch_cost(&p, target);
        assert!(cost.reduction_pct >= COST_REDUCTION_TARGET_PCT);
        let prev = snark_batch_cost(&p, target - 1);
        assert!(prev.reduction_pct < COST_REDUCTION_TARGET_PCT);
        // Con Falcon EVM-friendly (más barato) el lote necesita más firmas.
        let evm = EthParams::falcon_evm_friendly();
        assert!(break_even_batch_size(&evm).expect("alcanzable") > 4);
        // Lote de 64: reducción drástica.
        let big = snark_batch_cost(&p, 64);
        assert!(reduction_pct(p.fastpath_gas() as f64, big.amortized_gas_per_sig) > 90.0);
        // Comparativa EIP-7623: mismo lote con suelo antiguo (40 gas/B).
        let old = EthParams::falcon_nist_eip7623();
        assert_eq!(break_even_batch_size(&old), Some(3));
        assert_eq!(target_reduction_batch_size(&old), Some(4));
    }

    #[test]
    fn xmss_ledger_reduction_meets_target() {
        let p = EthParams::xmss_hash_based();
        assert_eq!(p.fastpath_sig_bytes, XMSS_TS_SIG_BYTES);
        let cmp = ledger_comparison(&p, 64);
        assert_eq!(cmp.fastpath_bytes_per_tx, 3_316);
        assert!(cmp.target_20_pass, "reducción {}%", cmp.reduction_pct);
        assert!(cmp.reduction_pct > 50.0);
        // Lote de 1 no ahorra.
        let one = ledger_comparison(&p, 1);
        assert!(!one.target_20_pass);
        assert!(one.reduction_pct < 0.0);
    }

    #[test]
    fn lemur_plus_only_for_multisig() {
        let lemur = LemurPlusParams::default();
        assert!(!lemur_plus_applies(&lemur, 1));
        assert!(lemur_plus_applies(&lemur, 64));
        assert!(lemur_plus_applies(&lemur, 8_192));
        assert!(!lemur_plus_applies(&lemur, lemur.max_signers + 1));
    }
}

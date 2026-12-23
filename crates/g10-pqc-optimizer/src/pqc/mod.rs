//! Adaptadores PQC por cadena: Bitcoin (P2MR/SHRINCS/P-521), Ethereum
//! (lotes SNARK hash-based, Lemur+) y Solana (ventanas vectorizadas,
//! SIMD-0714/0742/0759, Lemur+ asíncrono).
//!
//! Todos los adaptadores son estimadores paramétricos en modo simulación:
//! modelan pesos, gas y CU a partir de mediciones publicadas, no firman ni
//! envían transacciones.

pub mod bitcoin;
pub mod ethereum;
pub mod solana;

use serde::{Deserialize, Serialize};

/// Parámetros medidos de Lemur+ (IACR ePrint 2026/2054).
///
/// La medición publicada es: ~56 KB de firma agregada incluso para 10^6
/// firmantes, 7,75 s de agregación y 0,29 s de verificación con 2^13 = 8192
/// firmantes. El plan cita "213 firmantes" para la verificación; se usa el
/// valor de la medición (8192) y se deja constancia de la diferencia.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LemurPlusParams {
    pub aggregate_bytes: u32,
    pub aggregate_secs: f64,
    pub verify_secs: f64,
    pub measured_signers: u32,
    pub max_signers: u32,
}

impl Default for LemurPlusParams {
    fn default() -> Self {
        Self {
            aggregate_bytes: 56 * 1024,
            aggregate_secs: 7.75,
            verify_secs: 0.29,
            measured_signers: 8_192,
            max_signers: 1_000_000,
        }
    }
}

impl LemurPlusParams {
    /// Lemur+ es multifirma lattice: aplica a partir de 2 firmantes y hasta
    /// 10^6. Una transacción de firmante único no es un caso de uso de Lemur+.
    pub fn applicable_to(&self, signers: u32) -> bool {
        (2..=self.max_signers).contains(&signers)
    }

    /// Bytes agregados por firmante (referencia: 10^6 firmantes).
    pub fn bytes_per_signer(&self, signers: u32) -> f64 {
        let n = signers.max(1) as f64;
        f64::from(self.aggregate_bytes) / n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lemur_plus_defaults_match_paper() {
        let p = LemurPlusParams::default();
        assert_eq!(p.aggregate_bytes, 57_344);
        assert_eq!(p.measured_signers, 8_192);
        assert_eq!(p.max_signers, 1_000_000);
        assert!(p.applicable_to(2));
        assert!(!p.applicable_to(1));
        assert!(p.applicable_to(1_000_000));
        assert!(!p.applicable_to(1_000_001));
        assert!((p.bytes_per_signer(1_000_000) - 0.057_344).abs() < 1e-12);
    }
}

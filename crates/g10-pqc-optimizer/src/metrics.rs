//! Observables y falsadores: latencias (p50/p99), brecha espectral y
//! crecimiento del ledger.

use serde::{Deserialize, Serialize};

/// Tolerancia de latencia p99 del falsador: si p99 con G10 > p99 sin G10 en
/// más de un 10 %, el scheduling espectral no aporta en esa cadena.
pub const LATENCY_TOLERANCE_PCT: f64 = 10.0;
/// Reducción mínima de coste amortizado frente a FastPath para justificar la
/// ruta Aggregate (falsador de la matriz BIQF).
pub const COST_REDUCTION_TARGET_PCT: f64 = 20.0;
/// Reducción mínima de vbytes por BTC migrado con agregación de UTXOs
/// (falsador específico de Bitcoin, §3.1).
pub const BTC_AGG_REDUCTION_TARGET_PCT: f64 = 30.0;
/// Si en Solana el ratio Aggregate/FastPath supera 0,8, la agregación domina
/// el camino crítico.
pub const SOL_AGG_RATIO_LIMIT: f64 = 0.8;
/// Si el coste amortizado supera 2x el FastPath, la ruta AggregateBatch se
/// desactiva temporalmente para ese tamaño de lote (Ethereum).
pub const ETH_DISABLE_FACTOR: f64 = 2.0;
/// Reducción mínima del crecimiento del ledger para hablar de ahorro
/// estructural.
pub const LEDGER_REDUCTION_TARGET_PCT: f64 = 20.0;
/// Suelo de la brecha espectral λ2.
pub const LAMBDA2_FLOOR: f64 = 0.1;

/// (De)serialización de `f64` que admite NaN como `null` en JSON.
pub mod nan_f64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &f64, serializer: S) -> Result<S::Ok, S::Error> {
        if value.is_nan() {
            serializer.serialize_none()
        } else {
            serializer.serialize_f64(*value)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<f64, D::Error> {
        let opt = Option::<f64>::deserialize(deserializer)?;
        Ok(opt.unwrap_or(f64::NAN))
    }
}

/// Resumen de latencias (en segundos).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LatencySummary {
    pub count: usize,
    #[serde(with = "nan_f64")]
    pub mean_s: f64,
    #[serde(with = "nan_f64")]
    pub p50_s: f64,
    #[serde(with = "nan_f64")]
    pub p95_s: f64,
    #[serde(with = "nan_f64")]
    pub p99_s: f64,
    #[serde(with = "nan_f64")]
    pub max_s: f64,
}

/// Percentil por rango más cercano sobre datos ya ordenados.
fn percentile_sorted(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let rank = (q * sorted.len() as f64).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

/// Calcula el resumen de latencias. Ordena `samples` in situ.
pub fn summarize(samples: &mut [f64]) -> LatencySummary {
    if samples.is_empty() {
        return LatencySummary {
            count: 0,
            mean_s: f64::NAN,
            p50_s: f64::NAN,
            p95_s: f64::NAN,
            p99_s: f64::NAN,
            max_s: f64::NAN,
        };
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    let mean = samples.iter().sum::<f64>() / samples.len() as f64;
    LatencySummary {
        count: samples.len(),
        mean_s: mean,
        p50_s: percentile_sorted(samples, 0.50),
        p95_s: percentile_sorted(samples, 0.95),
        p99_s: percentile_sorted(samples, 0.99),
        max_s: samples[samples.len() - 1],
    }
}

/// Variación porcentual de `optimized` respecto a `baseline`
/// (negativo = mejora, es decir, menos latencia).
pub fn delta_pct(baseline: f64, optimized: f64) -> f64 {
    if baseline.abs() <= f64::EPSILON {
        return 0.0;
    }
    100.0 * (optimized - baseline) / baseline
}

/// Reducción porcentual de `baseline` a `optimized` (positivo = ahorro).
pub fn reduction_pct(baseline: f64, optimized: f64) -> f64 {
    -delta_pct(baseline, optimized)
}

/// Resumen de la trayectoria de la brecha espectral λ2.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GapSummary {
    pub samples: usize,
    #[serde(with = "nan_f64")]
    pub min: f64,
    #[serde(with = "nan_f64")]
    pub mean: f64,
    #[serde(with = "nan_f64")]
    pub max: f64,
    pub below_floor: usize,
}

/// Resume una traza de λ2 frente al suelo `floor`.
pub fn summarize_gaps(gaps: &[f64], floor: f64) -> GapSummary {
    if gaps.is_empty() {
        return GapSummary {
            samples: 0,
            min: f64::NAN,
            mean: f64::NAN,
            max: f64::NAN,
            below_floor: 0,
        };
    }
    let min = gaps.iter().copied().fold(f64::INFINITY, f64::min);
    let max = gaps.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let mean = gaps.iter().sum::<f64>() / gaps.len() as f64;
    let below_floor = gaps.iter().filter(|&&g| g < floor).count();
    GapSummary {
        samples: gaps.len(),
        min,
        mean,
        max,
        below_floor,
    }
}

/// Crecimiento anual del ledger en bytes: bytes por transacción × txs/año.
pub fn ledger_growth_bytes_per_year(bytes_per_tx: f64, txs_per_year: f64) -> f64 {
    bytes_per_tx * txs_per_year
}

/// Fila de la matriz de falsadores (para el informe).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FalsifierRow {
    pub id: String,
    pub chain: String,
    pub observable: String,
    pub threshold: String,
    pub observed: String,
    pub passed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_follow_nearest_rank() {
        let mut data: Vec<f64> = (1..=100).map(|v| v as f64).collect();
        let summary = summarize(&mut data);
        assert_eq!(summary.count, 100);
        assert_eq!(summary.p50_s, 50.0);
        assert_eq!(summary.p95_s, 95.0);
        assert_eq!(summary.p99_s, 99.0);
        assert_eq!(summary.max_s, 100.0);
        assert!((summary.mean_s - 50.5).abs() < 1e-12);
    }

    #[test]
    fn percentiles_handle_small_and_empty_sets() {
        let mut one = vec![7.5_f64];
        let summary = summarize(&mut one);
        assert_eq!(summary.p50_s, 7.5);
        assert_eq!(summary.p99_s, 7.5);
        let summary = summarize(&mut []);
        assert_eq!(summary.count, 0);
        assert!(summary.p99_s.is_nan());
    }

    #[test]
    fn delta_and_reduction_signs() {
        assert_eq!(delta_pct(100.0, 90.0), -10.0);
        assert_eq!(reduction_pct(100.0, 80.0), 20.0);
        assert_eq!(delta_pct(0.0, 5.0), 0.0);
    }

    #[test]
    fn gap_summary_counts_floor_crossings() {
        let gaps = [1.8, 1.5, 0.4, 0.05, 2.0];
        let summary = summarize_gaps(&gaps, LAMBDA2_FLOOR);
        assert_eq!(summary.samples, 5);
        assert!((summary.min - 0.05).abs() < 1e-15);
        assert!((summary.max - 2.0).abs() < 1e-15);
        assert_eq!(summary.below_floor, 1);
        let empty = summarize_gaps(&[], LAMBDA2_FLOOR);
        assert_eq!(empty.samples, 0);
    }

    #[test]
    fn ledger_growth_is_linear() {
        let growth = ledger_growth_bytes_per_year(1_600.0, 365.0 * 100.0);
        assert!((growth - 58_400_000.0).abs() < 1e-6);
    }
}

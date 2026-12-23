//! Laplaciano ponderado de G10, vector de Fiedler, brecha espectral y
//! resistencia efectiva.
//!
//! El Laplaciano L(w) = D(w) - A(w) se construye con los 24 pesos de las
//! aristas. De su descomposición espectral:
//!   - λ2 (brecha espectral / conectividad algebraica) mide la coherencia del
//!     plano de control: si λ2 < 0.1 de forma persistente, G10 está fragmentado.
//!   - El vector propio de λ2 (Fiedler) da la coordenada espectral de cada
//!     vértice usada para priorizar y agrupar.
//!   - La resistencia efectiva R_ij = sum_{k>=2} (u_ki - u_kj)^2 / λ_k es la
//!     métrica de coste de inclusión: R_ij alto => AggregateBatch; bajo =>
//!     FastPath.

use nalgebra::{DMatrix, SymmetricEigen};

use crate::topology::{EDGES, MALKUT, N_EDGES, N_VERTICES};

const LAMBDA_ZERO_EPS: f64 = 1e-9;

/// Estado espectral completo de G10 para un vector de 24 pesos.
#[derive(Debug, Clone, PartialEq)]
pub struct SpectralState {
    pub weights: [f64; N_EDGES],
    /// Autovalores ordenados de menor a mayor; `eigenvalues[0] ≈ 0`.
    pub eigenvalues: [f64; N_VERTICES],
    /// Vector propio de Fiedler (autovector de `eigenvalues[1]`).
    pub fiedler: [f64; N_VERTICES],
    /// λ2 = `eigenvalues[1] - eigenvalues[0]`.
    pub spectral_gap: f64,
    /// R_ij = (e_i - e_j)^T L^+ (e_i - e_j).
    pub effective_resistance: [[f64; N_VERTICES]; N_VERTICES],
    /// max(fiedler) - min(fiedler).
    pub fiedler_span: f64,
}

/// Laplaciano ponderado 10x10 de G10.
pub fn laplacian_matrix(weights: &[f64; N_EDGES]) -> [[f64; N_VERTICES]; N_VERTICES] {
    let mut lap = [[0.0_f64; N_VERTICES]; N_VERTICES];
    for (&w, &(u, v)) in weights.iter().zip(EDGES.iter()) {
        lap[u][u] += w;
        lap[v][v] += w;
        lap[u][v] -= w;
        lap[v][u] -= w;
    }
    lap
}

impl SpectralState {
    /// Analiza el Laplaciano para el vector de pesos dado.
    pub fn analyze(weights: &[f64; N_EDGES]) -> Self {
        let lap = laplacian_matrix(weights);
        let mat = DMatrix::from_fn(N_VERTICES, N_VERTICES, |i, j| lap[i][j]);
        let eig = SymmetricEigen::new(mat);

        let mut pairs: Vec<(f64, Vec<f64>)> = (0..N_VERTICES)
            .map(|k| {
                let value = eig.eigenvalues[k];
                let vector: Vec<f64> = (0..N_VERTICES).map(|i| eig.eigenvectors[(i, k)]).collect();
                (value, vector)
            })
            .collect();
        pairs.sort_by(|a, b| a.0.total_cmp(&b.0));

        let mut eigenvalues = [0.0_f64; N_VERTICES];
        for (slot, (value, _)) in eigenvalues.iter_mut().zip(pairs.iter()) {
            *slot = *value;
        }
        let mut fiedler = [0.0_f64; N_VERTICES];
        fiedler.copy_from_slice(&pairs[1].1);

        // R_ij = sum_{k>=1} (u_ki - u_kj)^2 / lambda_k  (k=0 es lambda ~ 0).
        let mut effective_resistance = [[0.0_f64; N_VERTICES]; N_VERTICES];
        for (lambda, vector) in pairs.iter().skip(1) {
            if *lambda <= LAMBDA_ZERO_EPS {
                continue;
            }
            for (i, &ui) in vector.iter().enumerate() {
                for (j, &uj) in vector.iter().enumerate() {
                    let d = ui - uj;
                    effective_resistance[i][j] += d * d / *lambda;
                }
            }
        }
        // Limpieza numérica: diagonal exactamente 0 y nada negativo.
        for (i, row) in effective_resistance.iter_mut().enumerate() {
            row[i] = 0.0;
            for value in row.iter_mut() {
                if *value < 0.0 && *value > -1e-12 {
                    *value = 0.0;
                }
            }
        }

        let fiedler_max = fiedler.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let fiedler_min = fiedler.iter().copied().fold(f64::INFINITY, f64::min);
        let spectral_gap = eigenvalues[1] - eigenvalues[0];

        Self {
            weights: *weights,
            eigenvalues,
            fiedler,
            spectral_gap,
            effective_resistance,
            fiedler_span: fiedler_max - fiedler_min,
        }
    }

    /// Estado con los 24 pesos a 1 (referencia uniforme).
    pub fn uniform() -> Self {
        Self::analyze(&[1.0_f64; N_EDGES])
    }

    /// Vector de Fiedler reescalado a max |coord| = 1 (embedding de control).
    pub fn normalized_fiedler(&self) -> [f64; N_VERTICES] {
        let scale = self.fiedler.iter().map(|v| v.abs()).fold(0.0_f64, f64::max);
        if scale <= f64::EPSILON {
            return self.fiedler;
        }
        let mut out = self.fiedler;
        for value in out.iter_mut() {
            *value /= scale;
        }
        out
    }

    /// Resistencia efectiva entre dos vértices.
    pub fn resistance(&self, i: usize, j: usize) -> f64 {
        self.effective_resistance[i][j]
    }

    /// Resistencia efectiva de cada vértice frente a Malkut (salida).
    pub fn resistance_to_malkut(&self) -> [f64; N_VERTICES] {
        let mut out = [0.0_f64; N_VERTICES];
        for (slot, value) in out.iter_mut().enumerate() {
            *value = self.effective_resistance[slot][MALKUT];
        }
        out
    }

    /// Coordenada de Fiedler de cada vértice.
    pub fn fiedler_coord(&self, vertex: usize) -> f64 {
        self.fiedler[vertex]
    }

    /// Distancia de Fiedler entre dos vértices.
    pub fn fiedler_distance(&self, i: usize, j: usize) -> f64 {
        (self.fiedler[i] - self.fiedler[j]).abs()
    }

    /// Índice de Kirchhoff Kf = sum_{i<j} R_ij (identidad de control en tests).
    pub fn kirchhoff_index(&self) -> f64 {
        let mut sum = 0.0_f64;
        for (i, row) in self.effective_resistance.iter().enumerate() {
            for &value in row.iter().skip(i + 1) {
                sum += value;
            }
        }
        sum
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNIFORM_LAMBDA2: f64 = 1.873_710_461_145_922_3;

    #[test]
    fn uniform_graph_matches_reference_spectrum() {
        let state = SpectralState::uniform();
        assert!(
            state.eigenvalues[0].abs() < 1e-9,
            "λ1 = {}",
            state.eigenvalues[0]
        );
        assert!(
            (state.spectral_gap - UNIFORM_LAMBDA2).abs() < 1e-6,
            "λ2 = {}",
            state.spectral_gap
        );
        assert!(
            state.spectral_gap > 0.1,
            "λ2 debe superar el suelo del falsador"
        );
        // Los autovalores son no decrecientes.
        for window in state.eigenvalues.windows(2) {
            assert!(window[0] <= window[1] + 1e-9);
        }
    }

    #[test]
    fn effective_resistance_is_symmetric_and_kirchhoff_holds() {
        let state = SpectralState::uniform();
        for i in 0..N_VERTICES {
            assert!(state.effective_resistance[i][i].abs() < 1e-12);
            for j in 0..N_VERTICES {
                assert!(
                    (state.effective_resistance[i][j] - state.effective_resistance[j][i]).abs()
                        < 1e-12
                );
                assert!(state.effective_resistance[i][j] >= 0.0);
            }
        }
        // Kf = n * sum_{k>=2} 1/λ_k.
        let inv_sum: f64 = state.eigenvalues.iter().skip(1).map(|l| 1.0 / l).sum();
        let expected = N_VERTICES as f64 * inv_sum;
        assert!(
            (state.kirchhoff_index() - expected).abs() / expected < 1e-9,
            "Kf={} esperado={}",
            state.kirchhoff_index(),
            expected
        );
        // Los vértices periféricos (grado 3) están más lejos de Malkut que los hub.
        let r_malkut = state.resistance_to_malkut();
        assert!(
            r_malkut[0] < r_malkut[7],
            "R(0,Malkut)={} R(7,Malkut)={}",
            r_malkut[0],
            r_malkut[7]
        );
    }

    #[test]
    fn scaling_all_weights_scales_spectrum_and_inverse_resistance() {
        let base = SpectralState::uniform();
        let scaled = SpectralState::analyze(&[2.5_f64; N_EDGES]);
        assert!((scaled.spectral_gap - 2.5 * base.spectral_gap).abs() < 1e-8);
        for i in 1..N_VERTICES {
            for j in 1..N_VERTICES {
                let expected = base.effective_resistance[i][j] / 2.5;
                assert!((scaled.effective_resistance[i][j] - expected).abs() < 1e-8);
            }
        }
    }

    #[test]
    fn weakening_a_cut_lowers_spectral_gap() {
        let mut weights = [1.0_f64; N_EDGES];
        // Aristas incidentes a Malkut: índice 6 (0,9), 17 (2,9), 19 (3,9).
        for idx in [6_usize, 17, 19] {
            weights[idx] = 0.05;
        }
        let weak = SpectralState::analyze(&weights);
        let base = SpectralState::uniform();
        assert!(
            weak.spectral_gap < base.spectral_gap,
            "λ2 débil={} base={}",
            weak.spectral_gap,
            base.spectral_gap
        );
        // Y la resistencia hacia Malkut sube.
        assert!(weak.resistance_to_malkut()[0] > base.resistance_to_malkut()[0]);
    }

    #[test]
    fn fiedler_helpers_are_consistent() {
        let state = SpectralState::uniform();
        let norm = state.normalized_fiedler();
        let max_abs = norm.iter().map(|v| v.abs()).fold(0.0_f64, f64::max);
        assert!((max_abs - 1.0).abs() < 1e-12);
        assert!((state.fiedler_distance(0, 1) - state.fiedler_distance(1, 0)).abs() < 1e-15);
        assert!(state.fiedler_span > 0.0);
        let _ = state.fiedler_coord(0);
    }
}

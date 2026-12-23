//! Benchmark tetraédrico (Fase 4): ML-DSA-87 con y sin embedding del grupo
//! tetraédrico `T ≅ A4` (orden 12) en `Z^4`, como en TKE (TetraKlein).
//!
//! Qué se implementa de verdad y qué es modelo:
//! - **Real**: el grupo `T` como 12 matrices monomiales 3×3 con determinante +1
//!   que preservan el tetraedro de vértices `(1,1,1)`, `(1,-1,-1)`,
//!   `(-1,1,-1)`, `(-1,-1,1)`; su embedding `φ: T → GL(4,Z)` fijando la cuarta
//!   coordenada; la derivación de semillas con y sin `φ(T)`; la generación de
//!   claves ML-DSA-87, firma y verificación con el crate original
//!   (`DilithiumKeyPair`, FIPS 204 ML-DSA-87: pk 2 592 B, firma 4 627 B) y sus
//!   tiempos medidos con `std::time::Instant`.
//! - **Modelo paramétrico**: la ronda de agregación Lemur+ (tamaño ~56 KB,
//!   7,75 s de agregación, 0,29 s de verificación a 2^13 firmantes) se toma de
//!   IACR ePrint 2026/2054; no se reimplementa su criptografía.
//!
//! Falsador (plan §F4): la versión con `T` debe reducir el tamaño agregado en
//! al menos un 10 % **y** reducir el tiempo de agregación; si no, `T` no
//! aporta a la capa de agregación y se relega a identidad geométrica.

use std::time::Instant;

use quantum_wallet::dilithium::{verify_detached, DilithiumKeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::lemur::{self, LemurRound};
use crate::pqc::LemurPlusParams;

/// Matriz 4×4 con entradas en `Z` empaquetadas en `i8` (suficiente: ±1,0).
pub type Mat4 = [[i8; 4]; 4];
/// Matriz 3×3 con entradas en `Z`.
pub type Mat3 = [[i8; 3]; 3];

/// Vértices del tetraedro regular en `Z^3` (producto de coordenadas +1).
pub const TETRA_VERTICES: [[i8; 3]; 4] = [[1, 1, 1], [1, -1, -1], [-1, 1, -1], [-1, -1, 1]];

/// Reducción mínima exigida al embedding `T` para no ser falsado.
pub const TETRA_MIN_REDUCTION_PCT: f64 = 10.0;
/// Dominio de derivación de semillas estándar.
pub const BENCH_DOMAIN_STD: &str = "G10-TETRA-BENCH-v1|std";
/// Dominio de derivación de semillas con embedding tetraédrico.
pub const BENCH_DOMAIN_TETRA: &str = "G10-TETRA-BENCH-v1|tetra";
/// Tamaños FIPS 204 de ML-DSA-87.
pub const ML_DSA_87_PK_BYTES: usize = 2_592;
/// Tamaño de firma ML-DSA-87.
pub const ML_DSA_87_SIG_BYTES: usize = 4_627;

/// Variante de claves del benchmark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyVariant {
    Standard,
    Tetrahedral,
}

impl KeyVariant {
    pub const ALL: [KeyVariant; 2] = [KeyVariant::Standard, KeyVariant::Tetrahedral];

    pub const fn name(self) -> &'static str {
        match self {
            KeyVariant::Standard => "standard",
            KeyVariant::Tetrahedral => "tetrahedral",
        }
    }
}

/// Permutaciones pares de 3 elementos (subgrupo A3): identidad y dos 3-ciclos.
const EVEN_PERMS: [[usize; 3]; 3] = [[0, 1, 2], [1, 2, 0], [2, 0, 1]];
/// Patrones de signo con producto +1 (número par de -1): 4 patrones.
const EVEN_SIGNS: [[i8; 3]; 4] = [[1, 1, 1], [1, -1, -1], [-1, 1, -1], [-1, -1, 1]];

/// Genera las 12 matrices 3×3 de `T` actuando sobre `Z^3`.
pub fn tetra_group_3x3() -> [Mat3; 12] {
    let mut out = [[[0_i8; 3]; 3]; 12];
    let mut count = 0_usize;
    for perm in &EVEN_PERMS {
        for signs in &EVEN_SIGNS {
            let mut m = [[0_i8; 3]; 3];
            for i in 0..3 {
                m[i][perm[i]] = signs[i];
            }
            out[count] = m;
            count += 1;
        }
    }
    out
}

/// Embedding `φ: T → GL(4,Z)` fijando la cuarta coordenada: `diag(m, 1)`.
pub fn embed_3x3(m: &Mat3) -> Mat4 {
    [
        [m[0][0], m[0][1], m[0][2], 0],
        [m[1][0], m[1][1], m[1][2], 0],
        [m[2][0], m[2][1], m[2][2], 0],
        [0, 0, 0, 1],
    ]
}

/// Las 12 matrices 4×4 de `φ(T)`.
pub fn tetra_group_4x4() -> [Mat4; 12] {
    let g3 = tetra_group_3x3();
    let mut out = [[[0_i8; 4]; 4]; 12];
    for (i, m) in g3.iter().enumerate() {
        out[i] = embed_3x3(m);
    }
    out
}

/// Producto de dos matrices 4×4 (las de `φ(T)` son monomiales, resultado ±1/0).
pub fn mul_4x4(a: &Mat4, b: &Mat4) -> Mat4 {
    let mut out = [[0_i8; 4]; 4];
    for i in 0..4 {
        for j in 0..4 {
            let mut sum = 0_i16;
            for k in 0..4 {
                sum += i16::from(a[i][k]) * i16::from(b[k][j]);
            }
            out[i][j] = sum as i8;
        }
    }
    out
}

/// Determinante de una 3×3 con entradas pequeñas (regla de Sarrus).
pub fn det_3x3(m: &Mat3) -> i16 {
    let a = i16::from(m[0][0]);
    let b = i16::from(m[0][1]);
    let c = i16::from(m[0][2]);
    let d = i16::from(m[1][0]);
    let e = i16::from(m[1][1]);
    let f = i16::from(m[1][2]);
    let g = i16::from(m[2][0]);
    let h = i16::from(m[2][1]);
    let i = i16::from(m[2][2]);
    a * (e * i - f * h) - b * (d * i - f * g) + c * (d * h - e * g)
}

/// Aplica una 3×3 a un vértice.
pub fn apply_3x3(m: &Mat3, v: &[i8; 3]) -> [i8; 3] {
    let mut out = [0_i8; 3];
    for i in 0..3 {
        let mut sum = 0_i16;
        for j in 0..3 {
            sum += i16::from(m[i][j]) * i16::from(v[j]);
        }
        out[i] = sum as i8;
    }
    out
}

/// Codifica la matriz 4×4 como 16 bytes (entradas `i8` en complemento a dos).
pub fn encode_matrix(m: &Mat4) -> [u8; 16] {
    let mut out = [0_u8; 16];
    for i in 0..4 {
        for j in 0..4 {
            out[i * 4 + j] = m[i][j] as u8;
        }
    }
    out
}

/// Semilla de 48 B para el firmante `index` (determinista).
///
/// `Standard`: `SHA-512(domain_std || master || index_le)`.
/// `Tetrahedral`: `SHA-512(domain_tetra || φ(g) (16 B) || master || index_le)`
/// con `g = T[index mod 12]`; el resto de la clave es ML-DSA-87 estándar.
pub fn derive_seed(master: &[u8; 32], index: u32, variant: KeyVariant) -> [u8; 48] {
    let mut hasher = Sha512::new();
    match variant {
        KeyVariant::Standard => hasher.update(BENCH_DOMAIN_STD.as_bytes()),
        KeyVariant::Tetrahedral => {
            let group = tetra_group_4x4();
            let g = &group[(index as usize) % group.len()];
            hasher.update(BENCH_DOMAIN_TETRA.as_bytes());
            hasher.update(encode_matrix(g));
        }
    }
    hasher.update(master);
    hasher.update(index.to_le_bytes());
    let digest = hasher.finalize();
    let mut seed = [0_u8; 48];
    seed.copy_from_slice(&digest[..48]);
    seed
}

/// Mensaje de 32 B que firma el firmante `index`.
pub fn message_for(index: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"G10-TETRA-BENCH-MSG|");
    hasher.update(index.to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Resultado medido/paramétrico de una variante.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VariantReport {
    pub name: String,
    pub signers: u32,
    pub pubkey_bytes_per_key: usize,
    pub signature_bytes_per_sig: usize,
    pub sizes_exact: bool,
    pub verified: u32,
    pub keygen_total_secs: f64,
    pub sign_total_secs: f64,
    pub verify_total_secs: f64,
    pub keygen_ms_per_key: f64,
    pub sign_ms_per_sig: f64,
    pub verify_ms_per_sig: f64,
    pub lemur: LemurRound,
    pub lemur_aggregate_bytes: u32,
    pub lemur_aggregation_secs: f64,
    pub lemur_verify_secs: f64,
}

/// Informe del benchmark tetraédrico.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TetraBenchReport {
    pub n: u32,
    pub master_seed_hex: String,
    pub variants: Vec<VariantReport>,
    pub aggregate_size_reduction_pct: f64,
    pub aggregation_time_reduction_pct: f64,
    pub sign_time_delta_pct: f64,
    pub min_reduction_pct: f64,
    pub tetra_improves_aggregation: bool,
    pub lemur_parametric: bool,
    pub verdict: String,
}

fn measure_variant(n: u32, master: &[u8; 32], variant: KeyVariant) -> VariantReport {
    let mut keygen_total = 0.0_f64;
    let mut sign_total = 0.0_f64;
    let mut verify_total = 0.0_f64;
    let mut verified = 0_u32;
    let mut sizes_exact = true;
    let mut pk_bytes = 0_usize;
    let mut sig_bytes = 0_usize;
    for i in 0..n {
        let seed = derive_seed(master, i, variant);
        let t = Instant::now();
        let kp = DilithiumKeyPair::from_seed(&seed);
        keygen_total += t.elapsed().as_secs_f64();
        let msg = message_for(i);
        let t = Instant::now();
        let sig = kp.sign(&msg);
        sign_total += t.elapsed().as_secs_f64();
        let pk = kp.public_key_bytes();
        let t = Instant::now();
        let ok = verify_detached(&pk, &msg, &sig);
        verify_total += t.elapsed().as_secs_f64();
        if ok {
            verified += 1;
        }
        if pk.len() != ML_DSA_87_PK_BYTES || sig.len() != ML_DSA_87_SIG_BYTES {
            sizes_exact = false;
        }
        pk_bytes = pk.len();
        sig_bytes = sig.len();
    }
    let params = LemurPlusParams::default();
    let lemur_round = lemur::aggregate_round(n, &params);
    VariantReport {
        name: variant.name().to_string(),
        signers: n,
        pubkey_bytes_per_key: pk_bytes,
        signature_bytes_per_sig: sig_bytes,
        sizes_exact,
        verified,
        keygen_total_secs: keygen_total,
        sign_total_secs: sign_total,
        verify_total_secs: verify_total,
        keygen_ms_per_key: keygen_total * 1_000.0 / f64::from(n.max(1)),
        sign_ms_per_sig: sign_total * 1_000.0 / f64::from(n.max(1)),
        verify_ms_per_sig: verify_total * 1_000.0 / f64::from(n.max(1)),
        lemur_aggregate_bytes: lemur_round.aggregate_bytes,
        lemur_aggregation_secs: lemur_round.aggregation_secs,
        lemur_verify_secs: lemur_round.verification_secs,
        lemur: lemur_round,
    }
}

/// Ejecuta el benchmark: N claves y firmas ML-DSA-87 reales por variante y
/// ronda Lemur+ modelada (mismos parámetros en ambas variantes).
pub fn run_benchmark(n: u32, master: &[u8; 32]) -> TetraBenchReport {
    let std = measure_variant(n, master, KeyVariant::Standard);
    let tet = measure_variant(n, master, KeyVariant::Tetrahedral);
    let size_red = if std.lemur_aggregate_bytes > 0 {
        (f64::from(std.lemur_aggregate_bytes) - f64::from(tet.lemur_aggregate_bytes))
            / f64::from(std.lemur_aggregate_bytes)
            * 100.0
    } else {
        0.0
    };
    let time_red = if std.lemur_aggregation_secs > 0.0 {
        (std.lemur_aggregation_secs - tet.lemur_aggregation_secs) / std.lemur_aggregation_secs
            * 100.0
    } else {
        0.0
    };
    let sign_delta = if std.sign_total_secs > 0.0 {
        (tet.sign_total_secs - std.sign_total_secs) / std.sign_total_secs * 100.0
    } else {
        0.0
    };
    // Hipótesis T: reduce ≥10 % el tamaño agregado Y reduce el tiempo.
    let improves = size_red >= TETRA_MIN_REDUCTION_PCT && time_red > 0.0;
    let verdict = if improves {
        format!(
            "T reduce tamaño {size_red:.2} % y tiempo {time_red:.2} %: la hipótesis no se falsa"
        )
    } else {
        format!(
            "T no reduce el tamaño agregado ≥{TETRA_MIN_REDUCTION_PCT:.0} % (observado {size_red:.2} %) ni el tiempo ({time_red:.2} %): T no aporta a la capa de agregación; relegar a identidad geométrica"
        )
    };
    TetraBenchReport {
        n,
        master_seed_hex: hex::encode(master),
        variants: vec![std, tet],
        aggregate_size_reduction_pct: size_red,
        aggregation_time_reduction_pct: time_red,
        sign_time_delta_pct: sign_delta,
        min_reduction_pct: TETRA_MIN_REDUCTION_PCT,
        tetra_improves_aggregation: improves,
        lemur_parametric: true,
        verdict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contains(group: &[Mat4; 12], m: &Mat4) -> bool {
        group.iter().any(|g| g == m)
    }

    #[test]
    fn tetrahedral_group_has_twelve_distinct_elements() {
        let g3 = tetra_group_3x3();
        let mut unique: Vec<Mat3> = g3.to_vec();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), 12);
        for m in &g3 {
            assert_eq!(det_3x3(m), 1, "det +1");
            // Preserva el conjunto de 4 vértices del tetraedro.
            for v in &TETRA_VERTICES {
                let w = apply_3x3(m, v);
                assert!(
                    TETRA_VERTICES.contains(&w),
                    "vértice {w:?} fuera del tetraedro"
                );
            }
        }
    }

    #[test]
    fn tetrahedral_embedding_is_closed_in_gl4z() {
        let g4 = tetra_group_4x4();
        let identity: Mat4 = [[1, 0, 0, 0], [0, 1, 0, 0], [0, 0, 1, 0], [0, 0, 0, 1]];
        assert!(contains(&g4, &identity));
        for a in &g4 {
            for b in &g4 {
                let prod = mul_4x4(a, b);
                assert!(
                    contains(&g4, &prod),
                    "φ(T) no cerrado bajo producto: {prod:?}"
                );
                // Fija la cuarta coordenada.
                assert_eq!(prod[3], [0, 0, 0, 1]);
            }
        }
        // 12 matrices distintas y 16 bytes cada codificación.
        let mut encs: Vec<[u8; 16]> = g4.iter().map(encode_matrix).collect();
        encs.sort_unstable();
        encs.dedup();
        assert_eq!(encs.len(), 12);
        assert_eq!(encode_matrix(&g4[0]).len(), 16);
    }

    #[test]
    fn seeds_are_deterministic_and_differ_by_variant() {
        let master = [0x42_u8; 32];
        assert_eq!(
            derive_seed(&master, 5, KeyVariant::Standard),
            derive_seed(&master, 5, KeyVariant::Standard)
        );
        assert_eq!(
            derive_seed(&master, 5, KeyVariant::Tetrahedral),
            derive_seed(&master, 5, KeyVariant::Tetrahedral)
        );
        assert_ne!(
            derive_seed(&master, 5, KeyVariant::Standard),
            derive_seed(&master, 5, KeyVariant::Tetrahedral)
        );
        assert_ne!(
            derive_seed(&master, 0, KeyVariant::Tetrahedral),
            derive_seed(&master, 1, KeyVariant::Tetrahedral)
        );
        assert_eq!(derive_seed(&master, 0, KeyVariant::Standard).len(), 48);
    }

    #[test]
    fn ml_dsa87_sizes_and_verification_both_variants() {
        for variant in KeyVariant::ALL {
            let seed = derive_seed(&[7_u8; 32], 0, variant);
            let kp = DilithiumKeyPair::from_seed(&seed);
            let msg = message_for(0);
            let sig = kp.sign(&msg);
            let pk = kp.public_key_bytes();
            assert_eq!(pk.len(), ML_DSA_87_PK_BYTES);
            assert_eq!(sig.len(), ML_DSA_87_SIG_BYTES);
            assert!(verify_detached(&pk, &msg, &sig));
            assert!(!verify_detached(&pk, &message_for(1), &sig));
        }
    }

    #[test]
    fn small_benchmark_falsifies_tetrahedral_aggregation_gain() {
        let report = run_benchmark(8, &[9_u8; 32]);
        assert_eq!(report.variants.len(), 2);
        for v in &report.variants {
            assert!(v.sizes_exact);
            assert_eq!(v.verified, 8);
            assert_eq!(v.pubkey_bytes_per_key, ML_DSA_87_PK_BYTES);
            assert_eq!(v.signature_bytes_per_sig, ML_DSA_87_SIG_BYTES);
            assert!(v.lemur.size_ok);
            assert!(v.lemur.time_ok);
        }
        assert_eq!(
            report.variants[0].lemur_aggregate_bytes,
            report.variants[1].lemur_aggregate_bytes
        );
        assert_eq!(report.aggregate_size_reduction_pct, 0.0);
        assert_eq!(report.aggregation_time_reduction_pct, 0.0);
        assert!(!report.tetra_improves_aggregation);
        assert!(report.verdict.contains("no aporta"));
    }
}

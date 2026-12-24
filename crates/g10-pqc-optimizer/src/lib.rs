//! g10-pqc-optimizer — co-procesador de scheduling espectral G10 para
//! agregación PQC en Bitcoin, Ethereum y Solana.
//!
//! Capas (plan ACTUALIZACION 22-12-26):
//! - [`topology`]: G10, grafo planar maximal de 10 vértices y 24 aristas.
//! - [`laplacian`]: Laplaciano dinámico, Fiedler, λ2 y resistencia efectiva.
//! - [`control_loop`]: bucle 0,1 Hz, relajación a φ⁻¹, doble buffer y
//!   despertar anticipado.
//! - [`router`]: ScheduleSignal → PqcRoute (FastPath / AggregateBatch /
//!   AggregateAsync).
//! - [`pqc`]: adaptadores Bitcoin (P2MR), Ethereum (lotes SNARK hash-based,
//!   Lemur+) y Solana (ventanas vectorizadas, SIMD-0714/0742/0759, Lemur+
//!   asíncrono).
//! - [`metrics`]: p99, ratio de agregación, brecha espectral, crecimiento del
//!   ledger y falsadores.
//! - [`sim`]: simulador determinista de las tres configuraciones de Fase 4.
//!
//! Línea roja: G10 se mantiene en 10 vértices y 24 aristas. Ningún módulo
//! añade aristas: la comunicación extra se resuelve modulando los 24 pesos.

pub mod aerie;
pub mod attest;
pub mod attest_v2;

// D3/D7: mainnet y testnet son excluyentes. Con `--no-default-features
// --features mainnet` no se compilan los binarios v1 (required-features).
#[cfg(all(feature = "mainnet", feature = "testnet"))]
compile_error!(
    "features `mainnet` y `testnet` son mutuamente excluyentes; usar \
     `--no-default-features --features mainnet`"
);
pub mod control_loop;
pub mod laplacian;
pub mod lemur;
pub mod lemur_real;
pub mod metrics;
pub mod pqc;
pub mod router;
pub mod sim;
pub mod tetra;
pub mod topology;

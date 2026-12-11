//! Motor multi-L1: abstracciones para diferentes blockchains.

pub mod bitcoin;
pub mod ethereum;
pub mod solana;
pub mod transaction;

pub use transaction::{sign_with_classical, sign_with_pq, Chain, SignResult, Transaction};

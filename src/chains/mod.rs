//! Motor multi-L1: abstracciones para diferentes blockchains.

pub mod transaction;
pub mod bitcoin;
pub mod ethereum;
pub mod solana;

pub use transaction::{
    Chain, SignResult, Transaction,
    sign_with_classical, sign_with_pq,
};

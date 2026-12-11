//! Backend off-chain del programa de puntos: challenges single-use, registro
//! anti-sybil y autorización de compras de multiplicador.
//!
//! Este crate **no** toca la cartera: lee direcciones/pubkeys públicas, verifica
//! firmas y guarda estado propio. Un fallo aquí no puede alterar una seed, una
//! dirección ni una transacción firmada por la cartera.

pub mod authorize;
pub mod onchain;
pub mod purchase_authorizer;
pub mod server;
pub mod store;
pub mod sybil;
pub mod verifier;

pub use authorize::{authorize_purchase, PurchaseAuthorization, SybilContext, TxCountSource};
pub use store::{ChallengeError, ChallengePurpose, ChallengeRecord, Store, StoreData};
pub use sybil::{Decision, RegistrationRequest, RejectCode, SybilRules, VpnDetector};
pub use verifier::{
    ExplorerVerifier, StaticVerifier, TxCountVerifier, VerifierError, DEFAULT_EXPLORER_URL,
};

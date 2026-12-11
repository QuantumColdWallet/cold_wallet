//! Reglas del programa de puntos de Quantum Cold Wallet.
//!
//! Este crate contiene **toda** la lógica que decide cuántos puntos gana una
//! transacción y qué multiplicador (x3/x5/x10/x20) se aplica. Es `no_std`
//! (solo `alloc`) porque el mismo código se enlaza dentro del programa Anchor
//! que corre on-chain; el wrapper on-chain solo valida cuentas, firma Ed25519 y
//! hace el CPI de USDC.
//!
//! Zonas:
//! - [`tiers`]: tabla de tiers (precio en USDC + TTL individual).
//! - [`purchase`]: máquina de estados de compra/renovación (no acumulable,
//!   sin degradación vigente, TTL justo, antirreplay por challenge).
//! - [`points`]: acumulación base por transacción, límite diario UTC y puntos
//!   efectivos (`base × multiplicador`).
//! - [`record`]: layout de bytes exacto de las cuentas Anchor.
//! - [`authz`]: mensajes canónicos y serialización del precompilado Ed25519.
//! - [`p2mr`]: derivación de direcciones BTQ P2MR (idéntica a la cartera).

#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod authz;
pub mod ix;
pub mod p2mr;
pub mod points;
pub mod purchase;
pub mod record;
pub mod tiers;

pub use points::{day_index, effective_multiplier, effective_points, CreditError, DAILY_LIMIT};
pub use purchase::{plan_purchase, PurchaseError, PurchasePlan, PurchaseRequest, RecordView};
pub use tiers::{Tier, TierError, TierTable, ONE_USDC, USDC_DECIMALS, VALID_MULTIPLIERS};

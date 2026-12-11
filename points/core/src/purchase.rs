//! Máquina de estados de compra/renovación del multiplicador.
//!
//! Reglas (idénticas a las del programa on-chain, que delega aquí):
//!
//! 1. Solo x3, x5, x10 y x20.
//! 2. El multiplicador **nunca se acumula**: recomprar x10 da x10, no x20.
//! 3. Mientras el multiplicador vigente es mayor, no se puede degradar
//!    (`CannotDowngrade`). Tras expirar, cualquier tier es válido.
//! 4. Si el multiplicador está vigente, el nuevo TTL se suma **desde
//!    `expires_at`** (el usuario no pierde los días que le quedaban).
//! 5. Si estaba expirado (o no existía), el TTL arranca en `now`.
//! 6. El mismo `challenge_hex` no puede usarse dos veces (antirreplay
//!    on-chain, complementa el challenge single-use del backend).

use crate::tiers::{TierError, TierTable};

/// Error de una compra. Se mapea 1:1 a `PointsError` en el programa.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PurchaseError {
    /// Multiplicador distinto de 3, 5, 10 o 20.
    InvalidMultiplier,
    /// Intento de bajar de tier mientras el actual sigue vigente.
    CannotDowngrade,
    /// El challenge ya se usó en una compra anterior de esta dirección.
    ChallengeAlreadyUsed,
    /// Desbordamiento al calcular `expires_at`.
    Overflow,
    /// La tabla de tiers configurada no es válida.
    InvalidTierTable(TierError),
}

/// Vista plana de `MultiplierRecord` (solo los campos relevantes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordView {
    pub multiplier: u8,
    pub purchased_at: i64,
    pub expires_at: i64,
    pub amount_paid: u64,
    pub last_challenge_hex: [u8; 32],
}

impl RecordView {
    /// Registro vacío (cuenta recién creada por `init_if_needed`).
    pub const EMPTY: RecordView = RecordView {
        multiplier: 0,
        purchased_at: 0,
        expires_at: 0,
        amount_paid: 0,
        last_challenge_hex: [0u8; 32],
    };

    /// `true` si hay un multiplicador activo en `now`.
    pub fn is_active(&self, now: i64) -> bool {
        self.multiplier > 0 && now < self.expires_at
    }
}

/// Intención de compra firmada por el backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PurchaseRequest {
    pub multiplier: u8,
    pub challenge_hex: [u8; 32],
    pub nonce: u64,
}

/// Resultado de aplicar una compra: lo que hay que cobrar y escribir.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PurchasePlan {
    pub multiplier: u8,
    pub purchased_at: i64,
    pub expires_at: i64,
    pub amount_paid: u64,
    pub last_challenge_hex: [u8; 32],
    /// `true` si el TTL se extendió desde el vencimiento anterior.
    pub extended: bool,
}

/// Decide la compra sin tocar estado ni cobrar. `existing` es `None` si la
/// cuenta aún no existía.
pub fn plan_purchase(
    existing: Option<&RecordView>,
    table: &TierTable,
    req: &PurchaseRequest,
    now: i64,
) -> Result<PurchasePlan, PurchaseError> {
    table.validate().map_err(PurchaseError::InvalidTierTable)?;

    let tier = table
        .tier(req.multiplier)
        .ok_or(PurchaseError::InvalidMultiplier)?;

    let current = match existing {
        Some(rec) if rec.multiplier > 0 => *rec,
        _ => RecordView::EMPTY,
    };

    if current.last_challenge_hex == req.challenge_hex {
        return Err(PurchaseError::ChallengeAlreadyUsed);
    }

    let active = current.is_active(now);

    if active && current.multiplier > req.multiplier {
        return Err(PurchaseError::CannotDowngrade);
    }

    let expires_at = if active {
        current
            .expires_at
            .checked_add(tier.ttl_secs)
            .ok_or(PurchaseError::Overflow)?
    } else {
        now.checked_add(tier.ttl_secs)
            .ok_or(PurchaseError::Overflow)?
    };

    Ok(PurchasePlan {
        multiplier: req.multiplier,
        purchased_at: now,
        expires_at,
        amount_paid: tier.price_usdc_units,
        last_challenge_hex: req.challenge_hex,
        extended: active,
    })
}

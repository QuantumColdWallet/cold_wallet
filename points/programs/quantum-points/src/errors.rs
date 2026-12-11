//! Errores del programa. Los códigos son estables (un cliente puede
//! distinguirlos por `Custom(n)`), así que solo se añaden al final.

use anchor_lang::prelude::*;
use points_core::{authz, points, purchase, tiers};

#[error_code]
pub enum PointsError {
    #[msg("La instrucción Ed25519SigVerify debe preceder a esta instrucción")]
    MissingEd25519Instruction,
    #[msg("La instrucción anterior no es el precompilado Ed25519")]
    InvalidEd25519Program,
    #[msg("Debe haber exactamente una firma Ed25519")]
    InvalidSignatureCount,
    #[msg("Los blobs de la firma deben vivir en la misma instrucción")]
    ForeignInstruction,
    #[msg("El mensaje firmado no coincide con el esperado")]
    MessageMismatch,
    #[msg("La pubkey del firmante no es el backend_signer autorizado")]
    UnauthorizedSigner,
    #[msg("Desbordamiento aritmético")]
    Overflow,
    #[msg("No autorizado")]
    Unauthorized,
    #[msg("Multiplicador inválido (solo x3, x5, x10 o x20)")]
    InvalidMultiplier,
    #[msg("No se puede degradar el multiplicador mientras está vigente")]
    CannotDowngradeMultiplier,
    #[msg("El mint USDC no coincide con la configuración")]
    UsdcMintMismatch,
    #[msg("La tesorería USDC no coincide con la configuración")]
    TreasuryMismatch,
    #[msg("El hash de btq_address no coincide con el argumento")]
    AddressHashMismatch,
    #[msg("Límite diario de 10 transacciones por dirección BTQ alcanzado")]
    DailyTxLimitReached,
    #[msg("Ese challenge ya se usó en una compra anterior")]
    ChallengeAlreadyUsed,
    #[msg("La dirección BTQ no es una P2MR válida")]
    InvalidAddress,
    #[msg("La tabla de tiers configurada no es válida")]
    InvalidTierTable,
    #[msg("El mensaje de autorización es demasiado largo")]
    MessageTooLong,
    #[msg("El importe a retirar es cero")]
    ZeroAmount,
}

impl From<purchase::PurchaseError> for PointsError {
    fn from(err: purchase::PurchaseError) -> Self {
        match err {
            purchase::PurchaseError::InvalidMultiplier => PointsError::InvalidMultiplier,
            purchase::PurchaseError::CannotDowngrade => PointsError::CannotDowngradeMultiplier,
            purchase::PurchaseError::ChallengeAlreadyUsed => PointsError::ChallengeAlreadyUsed,
            purchase::PurchaseError::Overflow => PointsError::Overflow,
            purchase::PurchaseError::InvalidTierTable(tiers::TierError::TtlNotPositive {
                ..
            })
            | purchase::PurchaseError::InvalidTierTable(tiers::TierError::PriceNotMonotonic {
                ..
            }) => PointsError::InvalidTierTable,
        }
    }
}

impl From<points::CreditError> for PointsError {
    fn from(err: points::CreditError) -> Self {
        match err {
            points::CreditError::DailyLimitReached => PointsError::DailyTxLimitReached,
            points::CreditError::Overflow => PointsError::Overflow,
        }
    }
}

impl From<authz::Ed25519Error> for PointsError {
    fn from(err: authz::Ed25519Error) -> Self {
        match err {
            authz::Ed25519Error::Malformed => PointsError::InvalidEd25519Program,
            authz::Ed25519Error::InvalidSignatureCount => PointsError::InvalidSignatureCount,
            authz::Ed25519Error::ForeignInstruction => PointsError::ForeignInstruction,
            authz::Ed25519Error::UnauthorizedSigner => PointsError::UnauthorizedSigner,
            authz::Ed25519Error::MessageMismatch => PointsError::MessageMismatch,
            authz::Ed25519Error::MessageTooLong => PointsError::MessageTooLong,
        }
    }
}

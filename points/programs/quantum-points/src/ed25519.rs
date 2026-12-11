//! Introspección del precompilado `Ed25519SigVerify`.
//!
//! El programa no verifica firmas por sí mismo: comprueba que la instrucción
//! *anterior* en la misma transacción sea el precompilado correcto y que el
//! mensaje/firmante dentro de su `data` sean exactamente los esperados. La
//! validez criptográfica la garantiza el runtime (si el precompilado falla, la
//! transacción entera falla).

use crate::errors::PointsError;
use anchor_lang::prelude::*;
use anchor_lang::solana_program::sysvar::instructions::{
    load_current_index_checked, load_instruction_at_checked,
};

pub const ED25519_PROGRAM_ID: Pubkey =
    anchor_lang::solana_program::pubkey!("Ed25519SigVerify111111111111111111111111111");

/// Valida la instrucción anterior contra `signer` y `expected_message`.
pub fn verify_previous_ix(
    instruction_sysvar: &AccountInfo<'_>,
    signer: &[u8; 32],
    expected_message: &[u8],
) -> Result<()> {
    let current_index = load_current_index_checked(instruction_sysvar)
        .map_err(|_| error!(PointsError::MissingEd25519Instruction))?;
    require!(current_index > 0, PointsError::MissingEd25519Instruction);

    let ix = load_instruction_at_checked((current_index - 1) as usize, instruction_sysvar)
        .map_err(|_| error!(PointsError::MissingEd25519Instruction))?;

    require!(
        ix.program_id == ED25519_PROGRAM_ID,
        PointsError::InvalidEd25519Program
    );

    points_core::authz::verify_ed25519_ix_data(&ix.data, signer, expected_message)
        .map_err(PointsError::from)?;
    Ok(())
}

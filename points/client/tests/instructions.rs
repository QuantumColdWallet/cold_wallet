//! La transacción de compra debe tener el orden de cuentas exacto del programa
//! y el mismo `data` que produce `points_core::ix`.

use multiplier_buyer::{
    build_purchase_instructions, config_pda, decode_status, multiplier_pda, treasury_authority_pda,
    DEFAULT_PROGRAM_ID,
};
use points_core::record::{hash_btq_address, Record};
use solana_sdk::pubkey::Pubkey;
use std::str::FromStr;

const BTQ: &str = "tbtq1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";

fn ids() -> (Pubkey, Pubkey, Pubkey, Pubkey, Pubkey) {
    (
        Pubkey::from_str(DEFAULT_PROGRAM_ID).unwrap(),
        Pubkey::new_unique(), // usdc mint
        Pubkey::new_unique(), // treasury ata
        Pubkey::new_unique(), // user
        Pubkey::new_unique(), // user ata
    )
}

#[test]
fn purchase_transaction_has_two_instructions_in_order() {
    let (program_id, mint, treasury, user, user_ata) = ids();
    let challenge = [0x5A; 32];
    let auth_data = vec![1u8, 0, 16, 0];

    let ixs = build_purchase_instructions(
        program_id,
        mint,
        treasury,
        user,
        user_ata,
        BTQ,
        10,
        challenge,
        7,
        auth_data.clone(),
    );

    assert_eq!(ixs.len(), 2, "Ed25519SigVerify + purchase_multiplier");
    assert_eq!(ixs[0].program_id, multiplier_buyer::ed25519_program_id());
    assert!(ixs[0].accounts.is_empty());
    assert_eq!(ixs[0].data, auth_data);

    let purchase = &ixs[1];
    assert_eq!(purchase.program_id, program_id);
    assert_eq!(purchase.data.len(), 8 + 4 + BTQ.len() + 32 + 1 + 32 + 8);
    assert_eq!(
        &purchase.data[..8],
        &points_core::ix::anchor_discriminator(points_core::ix::IX_PURCHASE_MULTIPLIER)
    );
}

#[test]
fn purchase_accounts_match_program_struct_order() {
    let (program_id, mint, treasury, user, user_ata) = ids();
    let ixs = build_purchase_instructions(
        program_id,
        mint,
        treasury,
        user,
        user_ata,
        BTQ,
        3,
        [0; 32],
        1,
        vec![0],
    );
    let metas = &ixs[1].accounts;

    assert_eq!(metas[0].pubkey, user);
    assert!(metas[0].is_signer && metas[0].is_writable);
    assert_eq!(metas[1].pubkey, config_pda(&program_id));
    assert_eq!(metas[2].pubkey, mint);
    assert_eq!(metas[3].pubkey, user_ata);
    assert_eq!(metas[4].pubkey, treasury);
    assert_eq!(metas[5].pubkey, treasury_authority_pda(&program_id));
    assert_eq!(metas[6].pubkey, multiplier_pda(&program_id, BTQ));
    assert_eq!(metas[7].pubkey, solana_sdk::sysvar::instructions::id());
    assert_eq!(metas[8].pubkey, multiplier_buyer::spl_token_program_id());
    assert_eq!(metas[9].pubkey, solana_sdk::system_program::id());
    assert_eq!(metas.len(), 10);
}

#[test]
fn status_decodes_the_same_bytes_the_program_writes() {
    let now = 1_767_225_600;
    let record = Record {
        btq_address: BTQ.to_string(),
        multiplier: 10,
        purchased_at: now,
        expires_at: now + 30 * 86_400,
        amount_paid: 10_000_000,
        last_challenge_hex: [0xAB; 32],
        bump: 255,
    };
    let mut data = record.encode().unwrap();
    data.extend_from_slice(&[0u8; 24]); // padding hasta `space`

    let status = decode_status(&data, now + 86_400).expect("layout válido");
    assert_eq!(status.multiplier, 10);
    assert_eq!(status.effective_multiplier, 10);
    assert_eq!(status.days_remaining, 29);
    assert!(!status.is_expired);
    assert_eq!(status.amount_paid_usdc_units, 10_000_000);
    assert_eq!(status.last_challenge_hex, "ab".repeat(32));

    // Expirado: el multiplicador efectivo vuelve a 1.
    let expired = decode_status(&data, record.expires_at).unwrap();
    assert!(expired.is_expired);
    assert_eq!(expired.effective_multiplier, 1);
    assert_eq!(expired.days_remaining, 0);

    // Basura: no se interpreta.
    assert!(decode_status(&[0u8; 20], now).is_none());
}

#[test]
fn pdas_are_deterministic_and_derived_from_the_address() {
    let program_id = Pubkey::from_str(DEFAULT_PROGRAM_ID).unwrap();
    assert_eq!(
        multiplier_pda(&program_id, BTQ),
        multiplier_pda(&program_id, BTQ)
    );
    assert_ne!(
        multiplier_pda(&program_id, BTQ),
        multiplier_pda(&program_id, "tbtq1zother")
    );
    assert_eq!(
        hash_btq_address(BTQ),
        points_core::record::hash_btq_address(BTQ)
    );
}

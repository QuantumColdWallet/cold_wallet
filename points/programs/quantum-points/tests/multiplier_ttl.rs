//! TTL por tier, recompra, bloqueo de degradación, replay y binding firma↔nonce.
//!
//! Todo corre contra el programa real (`processor!`), con SPL Token de verdad y
//! reloj virtual: si el CPI de USDC o la introspección estuvieran mal, estos
//! tests fallan.

mod common;

use common::*;
use points_core::tiers::{ONE_USDC, SECS_PER_DAY};
use solana_sdk::signature::Signer as _;

const BTQ: &str = "tbtq1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";

#[tokio::test]
async fn purchase_x3_sets_seven_day_ttl_and_moves_usdc() {
    let mut env = setup().await;
    warp_clock(&mut env, T0).await;

    let treasury_before = usdc_balance(&env, &env.treasury_usdc_ata).await;
    let user_before = usdc_balance(&env, &env.user_usdc_ata).await;

    purchase(&mut env, BTQ, 3, [0x11; 32], 1).await.unwrap();

    let rec = read_multiplier(&env, BTQ).await.expect("MultiplierRecord");
    assert_eq!(rec.btq_address, BTQ);
    assert_eq!(rec.multiplier, 3);
    assert_eq!(rec.purchased_at, T0);
    assert_eq!(rec.expires_at, T0 + 7 * SECS_PER_DAY);
    assert_eq!(rec.amount_paid, PRICE_X3);
    assert_eq!(rec.last_challenge_hex, [0x11; 32]);

    assert_eq!(
        usdc_balance(&env, &env.treasury_usdc_ata).await,
        treasury_before + PRICE_X3,
        "la tesorería debe recibir el precio del tier"
    );
    assert_eq!(
        usdc_balance(&env, &env.user_usdc_ata).await,
        user_before - PRICE_X3,
        "el usuario paga exactamente el precio del tier"
    );
}

#[tokio::test]
async fn same_tier_renewal_extends_ttl_without_accumulating() {
    let mut env = setup().await;
    warp_clock(&mut env, T0).await;

    purchase(&mut env, BTQ, 10, [0x22; 32], 1).await.unwrap();
    let first = read_multiplier(&env, BTQ).await.unwrap();
    assert_eq!(first.expires_at, T0 + 30 * SECS_PER_DAY);

    let later = T0 + 10 * SECS_PER_DAY;
    warp_clock(&mut env, later).await;
    purchase(&mut env, BTQ, 10, [0x23; 32], 2).await.unwrap();

    let second = read_multiplier(&env, BTQ).await.unwrap();
    assert_eq!(second.multiplier, 10, "x10 + x10 sigue siendo x10");
    assert_eq!(
        second.expires_at,
        first.expires_at + 30 * SECS_PER_DAY,
        "los 20 días restantes no se pierden"
    );
    assert_eq!(second.purchased_at, later);
}

#[tokio::test]
async fn upgrade_replaces_tier_and_extends_ttl() {
    let mut env = setup().await;
    warp_clock(&mut env, T0).await;

    purchase(&mut env, BTQ, 5, [0x33; 32], 1).await.unwrap();
    let first = read_multiplier(&env, BTQ).await.unwrap();
    assert_eq!(first.expires_at, T0 + 15 * SECS_PER_DAY);

    warp_clock(&mut env, T0 + 3 * SECS_PER_DAY).await;
    purchase(&mut env, BTQ, 20, [0x34; 32], 2).await.unwrap();

    let second = read_multiplier(&env, BTQ).await.unwrap();
    assert_eq!(second.multiplier, 20);
    assert_eq!(second.amount_paid, PRICE_X20);
    assert_eq!(second.expires_at, first.expires_at + 30 * SECS_PER_DAY);
}

#[tokio::test]
async fn downgrade_is_blocked_while_active() {
    let mut env = setup().await;
    warp_clock(&mut env, T0).await;

    purchase(&mut env, BTQ, 20, [0x44; 32], 1).await.unwrap();
    let before = read_multiplier(&env, BTQ).await.unwrap();

    warp_clock(&mut env, T0 + SECS_PER_DAY).await;
    let err = purchase(&mut env, BTQ, 5, [0x45; 32], 2)
        .await
        .expect_err("x20 → x5 debe fallar");
    let _ = err;

    let after = read_multiplier(&env, BTQ).await.unwrap();
    assert_eq!(after.multiplier, 20);
    assert_eq!(after.expires_at, before.expires_at);
    assert_eq!(
        after.last_challenge_hex, [0x44; 32],
        "no se quema el challenge"
    );
}

#[tokio::test]
async fn downgrade_is_allowed_after_expiration() {
    let mut env = setup().await;
    warp_clock(&mut env, T0).await;

    purchase(&mut env, BTQ, 20, [0x55; 32], 1).await.unwrap();
    let first = read_multiplier(&env, BTQ).await.unwrap();
    assert_eq!(first.expires_at, T0 + 30 * SECS_PER_DAY);

    let t31 = T0 + 31 * SECS_PER_DAY;
    warp_clock(&mut env, t31).await;
    purchase(&mut env, BTQ, 5, [0x56; 32], 2).await.unwrap();

    let second = read_multiplier(&env, BTQ).await.unwrap();
    assert_eq!(second.multiplier, 5);
    assert_eq!(second.expires_at, t31 + 15 * SECS_PER_DAY);
}

#[tokio::test]
async fn same_challenge_cannot_be_replayed() {
    let mut env = setup().await;
    warp_clock(&mut env, T0).await;

    let challenge = [0x77; 32];
    purchase(&mut env, BTQ, 5, challenge, 1).await.unwrap();
    let first = read_multiplier(&env, BTQ).await.unwrap();

    purchase(&mut env, BTQ, 5, challenge, 1)
        .await
        .expect_err("replay del mismo challenge");

    let after = read_multiplier(&env, BTQ).await.unwrap();
    assert_eq!(after.expires_at, first.expires_at);
    assert_eq!(after.purchased_at, first.purchased_at);
}

#[tokio::test]
async fn tampered_nonce_breaks_the_authorization() {
    use solana_sdk::instruction::{AccountMeta, Instruction};
    use solana_sdk::sysvar;

    let mut env = setup().await;
    warp_clock(&mut env, T0).await;

    let challenge = [0x99; 32];

    // El backend firma nonce=1…
    let signed = points_core::authz::purchase_authorized_message(BTQ, 5, &challenge, 1);
    let auth_ix = ed25519_ix(signed.as_bytes(), &env.backend_ed);

    // …pero la instrucción se envía con nonce=2.
    let hash = points_core::record::hash_btq_address(BTQ);
    let data = points_core::ix::purchase_multiplier_data(BTQ, hash, 5, challenge, 2);
    let ix = Instruction {
        program_id: env.program_id,
        accounts: vec![
            AccountMeta::new(env.user.pubkey(), true),
            AccountMeta::new_readonly(env.config_pda, false),
            AccountMeta::new_readonly(env.usdc_mint, false),
            AccountMeta::new(env.user_usdc_ata, false),
            AccountMeta::new(env.treasury_usdc_ata, false),
            AccountMeta::new_readonly(env.treasury_authority, false),
            AccountMeta::new(multiplier_pda(&env.program_id, BTQ), false),
            AccountMeta::new_readonly(sysvar::instructions::id(), false),
            AccountMeta::new_readonly(spl_token::id(), false),
            AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
        ],
        data,
    };

    let blockhash = env.ctx.banks_client.get_latest_blockhash().await.unwrap();
    let tx = solana_sdk::transaction::Transaction::new_signed_with_payer(
        &[auth_ix, ix],
        Some(&env.user.pubkey()),
        &[&env.user],
        blockhash,
    );
    env.ctx
        .banks_client
        .process_transaction(tx)
        .await
        .expect_err("nonce distinto debe romper la verificación");

    assert!(
        read_multiplier(&env, BTQ).await.is_none(),
        "no debe haberse creado el registro"
    );
}

#[tokio::test]
async fn unauthorized_signer_is_rejected() {
    use solana_sdk::instruction::{AccountMeta, Instruction};
    use solana_sdk::sysvar;

    let mut env = setup().await;
    warp_clock(&mut env, T0).await;

    let challenge = [0xAA; 32];
    let message = points_core::authz::purchase_authorized_message(BTQ, 5, &challenge, 1);
    // Firma con una clave que NO es la del backend.
    let rogue = ed25519_dalek::SigningKey::from_bytes(&[0x99u8; 32]);
    let auth_ix = ed25519_ix(message.as_bytes(), &rogue);

    let hash = points_core::record::hash_btq_address(BTQ);
    let data = points_core::ix::purchase_multiplier_data(BTQ, hash, 5, challenge, 1);
    let ix = Instruction {
        program_id: env.program_id,
        accounts: vec![
            AccountMeta::new(env.user.pubkey(), true),
            AccountMeta::new_readonly(env.config_pda, false),
            AccountMeta::new_readonly(env.usdc_mint, false),
            AccountMeta::new(env.user_usdc_ata, false),
            AccountMeta::new(env.treasury_usdc_ata, false),
            AccountMeta::new_readonly(env.treasury_authority, false),
            AccountMeta::new(multiplier_pda(&env.program_id, BTQ), false),
            AccountMeta::new_readonly(sysvar::instructions::id(), false),
            AccountMeta::new_readonly(spl_token::id(), false),
            AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
        ],
        data,
    };

    let blockhash = env.ctx.banks_client.get_latest_blockhash().await.unwrap();
    let tx = solana_sdk::transaction::Transaction::new_signed_with_payer(
        &[auth_ix, ix],
        Some(&env.user.pubkey()),
        &[&env.user],
        blockhash,
    );
    env.ctx
        .banks_client
        .process_transaction(tx)
        .await
        .expect_err("firmante no autorizado");

    assert!(read_multiplier(&env, BTQ).await.is_none());
    assert_eq!(
        usdc_balance(&env, &env.treasury_usdc_ata).await,
        0,
        "no se cobra nada en una compra rechazada"
    );
}

#[tokio::test]
async fn config_matches_expected_tiers() {
    let env = setup().await;
    let config = read_config(&env).await;
    assert_eq!(config.price_x3, 3 * ONE_USDC);
    assert_eq!(config.ttl_x3_secs, 7 * SECS_PER_DAY);
    assert_eq!(config.price_x5, 5 * ONE_USDC);
    assert_eq!(config.ttl_x5_secs, 15 * SECS_PER_DAY);
    assert_eq!(config.price_x10, 10 * ONE_USDC);
    assert_eq!(config.ttl_x10_secs, 30 * SECS_PER_DAY);
    assert_eq!(config.price_x20, 20 * ONE_USDC);
    assert_eq!(config.ttl_x20_secs, 30 * SECS_PER_DAY);
    assert_eq!(
        config.backend_signer,
        env.backend_ed.verifying_key().to_bytes()
    );
}

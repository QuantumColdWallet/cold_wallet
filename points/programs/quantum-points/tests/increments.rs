//! Acreditación de puntos: límite de 10 por día UTC, reset determinista y
//! rechazo de firmas que no cubren exactamente lo que se ejecuta.

mod common;

use common::*;
use points_core::points::DAILY_LIMIT;
use points_core::tiers::SECS_PER_DAY;
use solana_sdk::instruction::{AccountMeta, Instruction};
use solana_sdk::signature::Signer as _;
use solana_sdk::sysvar;

const BTQ: &str = "tbtq1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";

#[tokio::test]
async fn ten_increments_then_daily_limit() {
    let mut env = setup().await;
    warp_clock(&mut env, T0).await;
    init_counter(&mut env, BTQ).await.unwrap();

    for i in 0..DAILY_LIMIT {
        increment(&mut env, BTQ, 10, [0x01; 32], i as u64)
            .await
            .unwrap_or_else(|e| panic!("incremento {} falló: {:?}", i + 1, e));
    }

    let c = read_counter(&env, BTQ).await.expect("PointCounter");
    assert_eq!(c.points, 10 * DAILY_LIMIT as u64);
    assert_eq!(c.tx_count, DAILY_LIMIT as u64);
    assert_eq!(c.daily_tx_count, DAILY_LIMIT);
    assert_eq!(c.last_reset_day, T0 / SECS_PER_DAY);

    increment(&mut env, BTQ, 10, [0x02; 32], 99)
        .await
        .expect_err("el 11º incremento del día debe fallar");

    let c = read_counter(&env, BTQ).await.expect("PointCounter");
    assert_eq!(c.points, 10 * DAILY_LIMIT as u64, "no suma el rechazado");
    assert_eq!(c.tx_count, DAILY_LIMIT as u64);
}

#[tokio::test]
async fn daily_counter_resets_at_utc_midnight() {
    let mut env = setup().await;
    warp_clock(&mut env, T0).await;
    init_counter(&mut env, BTQ).await.unwrap();

    for i in 0..DAILY_LIMIT {
        increment(&mut env, BTQ, 1, [0x03; 32], i as u64)
            .await
            .unwrap();
    }

    // Medianoche UTC del día siguiente.
    let next_day = (T0 / SECS_PER_DAY + 1) * SECS_PER_DAY;
    warp_clock(&mut env, next_day).await;

    increment(&mut env, BTQ, 1, [0x04; 32], 100).await.unwrap();

    let c = read_counter(&env, BTQ).await.unwrap();
    assert_eq!(c.daily_tx_count, 1, "el contador diario se reinicia");
    assert_eq!(c.last_reset_day, next_day / SECS_PER_DAY);
    assert_eq!(c.tx_count, DAILY_LIMIT as u64 + 1);
    assert_eq!(c.points, DAILY_LIMIT as u64 + 1);
}

#[tokio::test]
async fn increment_without_ed25519_instruction_is_rejected() {
    let mut env = setup().await;
    warp_clock(&mut env, T0).await;
    init_counter(&mut env, BTQ).await.unwrap();

    let counter = counter_pda(&env.program_id, BTQ);
    let data = points_core::ix::increment_points_data(10, [0x05; 32], 1);
    let ix = Instruction {
        program_id: env.program_id,
        accounts: vec![
            AccountMeta::new(env.user.pubkey(), true),
            AccountMeta::new(counter, false),
            AccountMeta::new_readonly(env.config_pda, false),
            AccountMeta::new_readonly(sysvar::instructions::id(), false),
        ],
        data,
    };

    let blockhash = env.ctx.banks_client.get_latest_blockhash().await.unwrap();
    let tx = solana_sdk::transaction::Transaction::new_signed_with_payer(
        &[ix],
        Some(&env.user.pubkey()),
        &[&env.user],
        blockhash,
    );
    env.ctx
        .banks_client
        .process_transaction(tx)
        .await
        .expect_err("sin precompilado Ed25519 no hay acreditación");

    let c = read_counter(&env, BTQ).await.unwrap();
    assert_eq!(c.points, 0);
    assert_eq!(c.tx_count, 0);
}

#[tokio::test]
async fn increment_authorized_for_another_wallet_is_rejected() {
    let mut env = setup().await;
    warp_clock(&mut env, T0).await;
    init_counter(&mut env, BTQ).await.unwrap();

    // Firma válida, pero para otra dirección BTQ.
    let other = "tbtq1zrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr";
    let message = points_core::authz::increment_message(other, 10, &[0x06; 32], 1);
    let auth_ix = ed25519_ix(message.as_bytes(), &env.backend_ed);

    let counter = counter_pda(&env.program_id, BTQ);
    let data = points_core::ix::increment_points_data(10, [0x06; 32], 1);
    let ix = Instruction {
        program_id: env.program_id,
        accounts: vec![
            AccountMeta::new(env.user.pubkey(), true),
            AccountMeta::new(counter, false),
            AccountMeta::new_readonly(env.config_pda, false),
            AccountMeta::new_readonly(sysvar::instructions::id(), false),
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
        .expect_err("el mensaje firmado no coincide con la cuenta");

    assert_eq!(read_counter(&env, BTQ).await.unwrap().points, 0);
}

#[tokio::test]
async fn init_counter_rejects_non_btq_addresses() {
    let mut env = setup().await;
    warp_clock(&mut env, T0).await;

    init_counter(&mut env, "bc1qnotabtqaddress")
        .await
        .expect_err("una dirección que no es P2MR BTQ debe rechazarse");
}

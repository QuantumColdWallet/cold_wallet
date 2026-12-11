//! Límite diario de `increment_points`: 10 por dirección BTQ y día UTC,
//! con el borde de medianoche exacto.
//!
//! Estos tests fijan el borde temporal de forma determinista con el reloj
//! virtual de `ProgramTest` (sin depender del slot ni de la hora real).

mod common;

use common::*;
use points_core::points::DAILY_LIMIT;
use points_core::tiers::SECS_PER_DAY;
use quantum_points::errors::PointsError;
use solana_program_test::BanksClientError;
use solana_sdk::instruction::InstructionError;
use solana_sdk::transaction::TransactionError;

const BTQ: &str = "tbtq1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";

fn daily_limit_code() -> u32 {
    // Anchor: 6000 + índice del variant.
    anchor_lang::error::ERROR_CODE_OFFSET + PointsError::DailyTxLimitReached as u32
}

fn day_start(ts: i64) -> i64 {
    ts.div_euclid(SECS_PER_DAY) * SECS_PER_DAY
}

fn assert_custom(err: BanksClientError, expected: u32) {
    let actual = match err {
        BanksClientError::TransactionError(TransactionError::InstructionError(
            _,
            InstructionError::Custom(code),
        )) => code,
        BanksClientError::SimulationError { err, .. } => match err {
            TransactionError::InstructionError(_, InstructionError::Custom(code)) => code,
            other => panic!("se esperaba Custom({}), llegó {:?}", expected, other),
        },
        other => panic!("se esperaba Custom({}), llegó {:?}", expected, other),
    };
    assert_eq!(actual, expected, "código de error on-chain");
}

#[tokio::test]
async fn eleventh_increment_same_day_fails_with_daily_limit() {
    let mut env = setup().await;
    warp_clock(&mut env, T0).await;
    init_counter(&mut env, BTQ).await.unwrap();

    for i in 0..DAILY_LIMIT {
        increment(&mut env, BTQ, 1, [0x10; 32], i as u64)
            .await
            .unwrap_or_else(|e| panic!("incremento {} falló: {:?}", i + 1, e));
    }

    let err = increment(&mut env, BTQ, 1, [0x11; 32], 999)
        .await
        .expect_err("el 11º incremento del mismo día debe fallar");
    assert_custom(err, daily_limit_code());

    let c = read_counter(&env, BTQ).await.expect("PointCounter");
    assert_eq!(c.daily_tx_count, DAILY_LIMIT, "el rechazado no cuenta");
    assert_eq!(c.tx_count, DAILY_LIMIT as u64);
    assert_eq!(c.points, DAILY_LIMIT as u64);
    assert_eq!(c.last_reset_day, T0.div_euclid(SECS_PER_DAY));
}

#[tokio::test]
async fn boundary_2359_to_0001_resets_the_daily_counter() {
    let mut env = setup().await;

    // 23:59:59 UTC del día D.
    let last_second = day_start(T0) + SECS_PER_DAY - 1;
    warp_clock(&mut env, last_second).await;
    init_counter(&mut env, BTQ).await.unwrap();

    for i in 0..DAILY_LIMIT {
        increment(&mut env, BTQ, 1, [0x20; 32], i as u64)
            .await
            .unwrap_or_else(|e| panic!("incremento {} falló: {:?}", i + 1, e));
    }

    let err = increment(&mut env, BTQ, 1, [0x21; 32], 900)
        .await
        .expect_err("en el mismo segundo ya no caben más");
    assert_custom(err, daily_limit_code());

    // 00:00:01 UTC del día D+1: el contador diario ya se reinició.
    warp_clock(&mut env, last_second + 2).await;
    increment(&mut env, BTQ, 1, [0x22; 32], 901)
        .await
        .expect("el primer incremento del día siguiente debe pasar");

    let c = read_counter(&env, BTQ).await.expect("PointCounter");
    assert_eq!(c.daily_tx_count, 1);
    assert_eq!(c.last_reset_day, last_second.div_euclid(SECS_PER_DAY) + 1);
    assert_eq!(c.tx_count, DAILY_LIMIT as u64 + 1);
    assert_eq!(c.points, DAILY_LIMIT as u64 + 1);
}

#[tokio::test]
async fn ten_increments_on_two_consecutive_days_are_all_accepted() {
    let mut env = setup().await;
    let day1 = day_start(T0) + 3_600;
    init_counter(&mut env, BTQ).await.unwrap();

    warp_clock(&mut env, day1).await;
    for i in 0..DAILY_LIMIT {
        increment(&mut env, BTQ, 2, [0x30; 32], i as u64)
            .await
            .unwrap_or_else(|e| panic!("día 1, incremento {}: {:?}", i + 1, e));
    }

    warp_clock(&mut env, day1 + SECS_PER_DAY).await;
    for i in 0..DAILY_LIMIT {
        increment(&mut env, BTQ, 2, [0x31; 32], 100 + i as u64)
            .await
            .unwrap_or_else(|e| panic!("día 2, incremento {}: {:?}", i + 1, e));
    }

    let c = read_counter(&env, BTQ).await.expect("PointCounter");
    assert_eq!(c.daily_tx_count, DAILY_LIMIT);
    assert_eq!(c.tx_count, 2 * DAILY_LIMIT as u64);
    assert_eq!(c.points, 2 * DAILY_LIMIT as u64 * 2);
    assert_eq!(c.last_reset_day, day1.div_euclid(SECS_PER_DAY) + 1);
}

//! Rotación de la clave Ed25519 del backend: atómica e inmediata.
//!
//! `update_backend_signer` cambia `Config.backend_signer`; cualquier
//! autorización firmada con la clave anterior deja de valer en la siguiente
//! transacción. Las compras en vuelo caducan con el challenge (600 s).

mod common;

use common::*;
use ed25519_dalek::SigningKey;
use quantum_points::errors::PointsError;
use solana_program_test::BanksClientError;
use solana_sdk::instruction::{AccountMeta, Instruction, InstructionError};
use solana_sdk::signature::Signer as _;
use solana_sdk::transaction::{Transaction, TransactionError};

const BTQ: &str = "tbtq1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";

fn error_code(variant: u32) -> u32 {
    anchor_lang::error::ERROR_CODE_OFFSET + variant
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
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn rotation_invalidates_old_key_authorizations() {
    let mut env = setup().await;
    warp_clock(&mut env, T0).await;
    init_counter(&mut env, BTQ).await.unwrap();

    // Compra inicial con la clave original (0x42).
    purchase(&mut env, BTQ, 3, [0x01; 32], 1)
        .await
        .expect("compra con la clave original");

    // Rotación (admin) a una clave nueva.
    let new_backend = SigningKey::from_bytes(&[0x77u8; 32]);
    rotate_backend_signer(&mut env, new_backend.verifying_key().to_bytes())
        .await
        .expect("el admin rota la clave");
    assert_eq!(
        read_config(&env).await.backend_signer,
        new_backend.verifying_key().to_bytes()
    );

    // La clave vieja ya no puede autorizar ninguna compra.
    let old_backend = env.backend_ed.clone();
    let err = purchase_signed(&mut env, BTQ, 5, [0x02; 32], 2, &old_backend)
        .await
        .expect_err("la clave vieja debe quedar invalidada");
    assert_custom(err, error_code(PointsError::UnauthorizedSigner as u32));

    // La nueva sí (upgrade x3 → x5).
    purchase_signed(&mut env, BTQ, 5, [0x03; 32], 3, &new_backend)
        .await
        .expect("compra con la clave nueva");
    let record = read_multiplier(&env, BTQ).await.expect("MultiplierRecord");
    assert_eq!(record.multiplier, 5);
}

#[tokio::test]
async fn only_admin_can_rotate_the_signer() {
    let mut env = setup().await;
    warp_clock(&mut env, T0).await;

    let data = points_core::ix::update_backend_signer_data([0x99u8; 32]);
    let ix = Instruction {
        program_id: env.program_id,
        accounts: vec![
            AccountMeta::new(env.user.pubkey(), true),
            AccountMeta::new(env.config_pda, false),
        ],
        data,
    };
    let blockhash = env.ctx.banks_client.get_latest_blockhash().await.unwrap();
    let tx = Transaction::new_signed_with_payer(
        &[ix],
        Some(&env.user.pubkey()),
        &[&env.user],
        blockhash,
    );
    let err = env
        .ctx
        .banks_client
        .process_transaction(tx)
        .await
        .expect_err("un usuario no puede rotar la clave");
    assert_custom(err, error_code(PointsError::Unauthorized as u32));

    // La config sigue con la clave original.
    assert_eq!(
        read_config(&env).await.backend_signer,
        env.backend_ed.verifying_key().to_bytes()
    );
}

//! Infraestructura de tests `ProgramTest`: programa cargado nativamente, USDC
//! real (SPL Token, no mock), reloj virtual y helpers de firma Ed25519.
//!
//! No se usa `anchor test` (que compila a BPF): `processor!` ejecuta el mismo
//! `entry` del programa en host, así que las cuentas, los CPI y los sysvars se
//! comportan igual y los tests corren en segundos.

#![allow(dead_code)]

use anchor_lang::solana_program::account_info::AccountInfo;
use anchor_lang::AccountDeserialize;
use ed25519_dalek::{Signer as _, SigningKey};
use points_core::tiers::{ONE_USDC, SECS_PER_DAY};
use solana_program_test::{processor, BanksClientError, ProgramTest, ProgramTestContext};
use solana_sdk::{
    clock::Clock,
    instruction::{AccountMeta, Instruction},
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    sysvar,
    transaction::Transaction,
};
use solana_system_interface::instruction as system_instruction;
use std::str::FromStr;

pub use quantum_points::state::{Config, MultiplierRecord, PointCounter};

pub const USDC_DECIMALS: u8 = 6;
pub const PRICE_X3: u64 = 3 * ONE_USDC;
pub const TTL_X3_SECS: i64 = 7 * SECS_PER_DAY;
pub const PRICE_X5: u64 = 5 * ONE_USDC;
pub const TTL_X5_SECS: i64 = 15 * SECS_PER_DAY;
pub const PRICE_X10: u64 = 10 * ONE_USDC;
pub const TTL_X10_SECS: i64 = 30 * SECS_PER_DAY;
pub const PRICE_X20: u64 = 20 * ONE_USDC;
pub const TTL_X20_SECS: i64 = 30 * SECS_PER_DAY;

/// 2026-01-01T00:00:00Z
pub const T0: i64 = 1_767_225_600;

/// Adaptador de firmas: `ProgramTest` pide tiempos de vida independientes para
/// la lista y el elemento, mientras que el `entry` de Anchor los unifica
/// (`&'info [AccountInfo<'info>]`). Es la única forma de satisfacer `Processor`
/// sin cargar el .so por el loader BPF.
///
/// SAFETY: solo se relaja la vida del slice; `AccountInfo` es invariante en su
/// lifetime, pero el runtime garantiza que las cuentas siguen vivas durante
/// toda la llamada y `entry` no las retiene ni las devuelve.
fn entry_adapter(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> anchor_lang::solana_program::entrypoint::ProgramResult {
    let accounts: &[AccountInfo] =
        unsafe { core::mem::transmute::<&[AccountInfo<'_>], &[AccountInfo<'_>]>(accounts) };
    quantum_points::entry(program_id, accounts, data)
}

pub struct TestEnv {
    pub program_id: Pubkey,
    pub ctx: ProgramTestContext,
    pub admin: Keypair,
    pub backend_ed: SigningKey,
    pub user: Keypair,
    pub usdc_mint: Pubkey,
    pub user_usdc_ata: Pubkey,
    pub treasury_authority: Pubkey,
    pub treasury_usdc_ata: Pubkey,
    pub config_pda: Pubkey,
}

fn ed25519_program_id() -> Pubkey {
    Pubkey::from_str("Ed25519SigVerify111111111111111111111111111").unwrap()
}

/// Instrucción del precompilado que el programa valida por introspección.
pub fn ed25519_ix(message: &[u8], backend: &SigningKey) -> Instruction {
    use ed25519_dalek::Verifier as _;
    let signature = backend.sign(message);
    // Sanity: la firma que enviamos es la que corresponde.
    backend
        .verifying_key()
        .verify(message, &signature)
        .expect("firma Ed25519 de test");

    let data = points_core::authz::build_ed25519_ix_data(
        message,
        &signature.to_bytes(),
        &backend.verifying_key().to_bytes(),
    )
    .unwrap();

    Instruction {
        program_id: ed25519_program_id(),
        accounts: vec![],
        data,
    }
}

pub async fn setup() -> TestEnv {
    let program_id = quantum_points::id();
    let mut pt = ProgramTest::new("quantum_points", program_id, processor!(entry_adapter));
    pt.set_compute_max_units(400_000);

    let ctx = pt.start_with_context().await;

    let admin = Keypair::new();
    let backend_ed = SigningKey::from_bytes(&[0x42u8; 32]);
    let user = Keypair::new();

    for kp in [&admin, &user] {
        let ix = system_instruction::transfer(&ctx.payer.pubkey(), &kp.pubkey(), 10_000_000_000);
        let tx = Transaction::new_signed_with_payer(
            &[ix],
            Some(&ctx.payer.pubkey()),
            &[&ctx.payer],
            ctx.last_blockhash,
        );
        ctx.banks_client.process_transaction(tx).await.unwrap();
    }

    // Mint USDC (SPL Token clásico).
    let usdc_mint = Keypair::new();
    let rent = ctx.banks_client.get_rent().await.unwrap();
    let mint_rent = rent.minimum_balance(spl_token::state::Mint::LEN);
    let create_mint = system_instruction::create_account(
        &ctx.payer.pubkey(),
        &usdc_mint.pubkey(),
        mint_rent,
        spl_token::state::Mint::LEN as u64,
        &spl_token::id(),
    );
    let init_mint = spl_token::instruction::initialize_mint(
        &spl_token::id(),
        &usdc_mint.pubkey(),
        &ctx.payer.pubkey(),
        None,
        USDC_DECIMALS,
    )
    .unwrap();
    let tx = Transaction::new_signed_with_payer(
        &[create_mint, init_mint],
        Some(&ctx.payer.pubkey()),
        &[&ctx.payer, &usdc_mint],
        ctx.last_blockhash,
    );
    ctx.banks_client.process_transaction(tx).await.unwrap();

    // Tesorería: ATA cuyo owner es el PDA.
    let (treasury_authority, _) =
        Pubkey::find_program_address(&[quantum_points::TREASURY_AUTHORITY_SEED], &program_id);
    let treasury_usdc_ata = spl_associated_token_account::get_associated_token_address(
        &treasury_authority,
        &usdc_mint.pubkey(),
    );
    let create_treasury =
        spl_associated_token_account::instruction::create_associated_token_account(
            &ctx.payer.pubkey(),
            &treasury_authority,
            &usdc_mint.pubkey(),
            &spl_token::id(),
        );
    let tx = Transaction::new_signed_with_payer(
        &[create_treasury],
        Some(&ctx.payer.pubkey()),
        &[&ctx.payer],
        ctx.last_blockhash,
    );
    ctx.banks_client.process_transaction(tx).await.unwrap();

    // ATA del usuario.
    let user_usdc_ata = spl_associated_token_account::get_associated_token_address(
        &user.pubkey(),
        &usdc_mint.pubkey(),
    );
    let create_user_ata =
        spl_associated_token_account::instruction::create_associated_token_account(
            &ctx.payer.pubkey(),
            &user.pubkey(),
            &usdc_mint.pubkey(),
            &spl_token::id(),
        );
    let tx = Transaction::new_signed_with_payer(
        &[create_user_ata],
        Some(&ctx.payer.pubkey()),
        &[&ctx.payer],
        ctx.last_blockhash,
    );
    ctx.banks_client.process_transaction(tx).await.unwrap();

    // 100 USDC al usuario.
    let mint_to = spl_token::instruction::mint_to(
        &spl_token::id(),
        &usdc_mint.pubkey(),
        &user_usdc_ata,
        &ctx.payer.pubkey(),
        &[],
        100 * ONE_USDC,
    )
    .unwrap();
    let tx = Transaction::new_signed_with_payer(
        &[mint_to],
        Some(&ctx.payer.pubkey()),
        &[&ctx.payer],
        ctx.last_blockhash,
    );
    ctx.banks_client.process_transaction(tx).await.unwrap();

    // initialize_config con la tabla por defecto.
    let (config_pda, _) = Pubkey::find_program_address(&[quantum_points::CONFIG_SEED], &program_id);
    let data = points_core::ix::initialize_config_data(
        backend_ed.verifying_key().to_bytes(),
        usdc_mint.pubkey().to_bytes(),
        treasury_usdc_ata.to_bytes(),
        PRICE_X3,
        TTL_X3_SECS,
        PRICE_X5,
        TTL_X5_SECS,
        PRICE_X10,
        TTL_X10_SECS,
        PRICE_X20,
        TTL_X20_SECS,
    );
    let ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(config_pda, false),
            AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
        ],
        data,
    };
    let tx = Transaction::new_signed_with_payer(
        &[ix],
        Some(&admin.pubkey()),
        &[&admin],
        ctx.last_blockhash,
    );
    ctx.banks_client.process_transaction(tx).await.unwrap();

    TestEnv {
        program_id,
        ctx,
        admin,
        backend_ed,
        user,
        usdc_mint: usdc_mint.pubkey(),
        user_usdc_ata,
        treasury_authority,
        treasury_usdc_ata,
        config_pda,
    }
}

/// Fija `unix_timestamp` exacto (determinista, sin depender del slot).
pub async fn warp_clock(env: &mut TestEnv, unix_timestamp: i64) {
    let mut clock: Clock = env.ctx.banks_client.get_sysvar::<Clock>().await.unwrap();
    clock.unix_timestamp = unix_timestamp;
    env.ctx.set_sysvar(&clock);
}

pub fn multiplier_pda(program_id: &Pubkey, btq_address: &str) -> Pubkey {
    let hash = points_core::record::hash_btq_address(btq_address);
    Pubkey::find_program_address(
        &[quantum_points::MULTIPLIER_SEED, hash.as_ref()],
        program_id,
    )
    .0
}

pub fn counter_pda(program_id: &Pubkey, btq_address: &str) -> Pubkey {
    let hash = points_core::record::hash_btq_address(btq_address);
    Pubkey::find_program_address(&[quantum_points::COUNTER_SEED, hash.as_ref()], program_id).0
}

/// Ejecuta `init_counter` para una dirección BTQ.
pub async fn init_counter(env: &mut TestEnv, btq_address: &str) -> Result<(), BanksClientError> {
    let counter = counter_pda(&env.program_id, btq_address);
    let data = points_core::ix::init_counter_data(
        btq_address,
        points_core::record::hash_btq_address(btq_address),
    );
    let ix = Instruction {
        program_id: env.program_id,
        accounts: vec![
            AccountMeta::new(env.user.pubkey(), true),
            AccountMeta::new(counter, false),
            AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
        ],
        data,
    };
    send(env, &[ix]).await
}

/// Compra completa: `[Ed25519SigVerify, purchase_multiplier]`.
pub async fn purchase(
    env: &mut TestEnv,
    btq_address: &str,
    multiplier: u8,
    challenge: [u8; 32],
    nonce: u64,
) -> Result<(), BanksClientError> {
    let backend = env.backend_ed.clone();
    purchase_signed(env, btq_address, multiplier, challenge, nonce, &backend).await
}

/// Compra firmada por una clave concreta (para probar la rotación).
pub async fn purchase_signed(
    env: &mut TestEnv,
    btq_address: &str,
    multiplier: u8,
    challenge: [u8; 32],
    nonce: u64,
    backend: &SigningKey,
) -> Result<(), BanksClientError> {
    let message =
        points_core::authz::purchase_authorized_message(btq_address, multiplier, &challenge, nonce);
    let auth_ix = ed25519_ix(message.as_bytes(), backend);

    let hash = points_core::record::hash_btq_address(btq_address);
    let record = multiplier_pda(&env.program_id, btq_address);
    let data =
        points_core::ix::purchase_multiplier_data(btq_address, hash, multiplier, challenge, nonce);

    let ix = Instruction {
        program_id: env.program_id,
        accounts: vec![
            AccountMeta::new(env.user.pubkey(), true),
            AccountMeta::new_readonly(env.config_pda, false),
            AccountMeta::new_readonly(env.usdc_mint, false),
            AccountMeta::new(env.user_usdc_ata, false),
            AccountMeta::new(env.treasury_usdc_ata, false),
            AccountMeta::new_readonly(env.treasury_authority, false),
            AccountMeta::new(record, false),
            AccountMeta::new_readonly(sysvar::instructions::id(), false),
            AccountMeta::new_readonly(spl_token::id(), false),
            AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
        ],
        data,
    };
    send(env, &[auth_ix, ix]).await
}

/// Acredita una transacción: `[Ed25519SigVerify, increment_points]`.
pub async fn increment(
    env: &mut TestEnv,
    btq_address: &str,
    points: u64,
    ip: [u8; 32],
    nonce: u64,
) -> Result<(), BanksClientError> {
    let message = points_core::authz::increment_message(btq_address, points, &ip, nonce);
    let auth_ix = ed25519_ix(message.as_bytes(), &env.backend_ed);

    let counter = counter_pda(&env.program_id, btq_address);
    let data = points_core::ix::increment_points_data(points, ip, nonce);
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
    send(env, &[auth_ix, ix]).await
}

async fn send(env: &mut TestEnv, ixs: &[Instruction]) -> Result<(), BanksClientError> {
    let blockhash = env.ctx.banks_client.get_latest_blockhash().await.unwrap();
    let tx =
        Transaction::new_signed_with_payer(ixs, Some(&env.user.pubkey()), &[&env.user], blockhash);
    env.ctx.banks_client.process_transaction(tx).await
}

pub async fn read_config(env: &TestEnv) -> Config {
    let acc = env
        .ctx
        .banks_client
        .get_account(env.config_pda)
        .await
        .unwrap()
        .expect("config existe");
    Config::try_deserialize(&mut acc.data.as_slice()).unwrap()
}

pub async fn read_multiplier(env: &TestEnv, btq_address: &str) -> Option<MultiplierRecord> {
    let pda = multiplier_pda(&env.program_id, btq_address);
    let acc = env.ctx.banks_client.get_account(pda).await.ok()??;
    MultiplierRecord::try_deserialize(&mut acc.data.as_slice()).ok()
}

pub async fn read_counter(env: &TestEnv, btq_address: &str) -> Option<PointCounter> {
    let pda = counter_pda(&env.program_id, btq_address);
    let acc = env.ctx.banks_client.get_account(pda).await.ok()??;
    PointCounter::try_deserialize(&mut acc.data.as_slice()).ok()
}

pub async fn usdc_balance(env: &TestEnv, ata: &Pubkey) -> u64 {
    let acc = env
        .ctx
        .banks_client
        .get_account(*ata)
        .await
        .unwrap()
        .unwrap();
    spl_token::state::Account::unpack(&acc.data).unwrap().amount
}

/// Rota la clave del backend (solo admin). Las autorizaciones firmadas con la
/// clave anterior dejan de valer de inmediato.
pub async fn rotate_backend_signer(
    env: &mut TestEnv,
    new_signer: [u8; 32],
) -> Result<(), BanksClientError> {
    let data = points_core::ix::update_backend_signer_data(new_signer);
    let ix = Instruction {
        program_id: env.program_id,
        accounts: vec![
            AccountMeta::new(env.admin.pubkey(), true),
            AccountMeta::new(env.config_pda, false),
        ],
        data,
    };
    let blockhash = env.ctx.banks_client.get_latest_blockhash().await.unwrap();
    let tx = Transaction::new_signed_with_payer(
        &[ix],
        Some(&env.admin.pubkey()),
        &[&env.admin],
        blockhash,
    );
    env.ctx.banks_client.process_transaction(tx).await
}

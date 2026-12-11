//! Quantum Points — contador por transacción + multiplicadores x3/x5/x10/x20
//! pagados en USDC.
//!
//! El programa es deliberadamente fino: valida cuentas, verifica la firma
//! Ed25519 del backend por introspección y hace el CPI de USDC. **Todas** las
//! reglas (tiers, TTL, no acumulación, no degradación, antirreplay, límite
//! diario, puntos efectivos) viven en `points_core`, el mismo crate que corre
//! en los tests de host. Así no hay dos implementaciones que puedan divergir.
//!
//! Nota: este programa **no** modifica la cartera. Lee la dirección BTQ pública
//! y el `sha256` de esa dirección; no deriva claves ni toca seeds.

// Anchor 0.31 genera, dentro de `#[program]`, una llamada a
// `AccountInfo::realloc` que Solana 2.3 ya marca como deprecada. Es código del
// macro (no nuestro) y no se puede sustituir sin cambiar de versión de Anchor;
// se silencia solo aquí para que los warnings propios sigan siendo visibles.
#![allow(deprecated)]

use anchor_lang::prelude::*;
use anchor_lang::solana_program::sysvar::instructions::ID as IX_SYSVAR_ID;
use anchor_spl::token_interface::{
    transfer_checked, Mint, TokenAccount, TokenInterface, TransferChecked,
};

mod ed25519;
pub mod errors;
mod events;
pub mod state;

use ed25519::verify_previous_ix;
use errors::PointsError;
use events::{PointsIncremented, PurchaseAttestation};
use state::{Config, MultiplierRecord, PointCounter};

declare_id!("GqoG6pzkAPqDejVP6q3iH9xpVNrd1Mut4YrmKaX8rARb");

pub const CONFIG_SEED: &[u8] = b"config";
pub const COUNTER_SEED: &[u8] = b"points";
pub const MULTIPLIER_SEED: &[u8] = b"multiplier";
pub const TREASURY_AUTHORITY_SEED: &[u8] = b"treasury_authority";

#[program]
pub mod quantum_points {
    use super::*;

    /// Crea la configuración global. Solo puede ejecutarse una vez.
    #[allow(clippy::too_many_arguments)]
    pub fn initialize_config(
        ctx: Context<InitializeConfig>,
        backend_signer: [u8; 32],
        usdc_mint: Pubkey,
        treasury_usdc_ata: Pubkey,
        price_x3: u64,
        ttl_x3_secs: i64,
        price_x5: u64,
        ttl_x5_secs: i64,
        price_x10: u64,
        ttl_x10_secs: i64,
        price_x20: u64,
        ttl_x20_secs: i64,
    ) -> Result<()> {
        let table = points_core::TierTable {
            price_x3,
            ttl_x3_secs,
            price_x5,
            ttl_x5_secs,
            price_x10,
            ttl_x10_secs,
            price_x20,
            ttl_x20_secs,
        };
        table
            .validate()
            .map_err(|_| error!(PointsError::InvalidTierTable))?;

        let config = &mut ctx.accounts.config;
        config.admin = ctx.accounts.admin.key();
        config.backend_signer = backend_signer;
        config.usdc_mint = usdc_mint;
        config.treasury_usdc_ata = treasury_usdc_ata;
        config.price_x3 = price_x3;
        config.ttl_x3_secs = ttl_x3_secs;
        config.price_x5 = price_x5;
        config.ttl_x5_secs = ttl_x5_secs;
        config.price_x10 = price_x10;
        config.ttl_x10_secs = ttl_x10_secs;
        config.price_x20 = price_x20;
        config.ttl_x20_secs = ttl_x20_secs;
        config.bump = ctx.bumps.config;
        Ok(())
    }

    /// Cambia precios y TTL. No afecta a multiplicadores ya comprados.
    #[allow(clippy::too_many_arguments)]
    pub fn update_prices(
        ctx: Context<UpdateConfig>,
        price_x3: u64,
        ttl_x3_secs: i64,
        price_x5: u64,
        ttl_x5_secs: i64,
        price_x10: u64,
        ttl_x10_secs: i64,
        price_x20: u64,
        ttl_x20_secs: i64,
    ) -> Result<()> {
        let table = points_core::TierTable {
            price_x3,
            ttl_x3_secs,
            price_x5,
            ttl_x5_secs,
            price_x10,
            ttl_x10_secs,
            price_x20,
            ttl_x20_secs,
        };
        table
            .validate()
            .map_err(|_| error!(PointsError::InvalidTierTable))?;

        let config = &mut ctx.accounts.config;
        config.price_x3 = price_x3;
        config.ttl_x3_secs = ttl_x3_secs;
        config.price_x5 = price_x5;
        config.ttl_x5_secs = ttl_x5_secs;
        config.price_x10 = price_x10;
        config.ttl_x10_secs = ttl_x10_secs;
        config.price_x20 = price_x20;
        config.ttl_x20_secs = ttl_x20_secs;
        Ok(())
    }

    /// Rota la clave Ed25519 del backend. Invalida autorizaciones pendientes.
    pub fn update_backend_signer(ctx: Context<UpdateConfig>, new_signer: [u8; 32]) -> Result<()> {
        ctx.accounts.config.backend_signer = new_signer;
        Ok(())
    }

    /// Crea el contador de una dirección BTQ (una vez por wallet).
    ///
    /// `btq_hash` es `sha256(btq_address)`: se pasa como argumento porque una
    /// dirección P2MR (~58 B) excede el máximo de 32 B por semilla de PDA.
    pub fn init_counter(
        ctx: Context<InitCounter>,
        btq_address: String,
        btq_hash: [u8; 32],
    ) -> Result<()> {
        require!(
            points_core::p2mr::is_plausible_address(&btq_address),
            PointsError::InvalidAddress
        );
        require!(
            points_core::record::hash_btq_address(&btq_address) == btq_hash,
            PointsError::AddressHashMismatch
        );

        let counter = &mut ctx.accounts.counter;
        counter.authority = ctx.accounts.authority.key();
        counter.btq_address = btq_address;
        counter.points = 0;
        counter.tx_count = 0;
        counter.last_reset_day = 0;
        counter.daily_tx_count = 0;
        counter.last_ip_commitment = [0u8; 32];
        counter.bump = ctx.bumps.counter;
        Ok(())
    }

    /// Acredita una transacción. Requiere la firma Ed25519 del backend sobre
    /// `increment:{btq}:{points}:{ip_commitment_hex}:{nonce}`.
    pub fn increment_points(
        ctx: Context<IncrementPoints>,
        points: u64,
        ip_commitment: [u8; 32],
        nonce: u64,
    ) -> Result<()> {
        let message = points_core::authz::increment_message(
            &ctx.accounts.counter.btq_address,
            points,
            &ip_commitment,
            nonce,
        );
        verify_previous_ix(
            &ctx.accounts.instruction_sysvar.to_account_info(),
            &ctx.accounts.config.backend_signer,
            message.as_bytes(),
        )?;

        let now = Clock::get()?.unix_timestamp;

        let mut view = points_core::points::CounterView {
            points: ctx.accounts.counter.points,
            tx_count: ctx.accounts.counter.tx_count,
            last_reset_day: ctx.accounts.counter.last_reset_day,
            daily_tx_count: ctx.accounts.counter.daily_tx_count,
        };
        points_core::points::credit(&mut view, points, now).map_err(PointsError::from)?;

        let counter = &mut ctx.accounts.counter;
        counter.points = view.points;
        counter.tx_count = view.tx_count;
        counter.last_reset_day = view.last_reset_day;
        counter.daily_tx_count = view.daily_tx_count;
        counter.last_ip_commitment = ip_commitment;

        emit!(PointsIncremented {
            btq_address: counter.btq_address.clone(),
            points,
            total_points: view.points,
            tx_count: view.tx_count,
            day_utc: view.last_reset_day,
            daily_tx_count: view.daily_tx_count,
            ip_commitment,
            nonce,
        });
        Ok(())
    }

    /// Compra o renueva un multiplicador pagando USDC.
    ///
    /// Requiere la firma Ed25519 del backend sobre
    /// `purchase_authorized:{btq}:{multiplier}:{challenge_hex}:{nonce}`, que el
    /// backend solo emite tras verificar la firma ML-DSA-87 de la cold wallet.
    #[allow(clippy::too_many_arguments)]
    pub fn purchase_multiplier(
        ctx: Context<PurchaseMultiplier>,
        btq_address: String,
        btq_hash: [u8; 32],
        multiplier: u8,
        challenge_hex: [u8; 32],
        nonce: u64,
    ) -> Result<()> {
        // 1. La semilla del PDA debe corresponder a la dirección reclamada.
        require!(
            points_core::record::hash_btq_address(&btq_address) == btq_hash,
            PointsError::AddressHashMismatch
        );

        // 2. Autorización del backend (Ed25519, instrucción anterior).
        let message = points_core::authz::purchase_authorized_message(
            &btq_address,
            multiplier,
            &challenge_hex,
            nonce,
        );
        verify_previous_ix(
            &ctx.accounts.instruction_sysvar.to_account_info(),
            &ctx.accounts.config.backend_signer,
            message.as_bytes(),
        )?;

        // 3. Reglas de negocio (mismo código que los tests de host).
        let config = &ctx.accounts.config;
        let now = Clock::get()?.unix_timestamp;
        let plan = points_core::purchase::plan_purchase(
            Some(&ctx.accounts.multiplier_record.record_view()),
            &config.tier_table(),
            &points_core::purchase::PurchaseRequest {
                multiplier,
                challenge_hex,
                nonce,
            },
            now,
        )
        .map_err(PointsError::from)?;

        // 4. Mint y tesorería declarados deben ser los de la configuración.
        require_keys_eq!(
            ctx.accounts.usdc_mint.key(),
            config.usdc_mint,
            PointsError::UsdcMintMismatch
        );
        require_keys_eq!(
            ctx.accounts.treasury_usdc_ata.key(),
            config.treasury_usdc_ata,
            PointsError::TreasuryMismatch
        );

        // 5. Cobro.
        let cpi_accounts = TransferChecked {
            from: ctx.accounts.user_usdc_ata.to_account_info(),
            mint: ctx.accounts.usdc_mint.to_account_info(),
            to: ctx.accounts.treasury_usdc_ata.to_account_info(),
            authority: ctx.accounts.user.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), cpi_accounts);
        transfer_checked(cpi_ctx, plan.amount_paid, ctx.accounts.usdc_mint.decimals)?;

        // 6. Estado.
        let record = &mut ctx.accounts.multiplier_record;
        record.btq_address = btq_address.clone();
        record.multiplier = plan.multiplier;
        record.purchased_at = plan.purchased_at;
        record.expires_at = plan.expires_at;
        record.amount_paid = plan.amount_paid;
        record.last_challenge_hex = plan.last_challenge_hex;
        record.bump = ctx.bumps.multiplier_record;

        emit!(PurchaseAttestation {
            btq_address,
            multiplier: plan.multiplier,
            challenge_hex,
            nonce,
            amount_paid_usdc_units: plan.amount_paid,
            purchased_at: plan.purchased_at,
            expires_at: plan.expires_at,
            extended: plan.extended,
            backend_signer: config.backend_signer,
        });
        Ok(())
    }

    /// Retira USDC de la tesorería a la ATA del admin.
    pub fn withdraw_treasury(ctx: Context<WithdrawTreasury>, amount: u64) -> Result<()> {
        require!(amount > 0, PointsError::ZeroAmount);

        let seeds: &[&[u8]] = &[TREASURY_AUTHORITY_SEED, &[ctx.bumps.treasury_authority]];
        let signer_seeds: &[&[&[u8]]] = &[seeds];

        let cpi_accounts = TransferChecked {
            from: ctx.accounts.treasury_usdc_ata.to_account_info(),
            mint: ctx.accounts.usdc_mint.to_account_info(),
            to: ctx.accounts.admin_usdc_ata.to_account_info(),
            authority: ctx.accounts.treasury_authority.to_account_info(),
        };
        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            cpi_accounts,
            signer_seeds,
        );
        transfer_checked(cpi_ctx, amount, ctx.accounts.usdc_mint.decimals)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Contextos
// ---------------------------------------------------------------------------

#[derive(Accounts)]
pub struct InitializeConfig<'info> {
    #[account(mut)]
    pub admin: Signer<'info>,
    #[account(
        init,
        payer = admin,
        space = 8 + Config::LEN,
        seeds = [CONFIG_SEED],
        bump
    )]
    pub config: Account<'info, Config>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct UpdateConfig<'info> {
    #[account(mut)]
    pub admin: Signer<'info>,
    #[account(
        mut,
        seeds = [CONFIG_SEED],
        bump = config.bump,
        has_one = admin @ PointsError::Unauthorized
    )]
    pub config: Account<'info, Config>,
}

#[derive(Accounts)]
#[instruction(btq_address: String, btq_hash: [u8; 32])]
pub struct InitCounter<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(
        init,
        payer = authority,
        space = 8 + PointCounter::LEN,
        seeds = [COUNTER_SEED, btq_hash.as_ref()],
        bump
    )]
    pub counter: Account<'info, PointCounter>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct IncrementPoints<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority @ PointsError::Unauthorized)]
    pub counter: Account<'info, PointCounter>,
    #[account(seeds = [CONFIG_SEED], bump = config.bump)]
    pub config: Account<'info, Config>,
    /// CHECK: sysvar de instrucciones, validado por dirección.
    #[account(address = IX_SYSVAR_ID)]
    pub instruction_sysvar: UncheckedAccount<'info>,
}

#[derive(Accounts)]
#[instruction(btq_address: String, btq_hash: [u8; 32], multiplier: u8, challenge_hex: [u8; 32], nonce: u64)]
pub struct PurchaseMultiplier<'info> {
    #[account(mut)]
    pub user: Signer<'info>,

    #[account(seeds = [CONFIG_SEED], bump = config.bump)]
    pub config: Account<'info, Config>,

    pub usdc_mint: InterfaceAccount<'info, Mint>,

    #[account(
        mut,
        token::mint = usdc_mint,
        token::authority = user,
    )]
    pub user_usdc_ata: InterfaceAccount<'info, TokenAccount>,

    #[account(
        mut,
        token::mint = usdc_mint,
        token::authority = treasury_authority,
        address = config.treasury_usdc_ata,
    )]
    pub treasury_usdc_ata: InterfaceAccount<'info, TokenAccount>,

    /// CHECK: PDA que firma los CPIs de la tesorería.
    #[account(seeds = [TREASURY_AUTHORITY_SEED], bump)]
    pub treasury_authority: UncheckedAccount<'info>,

    #[account(
        init_if_needed,
        payer = user,
        space = 8 + MultiplierRecord::LEN,
        seeds = [MULTIPLIER_SEED, btq_hash.as_ref()],
        bump
    )]
    pub multiplier_record: Account<'info, MultiplierRecord>,

    /// CHECK: sysvar de instrucciones, validado por dirección.
    #[account(address = IX_SYSVAR_ID)]
    pub instruction_sysvar: UncheckedAccount<'info>,

    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct WithdrawTreasury<'info> {
    #[account(mut)]
    pub admin: Signer<'info>,

    #[account(seeds = [CONFIG_SEED], bump = config.bump, has_one = admin @ PointsError::Unauthorized)]
    pub config: Account<'info, Config>,

    pub usdc_mint: InterfaceAccount<'info, Mint>,

    #[account(
        mut,
        token::mint = usdc_mint,
        token::authority = treasury_authority,
        address = config.treasury_usdc_ata,
    )]
    pub treasury_usdc_ata: InterfaceAccount<'info, TokenAccount>,

    #[account(
        mut,
        token::mint = usdc_mint,
        token::authority = admin,
    )]
    pub admin_usdc_ata: InterfaceAccount<'info, TokenAccount>,

    /// CHECK: PDA que firma los CPIs.
    #[account(seeds = [TREASURY_AUTHORITY_SEED], bump)]
    pub treasury_authority: UncheckedAccount<'info>,

    pub token_program: Interface<'info, TokenInterface>,
}

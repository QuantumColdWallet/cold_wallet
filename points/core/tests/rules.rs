//! Reglas del programa de puntos: precio/TTL por tier, compra, puntos, layout
//! de cuentas, autorizaciones Ed25519 y derivación P2MR.
//!
//! Estos tests son la especificación ejecutable: el programa on-chain delega en
//! este mismo crate, así que lo que se verifica aquí es lo que corre en Solana.

use points_core::authz;
use points_core::p2mr;
use points_core::points::{self, CounterView, CreditError, DAILY_LIMIT};
use points_core::purchase::{plan_purchase, PurchaseError, PurchaseRequest, RecordView};
use points_core::record::{self, Record, ACCOUNT_LEN};
use points_core::tiers::{TierError, TierTable, ONE_USDC, SECS_PER_DAY};

const BTQ: &str = "tbtq1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
const T0: i64 = 1_767_225_600; // 2026-01-01T00:00:00Z

fn req(multiplier: u8, challenge: u8, nonce: u64) -> PurchaseRequest {
    PurchaseRequest {
        multiplier,
        challenge_hex: [challenge; 32],
        nonce,
    }
}

fn active(multiplier: u8, expires_at: i64, challenge: u8) -> RecordView {
    RecordView {
        multiplier,
        purchased_at: T0,
        expires_at,
        amount_paid: 0,
        last_challenge_hex: [challenge; 32],
    }
}

// ---------------------------------------------------------------------------
// Tiers
// ---------------------------------------------------------------------------

#[test]
fn default_table_matches_published_prices_and_ttls() {
    let t = TierTable::DEFAULT;
    let x3 = t.tier(3).unwrap();
    assert_eq!(x3.price_usdc_units, 3 * ONE_USDC);
    assert_eq!(x3.ttl_secs, 7 * SECS_PER_DAY);

    let x5 = t.tier(5).unwrap();
    assert_eq!(x5.price_usdc_units, 5 * ONE_USDC);
    assert_eq!(x5.ttl_secs, 15 * SECS_PER_DAY);

    let x10 = t.tier(10).unwrap();
    assert_eq!(x10.price_usdc_units, 10 * ONE_USDC);
    assert_eq!(x10.ttl_secs, 30 * SECS_PER_DAY);

    let x20 = t.tier(20).unwrap();
    assert_eq!(x20.price_usdc_units, 20 * ONE_USDC);
    assert_eq!(x20.ttl_secs, 30 * SECS_PER_DAY);

    assert!(t.validate().is_ok());
}

#[test]
fn only_four_tiers_exist() {
    for m in [0u8, 1, 2, 4, 7, 9, 11, 19, 21, 255] {
        assert!(
            TierTable::DEFAULT.tier(m).is_none(),
            "x{} no debe existir",
            m
        );
        assert!(!TierTable::is_valid_multiplier(m));
    }
    for m in [3u8, 5, 10, 20] {
        assert!(TierTable::DEFAULT.tier(m).is_some());
        assert!(TierTable::is_valid_multiplier(m));
    }
}

#[test]
fn invalid_tables_are_rejected() {
    let mut t = TierTable::DEFAULT;
    t.ttl_x3_secs = 0;
    assert_eq!(
        t.validate(),
        Err(TierError::TtlNotPositive { multiplier: 3 })
    );

    let mut t = TierTable::DEFAULT;
    t.price_x20 = 1; // x20 más barato que x10
    assert_eq!(
        t.validate(),
        Err(TierError::PriceNotMonotonic {
            lower: 10,
            higher: 20
        })
    );
}

// ---------------------------------------------------------------------------
// Compra / TTL
// ---------------------------------------------------------------------------

#[test]
fn first_purchase_x3_sets_seven_day_ttl() {
    let plan = plan_purchase(None, &TierTable::DEFAULT, &req(3, 0x11, 1), T0).unwrap();
    assert_eq!(plan.multiplier, 3);
    assert_eq!(plan.amount_paid, 3 * ONE_USDC);
    assert_eq!(plan.expires_at, T0 + 7 * SECS_PER_DAY);
    assert!(!plan.extended);
    assert_eq!(plan.last_challenge_hex, [0x11; 32]);
}

#[test]
fn same_tier_renewal_extends_from_expiry_not_from_now() {
    let existing = active(10, T0 + 30 * SECS_PER_DAY, 0x22);
    let t10 = T0 + 10 * SECS_PER_DAY;

    let plan = plan_purchase(Some(&existing), &TierTable::DEFAULT, &req(10, 0x23, 2), t10).unwrap();

    assert_eq!(plan.multiplier, 10, "x10 + x10 sigue siendo x10");
    assert_eq!(
        plan.expires_at,
        existing.expires_at + 30 * SECS_PER_DAY,
        "no se pierden los 20 días restantes"
    );
    assert!(plan.extended);
}

#[test]
fn upgrade_replaces_and_extends() {
    let existing = active(5, T0 + 15 * SECS_PER_DAY, 0x33);
    let t3 = T0 + 3 * SECS_PER_DAY;

    let plan = plan_purchase(Some(&existing), &TierTable::DEFAULT, &req(20, 0x34, 2), t3).unwrap();

    assert_eq!(plan.multiplier, 20);
    assert_eq!(plan.amount_paid, 20 * ONE_USDC);
    assert_eq!(plan.expires_at, existing.expires_at + 30 * SECS_PER_DAY);
}

#[test]
fn downgrade_blocked_while_active() {
    for (from, to) in [(20u8, 10u8), (20, 5), (20, 3), (10, 5), (10, 3), (5, 3)] {
        let existing = active(from, T0 + 30 * SECS_PER_DAY, 0x44);
        let err = plan_purchase(
            Some(&existing),
            &TierTable::DEFAULT,
            &req(to, 0x45, 2),
            T0 + SECS_PER_DAY,
        )
        .unwrap_err();
        assert_eq!(err, PurchaseError::CannotDowngrade, "x{} -> x{}", from, to);
    }
}

#[test]
fn downgrade_allowed_after_expiry_and_restarts_from_now() {
    let existing = active(20, T0 + 30 * SECS_PER_DAY, 0x55);
    let t31 = T0 + 31 * SECS_PER_DAY;

    let plan = plan_purchase(Some(&existing), &TierTable::DEFAULT, &req(5, 0x56, 2), t31).unwrap();
    assert_eq!(plan.multiplier, 5);
    assert_eq!(plan.expires_at, t31 + 15 * SECS_PER_DAY);
    assert!(!plan.extended);
}

#[test]
fn expired_same_tier_does_not_accumulate_time() {
    let existing = active(3, T0 + 7 * SECS_PER_DAY, 0x66);
    let t8 = T0 + 8 * SECS_PER_DAY;

    let plan = plan_purchase(Some(&existing), &TierTable::DEFAULT, &req(3, 0x67, 2), t8).unwrap();
    assert_eq!(plan.expires_at, t8 + 7 * SECS_PER_DAY);
    assert_ne!(plan.expires_at, existing.expires_at + 7 * SECS_PER_DAY);
}

#[test]
fn replays_with_same_challenge_are_rejected() {
    let existing = active(5, T0 + 15 * SECS_PER_DAY, 0x77);
    let err = plan_purchase(
        Some(&existing),
        &TierTable::DEFAULT,
        &req(5, 0x77, 1),
        T0 + SECS_PER_DAY,
    )
    .unwrap_err();
    assert_eq!(err, PurchaseError::ChallengeAlreadyUsed);
}

#[test]
fn invalid_multiplier_never_charges() {
    for m in [0u8, 1, 2, 4, 7, 21] {
        let err = plan_purchase(None, &TierTable::DEFAULT, &req(m, 0x88, 1), T0).unwrap_err();
        assert_eq!(err, PurchaseError::InvalidMultiplier, "x{}", m);
    }
}

#[test]
fn empty_record_is_treated_as_no_purchase() {
    let plan = plan_purchase(
        Some(&RecordView::EMPTY),
        &TierTable::DEFAULT,
        &req(3, 0x89, 1),
        T0,
    )
    .unwrap();
    assert_eq!(plan.expires_at, T0 + 7 * SECS_PER_DAY);
    assert!(!plan.extended);
}

#[test]
fn expiry_boundary_is_exclusive() {
    // A `now == expires_at` el multiplicador ya expiró: se permite bajar tier.
    let existing = active(20, T0, 0x99);
    let plan = plan_purchase(Some(&existing), &TierTable::DEFAULT, &req(3, 0x9a, 1), T0).unwrap();
    assert_eq!(plan.multiplier, 3);
    assert_eq!(plan.expires_at, T0 + 7 * SECS_PER_DAY);
}

// ---------------------------------------------------------------------------
// Puntos por transacción
// ---------------------------------------------------------------------------

#[test]
fn ten_transactions_per_utc_day_then_limit() {
    let mut c = CounterView::EMPTY;
    for i in 0..DAILY_LIMIT {
        points::credit(&mut c, 10, T0 + i as i64).unwrap();
    }
    assert_eq!(c.daily_tx_count, DAILY_LIMIT);
    assert_eq!(c.tx_count, DAILY_LIMIT as u64);
    assert_eq!(c.points, 100);
    assert_eq!(
        points::credit(&mut c, 10, T0 + 1_000),
        Err(CreditError::DailyLimitReached)
    );
}

#[test]
fn daily_counter_resets_at_utc_midnight() {
    let mut c = CounterView::EMPTY;
    for _ in 0..DAILY_LIMIT {
        points::credit(&mut c, 1, T0).unwrap();
    }
    assert_eq!(
        points::credit(&mut c, 1, T0),
        Err(CreditError::DailyLimitReached)
    );

    let next_day = points::day_index(T0) * SECS_PER_DAY + SECS_PER_DAY;
    points::credit(&mut c, 1, next_day).unwrap();
    assert_eq!(c.daily_tx_count, 1);
    assert_eq!(c.tx_count, DAILY_LIMIT as u64 + 1);
    assert_eq!(c.points, DAILY_LIMIT as u64 + 1);
}

#[test]
fn points_overflow_is_reported_not_wrapped() {
    let mut c = CounterView {
        points: u64::MAX - 5,
        ..CounterView::EMPTY
    };
    assert_eq!(points::credit(&mut c, 10, T0), Err(CreditError::Overflow));
}

#[test]
fn effective_points_apply_tier_while_active() {
    let exp = T0 + SECS_PER_DAY;
    assert_eq!(points::effective_points(100, 3, exp, T0), 300);
    assert_eq!(points::effective_points(100, 5, exp, T0), 500);
    assert_eq!(points::effective_points(100, 10, exp, T0), 1_000);
    assert_eq!(points::effective_points(100, 20, exp, T0), 2_000);
}

#[test]
fn expired_or_missing_multiplier_means_x1() {
    assert_eq!(points::effective_points(100, 20, T0, T0), 100);
    assert_eq!(points::effective_multiplier(20, T0, T0), 1);
    assert_eq!(points::effective_multiplier(0, 0, T0), 1);
    assert_eq!(
        points::effective_points(u64::MAX, 20, T0 + SECS_PER_DAY, T0),
        u64::MAX
    );
}

// ---------------------------------------------------------------------------
// Layout de la cuenta
// ---------------------------------------------------------------------------

fn sample_record() -> Record {
    Record {
        btq_address: BTQ.to_string(),
        multiplier: 10,
        purchased_at: T0,
        expires_at: T0 + 30 * SECS_PER_DAY,
        amount_paid: 10 * ONE_USDC,
        last_challenge_hex: [0xa5; 32],
        bump: 254,
    }
}

#[test]
fn account_length_matches_space_reservation() {
    assert_eq!(record::DATA_LEN, 126);
    assert_eq!(ACCOUNT_LEN, 134);
    assert_eq!(sample_record().encode().unwrap().len(), ACCOUNT_LEN);
}

#[test]
fn record_roundtrip_and_field_offsets() {
    let rec = sample_record();
    let bytes = rec.encode().unwrap();

    assert_eq!(&bytes[..8], &record::discriminator());
    let addr_len = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    assert_eq!(addr_len, BTQ.len());
    assert_eq!(&bytes[12..12 + addr_len], BTQ.as_bytes());

    let mut off = 12 + addr_len;
    assert_eq!(bytes[off], 10);
    off += 1;
    assert_eq!(
        i64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()),
        T0
    );
    off += 8;
    assert_eq!(
        i64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()),
        T0 + 30 * SECS_PER_DAY
    );
    off += 8;
    assert_eq!(
        u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()),
        10 * ONE_USDC
    );
    off += 8;
    assert_eq!(&bytes[off..off + 32], &[0xa5; 32]);
    off += 32;
    assert_eq!(bytes[off], 254);

    assert_eq!(Record::decode(&bytes).unwrap(), rec);
}

#[test]
fn record_decode_rejects_corruption() {
    let mut bytes = sample_record().encode().unwrap();
    bytes[0] ^= 0xff;
    assert_eq!(
        Record::decode(&bytes),
        Err(record::RecordError::BadDiscriminator)
    );

    let bytes = sample_record().encode().unwrap();
    assert!(Record::decode(&bytes[..40]).is_err());

    let rec = Record {
        btq_address: "x".repeat(65),
        ..sample_record()
    };
    assert_eq!(rec.encode(), Err(record::RecordError::AddressTooLong));
}

#[test]
fn decode_tolerates_zero_padding_beyond_serialized_data() {
    // Anchor reserva `space` fijo: el runtime deja ceros tras los datos Borsh.
    let mut bytes = sample_record().encode().unwrap();
    assert_eq!(bytes.len(), ACCOUNT_LEN);
    bytes.extend_from_slice(&[0u8; 32]);
    assert_eq!(Record::decode(&bytes).unwrap(), sample_record());
}

// ---------------------------------------------------------------------------
// Autorizaciones
// ---------------------------------------------------------------------------

#[test]
fn canonical_messages_have_distinct_prefixes() {
    let increment = authz::increment_message(BTQ, 10, &[0x01; 32], 7);
    let auth = authz::purchase_authorized_message(BTQ, 10, &[0x02; 32], 7);
    let intent = authz::purchase_intent_message(BTQ, 10, &[0x02; 32], 7);

    assert!(increment.starts_with("increment:"));
    assert!(auth.starts_with("purchase_authorized:"));
    assert!(intent.starts_with("purchase:"));

    // `purchase_authorized:` no puede colisionar con `purchase:` como prefijo.
    assert!(!auth
        .replacen("purchase_authorized:", "", 1)
        .starts_with(':'));
    assert_ne!(auth, intent);
}

#[test]
fn ed25519_instruction_offsets_are_self_contained() {
    let msg = authz::purchase_authorized_message(BTQ, 20, &[0x02; 32], 9);
    let data = authz::build_ed25519_ix_data(msg.as_bytes(), &[0x33; 64], &[0x44; 32]).unwrap();

    let header = authz::parse_ed25519_ix_data(&data).unwrap();
    assert_eq!(header.signature_offset, 16);
    assert_eq!(header.public_key_offset, 80);
    assert_eq!(header.message_offset, 112);
    assert_eq!(header.message_size as usize, msg.len());

    let signer = [0x44u8; 32];
    authz::verify_ed25519_ix_data(&data, &signer, msg.as_bytes()).unwrap();
}

#[test]
fn ed25519_verification_binds_signer_and_message() {
    let msg = authz::purchase_authorized_message(BTQ, 5, &[0x02; 32], 1);
    let data = authz::build_ed25519_ix_data(msg.as_bytes(), &[0x33; 64], &[0x44; 32]).unwrap();

    // Firmante distinto.
    assert_eq!(
        authz::verify_ed25519_ix_data(&data, &[0x45; 32], msg.as_bytes()),
        Err(authz::Ed25519Error::UnauthorizedSigner)
    );

    // Mensaje distinto (p. ej. nonce alterado en la instrucción de compra).
    let tampered = authz::purchase_authorized_message(BTQ, 5, &[0x02; 32], 2);
    assert_eq!(
        authz::verify_ed25519_ix_data(&data, &[0x44; 32], tampered.as_bytes()),
        Err(authz::Ed25519Error::MessageMismatch)
    );
}

#[test]
fn ed25519_header_rejects_multiple_signatures_and_foreign_blobs() {
    let msg = b"purchase_authorized:x";
    let mut data = authz::build_ed25519_ix_data(msg, &[0x33; 64], &[0x44; 32]).unwrap();
    let good = data.clone();

    data[0] = 2;
    assert_eq!(
        authz::parse_ed25519_ix_data(&data),
        Err(authz::Ed25519Error::InvalidSignatureCount)
    );

    let mut data = good.clone();
    data[4] = 0x00; // signature_ix_index != 0xFFFF → blob en otra instrucción
    assert_eq!(
        authz::parse_ed25519_ix_data(&data),
        Err(authz::Ed25519Error::ForeignInstruction)
    );

    assert_eq!(
        authz::parse_ed25519_ix_data(&good[..10]),
        Err(authz::Ed25519Error::Malformed)
    );
}

#[test]
fn oversized_messages_are_refused() {
    let big = vec![0u8; authz::MAX_MESSAGE_LEN + 1];
    assert_eq!(
        authz::build_ed25519_ix_data(&big, &[0x33; 64], &[0x44; 32]),
        Err(authz::Ed25519Error::MessageTooLong)
    );
}

// ---------------------------------------------------------------------------
// P2MR
// ---------------------------------------------------------------------------

#[test]
fn p2mr_rejects_non_ml_dsa_87_pubkeys() {
    assert_eq!(
        p2mr::derive_testnet_address(&[0u8; 1312]),
        Err(p2mr::P2mrError::WrongPubkeyLen { got: 1312 })
    );
    assert!(p2mr::derive_testnet_address(&[]).is_err());
}

#[test]
fn p2mr_derives_expected_prefixes_and_leaf_shape() {
    let pk = [0x42u8; p2mr::ML_DSA_87_PUBKEY_LEN];

    let testnet = p2mr::derive_testnet_address(&pk).unwrap();
    assert!(testnet.starts_with("tbtq1z"), "got {}", testnet);
    assert_eq!(testnet, p2mr::derive_testnet_address(&pk).unwrap());

    let mainnet = p2mr::derive_mainnet_address(&pk).unwrap();
    assert!(mainnet.starts_with("qbtc1z"), "got {}", mainnet);

    let leaf = p2mr::build_leaf_script(&pk);
    assert_eq!(leaf.len(), 2596);
    assert_eq!(leaf[0], 0x4d);
    assert_eq!(leaf[leaf.len() - 1], p2mr::OP_CHECKSIGDILITHIUM);
}

// ---------------------------------------------------------------------------
// Serialización de instrucciones
// ---------------------------------------------------------------------------

#[test]
fn anchor_discriminators_follow_the_sha256_rule() {
    use sha2::{Digest, Sha256};

    for name in [
        points_core::ix::IX_PURCHASE_MULTIPLIER,
        points_core::ix::IX_INCREMENT_POINTS,
        points_core::ix::IX_INIT_COUNTER,
    ] {
        let mut h = Sha256::new();
        h.update(format!("global:{}", name).as_bytes());
        let expected: [u8; 8] = h.finalize()[..8].try_into().unwrap();
        assert_eq!(
            points_core::ix::anchor_discriminator(name),
            expected,
            "{}",
            name
        );
    }
}

#[test]
fn purchase_instruction_data_layout() {
    let hash = points_core::record::hash_btq_address(BTQ);
    let data = points_core::ix::purchase_multiplier_data(BTQ, hash, 20, [0x09; 32], 5);

    let expected_len = 8 + 4 + BTQ.len() + 32 + 1 + 32 + 8;
    assert_eq!(data.len(), expected_len);
    assert_eq!(
        &data[..8],
        &points_core::ix::anchor_discriminator(points_core::ix::IX_PURCHASE_MULTIPLIER)
    );

    let mut off = 8;
    let len = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize;
    off += 4;
    assert_eq!(len, BTQ.len());
    assert_eq!(&data[off..off + len], BTQ.as_bytes());
    off += len;
    assert_eq!(
        &data[off..off + 32],
        &hash,
        "hash en el orden del argumento"
    );
    off += 32;
    assert_eq!(data[off], 20);
    off += 1;
    assert_eq!(&data[off..off + 32], &[0x09; 32]);
    off += 32;
    assert_eq!(
        u64::from_le_bytes(data[off..off + 8].try_into().unwrap()),
        5
    );
    assert_eq!(points_core::record::hash_btq_address(BTQ), hash);
}

#[test]
fn increment_instruction_data_layout() {
    let data = points_core::ix::increment_points_data(150, [0x0a; 32], 9);
    assert_eq!(data.len(), 8 + 8 + 32 + 8);
    assert_eq!(
        &data[..8],
        &points_core::ix::anchor_discriminator(points_core::ix::IX_INCREMENT_POINTS)
    );
    assert_eq!(u64::from_le_bytes(data[8..16].try_into().unwrap()), 150);
    assert_eq!(&data[16..48], &[0x0a; 32]);
    assert_eq!(u64::from_le_bytes(data[48..56].try_into().unwrap()), 9);
}

#[test]
fn plausible_address_filter_rejects_garbage() {
    assert!(points_core::p2mr::is_plausible_address(BTQ));
    assert!(points_core::p2mr::is_plausible_address(&format!(
        "qbtc1z{}",
        "q".repeat(52)
    )));
    assert!(!points_core::p2mr::is_plausible_address(""));
    assert!(!points_core::p2mr::is_plausible_address("bc1qxyz"));
    assert!(!points_core::p2mr::is_plausible_address(&format!(
        "tbtq1z{}",
        "x".repeat(200)
    )));
    assert!(!points_core::p2mr::is_plausible_address(
        "tbtq1z con espacio"
    ));
}

#[test]
fn init_counter_data_carries_the_address_hash_seed() {
    let hash = points_core::record::hash_btq_address(BTQ);
    let data = points_core::ix::init_counter_data(BTQ, hash);

    assert_eq!(data.len(), 8 + 4 + BTQ.len() + 32);
    assert_eq!(
        &data[..8],
        &points_core::ix::anchor_discriminator(points_core::ix::IX_INIT_COUNTER)
    );

    let len = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    assert_eq!(len, BTQ.len());
    assert_eq!(&data[12..12 + len], BTQ.as_bytes());
    assert_eq!(&data[12 + len..], &hash);

    // Regresión: una semilla de PDA no puede exceder 32 B, así que la dirección
    // cruda (~58 B) NO puede ser seed. El hash sí.
    assert!(
        BTQ.len() > 32,
        "la dirección no puede usarse como semilla directa"
    );
    assert_eq!(hash.len(), 32);
}

//! Integración del motor anti-sybil en la autorización de compras.
//!
//! Verifica que el backend NO firma la autorización Ed25519 cuando falla
//! cualquiera de las reglas: <10 txs, IP de datacenter, IP no evaluable o
//! segunda wallet desde la misma IP.

use ed25519_dalek::{Signature as EdSignature, Verifier};
use ml_dsa::signature::{Keypair, SignatureEncoding, Signer};
use ml_dsa::{KeyExport, MlDsa87, Signature, SigningKey, B32};
use points_backend::authorize::{
    authorize_purchase, PurchaseAuthorization, SybilContext, TxCountSource,
};
use points_backend::purchase_authorizer::{AuthorizeError, PurchaseIntent};
use points_backend::store::Store;
use points_backend::sybil::{RejectCode, SybilRules, VpnDetector};
use points_backend::verifier::{StaticVerifier, TxCountVerifier, VerifierError};
use points_core::authz;
use points_core::tiers::TierTable;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const BACKEND_SEED: [u8; 32] = [0x42; 32];
const NOW: i64 = 1_800_000_000;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn backend_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&BACKEND_SEED)
}

fn unique_store() -> Store {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir: PathBuf = std::env::temp_dir().join(format!(
        "points-authorize-sybil-{}-{}-{}",
        std::process::id(),
        nanos,
        n
    ));
    std::fs::create_dir_all(&dir).unwrap();
    Store::open(dir.join("store.json")).unwrap()
}

struct Wallet {
    signing: SigningKey<MlDsa87>,
    pubkey: Vec<u8>,
    address: String,
}

fn wallet(seed: u8) -> Wallet {
    let signing = SigningKey::<MlDsa87>::from_seed(&B32::from([seed; 32]));
    let pubkey = signing.verifying_key().to_bytes().to_vec();
    let address = points_core::p2mr::derive_testnet_address(&pubkey).unwrap();
    Wallet {
        signing,
        pubkey,
        address,
    }
}

fn intent_for(wallet: &Wallet, multiplier: u8, challenge: [u8; 32], nonce: u64) -> PurchaseIntent {
    let message = authz::purchase_intent_message(&wallet.address, multiplier, &challenge, nonce);
    let signature: Signature<MlDsa87> = wallet.signing.sign(message.as_bytes());
    PurchaseIntent {
        btq_address: wallet.address.clone(),
        multiplier,
        challenge_hex: hex::encode(challenge),
        nonce,
        device_pubkey_hex: hex::encode(&wallet.pubkey),
        device_signature_hex: hex::encode(signature.to_bytes()),
    }
}

fn ctx(ip: &str) -> SybilContext {
    SybilContext {
        ip: ip.to_string(),
        now: NOW,
    }
}

fn src(tx_count: u64) -> TxCountSource<'static> {
    TxCountSource::Provided(tx_count)
}

/// Verificador que siempre falla (simula indexador caído).
struct DownVerifier;

impl TxCountVerifier for DownVerifier {
    fn tx_count(&self, _address: &str) -> Result<u64, VerifierError> {
        Err(VerifierError::Http("caído".into()))
    }
}

#[test]
fn five_txs_are_rejected_without_authorization() {
    let mut store = unique_store();
    let w = wallet(0x11);
    let intent = intent_for(&w, 10, [0xA1; 32], 1);

    let out = authorize_purchase(
        &intent,
        &TierTable::DEFAULT,
        &backend_key(),
        &mut store,
        &SybilRules::default(),
        &VpnDetector::default(),
        &ctx("203.0.113.7"),
        src(5),
    )
    .unwrap();

    match out {
        PurchaseAuthorization::Rejected { code, .. } => {
            assert_eq!(code, RejectCode::InsufficientTxCount)
        }
        PurchaseAuthorization::Approved(_) => panic!("5 txs no deben autorizar"),
    }
    assert!(store.registration_for(&w.address).is_none());
}

#[test]
fn datacenter_ip_is_rejected() {
    let mut store = unique_store();
    let w = wallet(0x22);
    let intent = intent_for(&w, 10, [0xA2; 32], 1);

    let out = authorize_purchase(
        &intent,
        &TierTable::DEFAULT,
        &backend_key(),
        &mut store,
        &SybilRules::default(),
        &VpnDetector::default(),
        &ctx("3.5.0.1"),
        src(50),
    )
    .unwrap();

    match out {
        PurchaseAuthorization::Rejected { code, .. } => {
            assert_eq!(code, RejectCode::VpnDetected)
        }
        PurchaseAuthorization::Approved(_) => panic!("IP de AWS no debe autorizar"),
    }
}

#[test]
fn vpn_or_cdn_ip_is_rejected() {
    let mut store = unique_store();
    let w = wallet(0x33);
    let intent = intent_for(&w, 10, [0xA3; 32], 1);

    let out = authorize_purchase(
        &intent,
        &TierTable::DEFAULT,
        &backend_key(),
        &mut store,
        &SybilRules::default(),
        &VpnDetector::default(),
        &ctx("104.16.1.1"),
        src(50),
    )
    .unwrap();

    match out {
        PurchaseAuthorization::Rejected { code, .. } => {
            assert_eq!(code, RejectCode::VpnDetected)
        }
        PurchaseAuthorization::Approved(_) => panic!("IP de CDN no debe autorizar"),
    }
}

#[test]
fn approved_purchase_emits_a_verifiable_ed25519_authorization() {
    let mut store = unique_store();
    let w = wallet(0x44);
    let intent = intent_for(&w, 10, [0xA4; 32], 7);

    let out = authorize_purchase(
        &intent,
        &TierTable::DEFAULT,
        &backend_key(),
        &mut store,
        &SybilRules::default(),
        &VpnDetector::default(),
        &ctx("203.0.113.7"),
        src(10),
    )
    .unwrap();

    let auth = match out {
        PurchaseAuthorization::Approved(auth) => auth,
        PurchaseAuthorization::Rejected { code, reason } => {
            panic!("debería aprobar, rechazó {:?}: {}", code, reason)
        }
    };

    assert_eq!(auth.price_usdc_units, 10 * points_core::tiers::ONE_USDC);
    assert_eq!(store.registration_for(&w.address).unwrap().tx_count, 10);

    let sig_bytes: [u8; 64] = hex::decode(&auth.ed25519_signature_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let sig = EdSignature::from_bytes(&sig_bytes);
    backend_key()
        .verifying_key()
        .verify(auth.ed25519_message.as_bytes(), &sig)
        .expect("firma Ed25519");

    let data = hex::decode(&auth.ed25519_instruction_data_hex).unwrap();
    authz::verify_ed25519_ix_data(
        &data,
        &backend_key().verifying_key().to_bytes(),
        auth.ed25519_message.as_bytes(),
    )
    .expect("el programa on-chain aceptaría la autorización");
}

#[test]
fn same_wallet_same_ip_can_renew() {
    let mut store = unique_store();
    let w = wallet(0x55);
    let rules = SybilRules::default();
    let vpn = VpnDetector::default();

    for (i, challenge) in [[0xB1; 32], [0xB2; 32]].iter().enumerate() {
        let intent = intent_for(&w, 10, *challenge, i as u64 + 1);
        let out = authorize_purchase(
            &intent,
            &TierTable::DEFAULT,
            &backend_key(),
            &mut store,
            &rules,
            &vpn,
            &ctx("203.0.113.9"),
            src(10),
        )
        .unwrap();
        assert!(
            matches!(out, PurchaseAuthorization::Approved(_)),
            "la misma wallet debe poder renovar desde la misma IP"
        );
    }
}

#[test]
fn second_wallet_same_ip_is_rejected() {
    let mut store = unique_store();
    let rules = SybilRules::default();
    let vpn = VpnDetector::default();

    let first = wallet(0x66);
    let second = wallet(0x67);

    let out = authorize_purchase(
        &intent_for(&first, 10, [0xC1; 32], 1),
        &TierTable::DEFAULT,
        &backend_key(),
        &mut store,
        &rules,
        &vpn,
        &ctx("203.0.113.10"),
        src(10),
    )
    .unwrap();
    assert!(matches!(out, PurchaseAuthorization::Approved(_)));

    let out = authorize_purchase(
        &intent_for(&second, 10, [0xC2; 32], 1),
        &TierTable::DEFAULT,
        &backend_key(),
        &mut store,
        &rules,
        &vpn,
        &ctx("203.0.113.10"),
        src(10),
    )
    .unwrap();

    match out {
        PurchaseAuthorization::Rejected { code, .. } => assert_eq!(code, RejectCode::IpAlreadyUsed),
        PurchaseAuthorization::Approved(_) => panic!("2ª wallet desde la misma IP no debe pasar"),
    }
}

#[test]
fn invalid_signature_is_refused_and_store_stays_clean() {
    let mut store = unique_store();
    let w = wallet(0x77);
    let mut intent = intent_for(&w, 10, [0xD1; 32], 1);

    // Firma de otra intención (otro nonce).
    let other = intent_for(&w, 10, [0xD1; 32], 2);
    intent.device_signature_hex = other.device_signature_hex;

    let err = authorize_purchase(
        &intent,
        &TierTable::DEFAULT,
        &backend_key(),
        &mut store,
        &SybilRules::default(),
        &VpnDetector::default(),
        &ctx("203.0.113.11"),
        src(10),
    )
    .unwrap_err();

    assert_eq!(err, AuthorizeError::InvalidMlDsaSignature);
    assert!(
        store.data.registrations.is_empty(),
        "un intent inválido no debe escribir registros"
    );
}

#[test]
fn non_evaluable_ip_is_rejected_fail_closed() {
    let mut store = unique_store();
    let w = wallet(0x88);
    let intent = intent_for(&w, 10, [0xE1; 32], 1);

    let out = authorize_purchase(
        &intent,
        &TierTable::DEFAULT,
        &backend_key(),
        &mut store,
        &SybilRules::default(),
        &VpnDetector::default(),
        &ctx("not-an-ip"),
        src(10),
    )
    .unwrap();

    match out {
        PurchaseAuthorization::Rejected { code, .. } => assert_eq!(code, RejectCode::VpnDetected),
        PurchaseAuthorization::Approved(_) => panic!("una IP no evaluable no debe autorizar"),
    }
}

#[test]
fn indexer_down_rejects_fail_closed() {
    let mut store = unique_store();
    let w = wallet(0x99);
    let intent = intent_for(&w, 10, [0xF1; 32], 1);

    let out = authorize_purchase(
        &intent,
        &TierTable::DEFAULT,
        &backend_key(),
        &mut store,
        &SybilRules::default(),
        &VpnDetector::default(),
        &ctx("203.0.113.12"),
        TxCountSource::Verified(&DownVerifier),
    )
    .unwrap();

    match out {
        PurchaseAuthorization::Rejected { code, .. } => {
            assert_eq!(code, RejectCode::TxCountUnavailable)
        }
        PurchaseAuthorization::Approved(_) => panic!("indexador caído no debe autorizar"),
    }
    assert!(store.registration_for(&w.address).is_none());
}

#[test]
fn verified_source_uses_the_chain_count() {
    let rules = SybilRules::default();
    let vpn = VpnDetector::default();

    // 0 txs on-chain → rechazo, aunque el intent sea válido.
    let mut store = unique_store();
    let w = wallet(0xAA);
    let out = authorize_purchase(
        &intent_for(&w, 10, [0xF2; 32], 1),
        &TierTable::DEFAULT,
        &backend_key(),
        &mut store,
        &rules,
        &vpn,
        &ctx("203.0.113.13"),
        TxCountSource::Verified(&StaticVerifier(0)),
    )
    .unwrap();
    match out {
        PurchaseAuthorization::Rejected { code, .. } => {
            assert_eq!(code, RejectCode::InsufficientTxCount)
        }
        PurchaseAuthorization::Approved(_) => panic!("0 txs no debe autorizar"),
    }

    // 10 txs on-chain → aprobado.
    let mut store = unique_store();
    let w = wallet(0xAB);
    let out = authorize_purchase(
        &intent_for(&w, 10, [0xF3; 32], 1),
        &TierTable::DEFAULT,
        &backend_key(),
        &mut store,
        &rules,
        &vpn,
        &ctx("203.0.113.14"),
        TxCountSource::Verified(&StaticVerifier(10)),
    )
    .unwrap();
    assert!(matches!(out, PurchaseAuthorization::Approved(_)));
}

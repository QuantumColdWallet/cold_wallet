//! Flujo Opción B completo, off-chain: cold wallet firma la intención con
//! ML-DSA-87 → backend verifica y emite autorización Ed25519 → el `data` de la
//! instrucción pasa la misma validación que hace el programa on-chain.

use ed25519_dalek::{Signature as EdSignature, Verifier};
use ml_dsa::signature::{Keypair, SignatureEncoding, Signer};
use ml_dsa::{KeyExport, MlDsa87, Signature, SigningKey, B32};
use points_backend::purchase_authorizer::{authorize, AuthorizeError, PurchaseIntent};
use points_core::authz;
use points_core::tiers::{TierTable, ONE_USDC};

const BACKEND_SEED: [u8; 32] = [0x42; 32];

fn backend_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&BACKEND_SEED)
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

#[test]
fn wallet_signature_produces_verifiable_onchain_authorization() {
    let w = wallet(0x11);
    let challenge = [0xAB; 32];
    let intent = intent_for(&w, 10, challenge, 7);

    let auth = authorize(&intent, &TierTable::DEFAULT, &backend_key()).unwrap();

    assert_eq!(auth.multiplier, 10);
    assert_eq!(auth.price_usdc_units, 10 * ONE_USDC);
    assert_eq!(
        auth.ed25519_message,
        format!(
            "purchase_authorized:{}:10:{}:7",
            w.address,
            hex::encode(challenge)
        )
    );

    // 1. La firma Ed25519 es válida sobre el mensaje exacto.
    let sig_bytes: [u8; 64] = hex::decode(&auth.ed25519_signature_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let sig = EdSignature::from_bytes(&sig_bytes);
    backend_key()
        .verifying_key()
        .verify(auth.ed25519_message.as_bytes(), &sig)
        .expect("firma Ed25519 del backend");

    // 2. El `data` de la instrucción pasa la validación de introspección que
    //    ejecuta el programa on-chain.
    let data = hex::decode(&auth.ed25519_instruction_data_hex).unwrap();
    authz::verify_ed25519_ix_data(
        &data,
        &backend_key().verifying_key().to_bytes(),
        auth.ed25519_message.as_bytes(),
    )
    .expect("el programa on-chain aceptaría esta autorización");
}

#[test]
fn all_four_tiers_charge_their_published_price() {
    for (multiplier, price) in [(3u8, 3u64), (5, 5), (10, 10), (20, 20)] {
        let w = wallet(0x22);
        let intent = intent_for(&w, multiplier, [multiplier; 32], 1);
        let auth = authorize(&intent, &TierTable::DEFAULT, &backend_key()).unwrap();
        assert_eq!(auth.price_usdc_units, price * ONE_USDC);
        assert_eq!(auth.multiplier, multiplier);
    }
}

#[test]
fn invalid_multiplier_is_refused_before_signing() {
    let w = wallet(0x33);
    for bad in [0u8, 1, 2, 4, 7, 21, 255] {
        let intent = intent_for(&w, bad, [0x01; 32], 1);
        assert_eq!(
            authorize(&intent, &TierTable::DEFAULT, &backend_key()).unwrap_err(),
            AuthorizeError::InvalidMultiplier(bad)
        );
    }
}

#[test]
fn tampered_signature_is_refused() {
    let w = wallet(0x44);
    let mut intent = intent_for(&w, 5, [0x02; 32], 1);

    // Firma de otra intención (mismo wallet, otro nonce).
    let other = intent_for(&w, 5, [0x02; 32], 2);
    intent.device_signature_hex = other.device_signature_hex;

    assert_eq!(
        authorize(&intent, &TierTable::DEFAULT, &backend_key()).unwrap_err(),
        AuthorizeError::InvalidMlDsaSignature
    );
}

#[test]
fn address_binding_is_enforced() {
    let w = wallet(0x55);
    let mut intent = intent_for(&w, 5, [0x03; 32], 1);

    // La firma es válida pero se reclama la dirección de otra wallet.
    let victim = wallet(0x56);
    intent.btq_address = victim.address.clone();

    match authorize(&intent, &TierTable::DEFAULT, &backend_key()) {
        Err(AuthorizeError::InvalidMlDsaSignature)
        | Err(AuthorizeError::AddressBindingMismatch { .. }) => {}
        other => panic!("se esperaba rechazo por binding, llegó {:?}", other),
    }

    // Con la dirección correcta y firma correcta, pasa.
    let good = intent_for(&w, 5, [0x03; 32], 1);
    assert!(authorize(&good, &TierTable::DEFAULT, &backend_key()).is_ok());
}

#[test]
fn wrong_sizes_are_rejected_with_actionable_errors() {
    let w = wallet(0x66);
    let mut intent = intent_for(&w, 5, [0x04; 32], 1);

    intent.device_pubkey_hex = hex::encode([0u8; 1312]);
    assert_eq!(
        authorize(&intent, &TierTable::DEFAULT, &backend_key()).unwrap_err(),
        AuthorizeError::WrongPubkeyLen { got: 1312 }
    );

    let mut intent = intent_for(&w, 5, [0x04; 32], 1);
    intent.device_signature_hex = hex::encode([0u8; 100]);
    assert_eq!(
        authorize(&intent, &TierTable::DEFAULT, &backend_key()).unwrap_err(),
        AuthorizeError::WrongSignatureLen { got: 100 }
    );

    let mut intent = intent_for(&w, 5, [0x04; 32], 1);
    intent.challenge_hex = "zz".into();
    assert_eq!(
        authorize(&intent, &TierTable::DEFAULT, &backend_key()).unwrap_err(),
        AuthorizeError::BadChallengeHex
    );
}

#[test]
fn increment_authorization_cannot_be_reused_as_purchase_authorization() {
    let w = wallet(0x77);
    let challenge = [0x05; 32];

    // El backend firma un incremento…
    let increment = authz::increment_message(&w.address, 100, &[0x06; 32], 1);
    use ed25519_dalek::Signer as _;
    let sig = backend_key().sign(increment.as_bytes());
    let data = authz::build_ed25519_ix_data(
        increment.as_bytes(),
        &sig.to_bytes(),
        &backend_key().verifying_key().to_bytes(),
    )
    .unwrap();

    // …y no sirve como autorización de compra (prefijo y contenido distintos).
    let purchase = authz::purchase_authorized_message(&w.address, 20, &challenge, 1);
    assert_eq!(
        authz::verify_ed25519_ix_data(
            &data,
            &backend_key().verifying_key().to_bytes(),
            purchase.as_bytes()
        ),
        Err(authz::Ed25519Error::MessageMismatch)
    );
}

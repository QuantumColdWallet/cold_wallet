//! Compatibilidad de datos: un `store.json` escrito por el motor anti-sybil
//! anterior (sin `purpose`, sin `schema_version`) debe abrirse y funcionar.

use points_backend::store::{ChallengeError, ChallengePurpose, Store};
use std::path::PathBuf;

fn unique_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "qp-store-{}-{}-{}-{}",
        tag,
        std::process::id(),
        nanos,
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const LEGACY_STORE: &str = r#"{
  "challenges": {
    "aa11": {
      "btq_address": "tbtq1zlegacyaddress0000000000000000000000000000000000000",
      "created_at": 1767225600,
      "expires_at": 1767825600,
      "used": false
    },
    "bb22": {
      "btq_address": "tbtq1zlegacyaddress0000000000000000000000000000000000000",
      "created_at": 1767225600,
      "expires_at": 1767825600,
      "used": true
    }
  },
  "registrations": [
    {
      "btq_address": "tbtq1zlegacyaddress0000000000000000000000000000000000000",
      "ip_hash": "deadbeef",
      "tx_count": 12,
      "registered_at": 1767000000
    }
  ]
}"#;

#[test]
fn legacy_store_opens_without_migration() {
    let dir = unique_dir("legacy");
    let path = dir.join("store.json");
    std::fs::write(&path, LEGACY_STORE).unwrap();

    let store = Store::open(&path).unwrap();
    assert_eq!(store.data.challenges.len(), 2);
    assert_eq!(store.data.registrations.len(), 1);
    assert_eq!(store.data.schema_version, 0, "fichero v0 sin sellar");

    // El propósito ausente equivale a `Registration` (lo único que existía).
    assert_eq!(
        store.data.challenges["aa11"].purpose,
        ChallengePurpose::Registration
    );
    assert_eq!(
        store
            .registration_for("tbtq1zlegacyaddress0000000000000000000000000000000000000")
            .unwrap()
            .tx_count,
        12
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn legacy_challenge_can_be_consumed_and_file_gets_upgraded() {
    let dir = unique_dir("upgrade");
    let path = dir.join("store.json");
    std::fs::write(&path, LEGACY_STORE).unwrap();

    let mut store = Store::open(&path).unwrap();
    let rec = store
        .consume_challenge(
            "aa11",
            "tbtq1zlegacyaddress0000000000000000000000000000000000000",
            ChallengePurpose::Registration,
            1767225601,
        )
        .unwrap();
    assert_eq!(rec.purpose, ChallengePurpose::Registration);

    // Reabrir: el fichero ya está sellado y el challenge sigue quemado.
    let reopened = Store::open(&path).unwrap();
    assert_eq!(reopened.data.schema_version, 2);
    assert!(reopened.data.challenges["aa11"].used);
    assert!(reopened.data.challenges["bb22"].used);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn challenges_are_single_use_and_purpose_bound() {
    let dir = unique_dir("purpose");
    let path = dir.join("store.json");
    let mut store = Store::open(&path).unwrap();
    let addr = "tbtq1zpurchaseaddress00000000000000000000000000000000000";

    let chal = store
        .create_challenge(addr, ChallengePurpose::Purchase, 600, 1_000)
        .unwrap();

    // Propósito distinto: rechazado antes de quemarlo.
    assert_eq!(
        store.consume_challenge(&chal, addr, ChallengePurpose::Registration, 1_100),
        Err(ChallengeError::PurposeMismatch)
    );

    // Dirección distinta: rechazado.
    assert_eq!(
        store.consume_challenge(&chal, "tbtq1zotra", ChallengePurpose::Purchase, 1_100),
        Err(ChallengeError::AddressMismatch)
    );

    // Correcto: se consume.
    assert!(store
        .consume_challenge(&chal, addr, ChallengePurpose::Purchase, 1_100)
        .is_ok());

    // Segundo intento: quemado.
    assert_eq!(
        store.consume_challenge(&chal, addr, ChallengePurpose::Purchase, 1_200),
        Err(ChallengeError::AlreadyUsed)
    );

    // Challenge inexistente.
    assert_eq!(
        store.consume_challenge("noexiste", addr, ChallengePurpose::Purchase, 1_200),
        Err(ChallengeError::NotFound)
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn expiration_is_exclusive_and_save_is_atomic() {
    let dir = unique_dir("expiry");
    let path = dir.join("store.json");
    let mut store = Store::open(&path).unwrap();
    let addr = "tbtq1zexpiryaddress000000000000000000000000000000000000";
    let chal = store
        .create_challenge(addr, ChallengePurpose::Purchase, 600, 1_000)
        .unwrap();

    assert_eq!(
        store.consume_challenge(&chal, addr, ChallengePurpose::Purchase, 1_600),
        Err(ChallengeError::Expired)
    );

    store.save().unwrap();
    assert!(!path.with_extension("json.tmp").exists(), "tmp huérfano");
    serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).unwrap();

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn registrations_are_idempotent_and_ip_is_counted_by_wallet() {
    let dir = unique_dir("registrations");
    let path = dir.join("store.json");
    let mut store = Store::open(&path).unwrap();

    let reg = points_backend::store::RegistrationRecord {
        btq_address: "tbtq1zreg1".into(),
        ip_hash: "aa".into(),
        tx_count: 10,
        registered_at: 1,
    };
    store.add_registration(reg.clone()).unwrap();
    store.add_registration(reg).unwrap();
    assert_eq!(store.data.registrations.len(), 1);

    store
        .add_registration(points_backend::store::RegistrationRecord {
            btq_address: "tbtq1zreg1".into(),
            ip_hash: "bb".into(),
            tx_count: 10,
            registered_at: 2,
        })
        .unwrap();
    assert_eq!(store.data.registrations.len(), 1, "idempotente por wallet");

    assert_eq!(store.wallets_for_ip_hash("aa"), 1);
    assert_eq!(store.wallets_for_ip_hash("bb"), 0);

    std::fs::remove_dir_all(&dir).ok();
}

//! Persistencia del store: SQLite sobrevive a reinicios y mantiene el
//! challenge single-use y los registros anti-sybil. El backend JSON histórico
//! sigue abriéndose (ver `store_compat.rs`).

use points_backend::store::{ChallengeError, ChallengePurpose, RegistrationRecord, Store};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const BTQ: &str = "tbtq1zyj8f6tz8gq6t0tvraqp676eunr067554ytwwwshff5pnwven5e9qznknxj";
const NOW: i64 = 1_800_000_000;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_db() -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "points-sqlite-{}-{}-{}",
        std::process::id(),
        nanos,
        n
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("store.db")
}

#[test]
fn pending_challenge_survives_restart() {
    let path = temp_db();

    let mut store = Store::open(&path).unwrap();
    let challenge = store
        .create_challenge(BTQ, ChallengePurpose::Purchase, 600, NOW)
        .unwrap();
    drop(store);

    // "Reinicio": nueva apertura del mismo fichero.
    let mut store = Store::open(&path).unwrap();
    store
        .consume_challenge(&challenge, BTQ, ChallengePurpose::Purchase, NOW + 1)
        .expect("el challenge debe seguir ahí tras reiniciar");
    drop(store);

    // Y sigue siendo single-use tras otro reinicio.
    let mut store = Store::open(&path).unwrap();
    assert_eq!(
        store.consume_challenge(&challenge, BTQ, ChallengePurpose::Purchase, NOW + 2),
        Err(ChallengeError::AlreadyUsed)
    );
}

#[test]
fn registrations_survive_restart() {
    let path = temp_db();

    let mut store = Store::open(&path).unwrap();
    store
        .upsert_registration(RegistrationRecord {
            btq_address: BTQ.to_string(),
            ip_hash: "hash-ip".into(),
            tx_count: 10,
            registered_at: NOW,
        })
        .unwrap();
    drop(store);

    let store = Store::open(&path).unwrap();
    let record = store.registration_for(BTQ).expect("registro persistido");
    assert_eq!(record.tx_count, 10);
    assert_eq!(record.ip_hash, "hash-ip");
    assert_eq!(store.wallets_for_ip_hash("hash-ip"), 1);
}

#[test]
fn a_second_wallet_on_the_same_ip_is_visible_after_restart() {
    let path = temp_db();

    let mut store = Store::open(&path).unwrap();
    for (i, address) in [BTQ, "tbtq1zotherwallet"].iter().enumerate() {
        store
            .upsert_registration(RegistrationRecord {
                btq_address: address.to_string(),
                ip_hash: "hash-ip".into(),
                tx_count: 10,
                registered_at: NOW + i as i64,
            })
            .unwrap();
    }
    drop(store);

    let store = Store::open(&path).unwrap();
    assert_eq!(
        store.wallets_for_ip_hash("hash-ip"),
        2,
        "el lookback por IP debe sobrevivir al reinicio"
    );
}

#[test]
fn sqlite_path_creates_schema_and_reopens_empty() {
    let path = temp_db();
    let store = Store::open(&path).unwrap();
    assert!(store.data.challenges.is_empty());
    assert!(store.data.registrations.is_empty());
    assert!(path.exists());
}

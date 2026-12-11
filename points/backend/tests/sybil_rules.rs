//! Reglas anti-sybil: 1 wallet/IP, 10 tx on-chain, VPN/datacenter y atestación.

use points_backend::store::Store;
use points_backend::sybil::{
    evaluate, hash_ip, Decision, RegistrationRequest, RejectCode, SybilRules, VpnDetector,
};
use std::path::PathBuf;

const ADDR_A: &str = "tbtq1zaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ADDR_B: &str = "tbtq1zbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const IP_HOME: &str = "203.0.113.7";
const IP_WORK: &str = "198.51.100.9";
const IP_AWS: &str = "3.5.140.2"; // dentro de 3.0.0.0/8
const NOW: i64 = 1_767_225_600;

fn unique_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "qp-sybil-{}-{}-{}-{}",
        tag,
        std::process::id(),
        nanos,
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn store(tag: &str) -> (Store, PathBuf) {
    let dir = unique_dir(tag);
    let path = dir.join("store.json");
    (Store::open(&path).unwrap(), dir)
}

fn req(addr: &str, ip: &str, tx_count: u64) -> RegistrationRequest {
    RegistrationRequest {
        btq_address: addr.into(),
        ip: ip.into(),
        tx_count,
        device_verified: true,
    }
}

fn approved(decision: Decision) -> bool {
    matches!(decision, Decision::Approved { .. })
}

#[test]
fn happy_path_registers_and_returns_ip_commitment() {
    let (mut s, dir) = store("ok");
    let d = evaluate(
        &mut s,
        &SybilRules::default(),
        &VpnDetector::default(),
        &req(ADDR_A, IP_HOME, 10),
        NOW,
    );
    match d {
        Decision::Approved {
            ip_commitment_hex,
            tx_count,
            already_registered,
            ..
        } => {
            assert_eq!(
                ip_commitment_hex,
                hash_ip("change-me-in-production", IP_HOME)
            );
            assert_eq!(tx_count, 10);
            assert!(!already_registered);
        }
        other => panic!("esperaba aprobación, llegó {:?}", other),
    }
    assert!(s.registration_for(ADDR_A).is_some());
    assert!(
        s.registration_for(ADDR_A).unwrap().ip_hash != IP_HOME,
        "la IP no se guarda en claro"
    );
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn one_wallet_per_ip_rejects_a_second_wallet() {
    let (mut s, dir) = store("one");
    let rules = SybilRules::default();
    let vpn = VpnDetector::default();

    assert!(approved(evaluate(
        &mut s,
        &rules,
        &vpn,
        &req(ADDR_A, IP_HOME, 12),
        NOW
    )));

    match evaluate(&mut s, &rules, &vpn, &req(ADDR_B, IP_HOME, 12), NOW) {
        Decision::Rejected { code, .. } => assert_eq!(code, RejectCode::IpAlreadyUsed),
        other => panic!("esperaba IpAlreadyUsed, llegó {:?}", other),
    }
    assert_eq!(s.data.registrations.len(), 1);

    // Otra IP sí puede registrar otra wallet.
    assert!(approved(evaluate(
        &mut s,
        &rules,
        &vpn,
        &req(ADDR_B, IP_WORK, 12),
        NOW
    )));
    assert_eq!(s.data.registrations.len(), 2);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn same_wallet_same_ip_is_idempotent() {
    let (mut s, dir) = store("idem");
    let rules = SybilRules::default();
    let vpn = VpnDetector::default();

    assert!(approved(evaluate(
        &mut s,
        &rules,
        &vpn,
        &req(ADDR_A, IP_HOME, 10),
        NOW
    )));
    match evaluate(&mut s, &rules, &vpn, &req(ADDR_A, IP_HOME, 11), NOW + 60) {
        Decision::Approved {
            already_registered,
            tx_count,
            ..
        } => {
            assert!(already_registered);
            assert_eq!(tx_count, 11);
        }
        other => panic!("esperaba idempotencia, llegó {:?}", other),
    }
    assert_eq!(s.data.registrations.len(), 1);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn same_wallet_from_a_new_ip_updates_the_commitment() {
    let (mut s, dir) = store("roam");
    let rules = SybilRules::default();
    let vpn = VpnDetector::default();

    assert!(approved(evaluate(
        &mut s,
        &rules,
        &vpn,
        &req(ADDR_A, IP_HOME, 10),
        NOW
    )));
    assert!(approved(evaluate(
        &mut s,
        &rules,
        &vpn,
        &req(ADDR_A, IP_WORK, 10),
        NOW + 60
    )));

    assert_eq!(s.data.registrations.len(), 1, "no se duplica la wallet");
    assert_eq!(
        s.registration_for(ADDR_A).unwrap().ip_hash,
        hash_ip("change-me-in-production", IP_WORK)
    );
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn lookback_window_expires_the_ip_reservation() {
    let (mut s, dir) = store("lookback");
    let rules = SybilRules {
        lookback_days: 30,
        ..SybilRules::default()
    };
    let vpn = VpnDetector::default();

    assert!(approved(evaluate(
        &mut s,
        &rules,
        &vpn,
        &req(ADDR_A, IP_HOME, 10),
        NOW
    )));

    // 31 días después, la reserva de esa IP caduca.
    let later = NOW + 31 * 86_400;
    assert!(approved(evaluate(
        &mut s,
        &rules,
        &vpn,
        &req(ADDR_B, IP_HOME, 10),
        later
    )));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn vpn_and_datacenter_ips_are_rejected_before_anything_else() {
    let (mut s, dir) = store("vpn");
    let rules = SybilRules::default();
    let vpn = VpnDetector::default();

    for ip in [IP_AWS, "34.120.0.5", "54.3.3.3", "172.64.10.10"] {
        match evaluate(&mut s, &rules, &vpn, &req(ADDR_A, ip, 100), NOW) {
            Decision::Rejected { code, .. } => assert_eq!(code, RejectCode::VpnDetected, "{}", ip),
            other => panic!("{}: esperaba VpnDetected, llegó {:?}", ip, other),
        }
    }
    assert!(s.data.registrations.is_empty());

    // Con reject_vpn desactivado, la misma IP pasa (para tests/entornos locales).
    let relaxed = SybilRules {
        reject_vpn: false,
        ..SybilRules::default()
    };
    assert!(approved(evaluate(
        &mut s,
        &relaxed,
        &vpn,
        &req(ADDR_A, IP_AWS, 100),
        NOW
    )));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn invalid_ip_is_fail_closed() {
    let (mut s, dir) = store("badip");
    let rules = SybilRules::default();
    let vpn = VpnDetector::default();

    match evaluate(&mut s, &rules, &vpn, &req(ADDR_A, "not-an-ip", 100), NOW) {
        Decision::Rejected { code, .. } => assert_eq!(code, RejectCode::VpnDetected),
        other => panic!("esperaba rechazo, llegó {:?}", other),
    }
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn insufficient_onchain_activity_is_rejected() {
    let (mut s, dir) = store("txcount");
    let rules = SybilRules::default();
    let vpn = VpnDetector::default();

    for count in [0u64, 1, 9] {
        match evaluate(&mut s, &rules, &vpn, &req(ADDR_A, IP_HOME, count), NOW) {
            Decision::Rejected { code, .. } => assert_eq!(code, RejectCode::InsufficientTxCount),
            other => panic!("tx_count={}: esperaba rechazo, llegó {:?}", count, other),
        }
    }
    assert!(s.data.registrations.is_empty());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn missing_device_attestation_is_rejected() {
    let (mut s, dir) = store("attest");
    let mut r = req(ADDR_A, IP_HOME, 100);
    r.device_verified = false;

    match evaluate(
        &mut s,
        &SybilRules::default(),
        &VpnDetector::default(),
        &r,
        NOW,
    ) {
        Decision::Rejected { code, .. } => assert_eq!(code, RejectCode::DeviceNotAttested),
        other => panic!("esperaba DeviceNotAttested, llegó {:?}", other),
    }
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn non_p2mr_addresses_are_rejected() {
    let (mut s, dir) = store("addr");
    for addr in ["bc1qxyz", "tbtq1qshort", ""] {
        match evaluate(
            &mut s,
            &SybilRules::default(),
            &VpnDetector::default(),
            &req(addr, IP_HOME, 100),
            NOW,
        ) {
            Decision::Rejected { code, .. } => {
                assert_eq!(code, RejectCode::InvalidAddress, "{}", addr)
            }
            other => panic!("{}: esperaba InvalidAddress, llegó {:?}", addr, other),
        }
    }
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn ip_hashing_is_salted_and_deterministic() {
    assert_eq!(hash_ip("salt", IP_HOME), hash_ip("salt", IP_HOME));
    assert_ne!(hash_ip("salt", IP_HOME), hash_ip("other-salt", IP_HOME));
    assert_ne!(hash_ip("salt", IP_HOME), hash_ip("salt", IP_WORK));
    assert_eq!(hash_ip("salt", IP_HOME).len(), 64);
    assert!(!hash_ip("salt", IP_HOME).contains(IP_HOME));
}

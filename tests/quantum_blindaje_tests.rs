//! Tests de blindaje cuántico.

use quantum_wallet::quantum_threat::*;

#[cfg(feature = "qkd")]
use quantum_wallet::qkd::{ClavisXgDriver, QkdDriver, QkdSession};

#[cfg(feature = "pbit")]
use quantum_wallet::entropy::{EntropyMode, EntropySource, HybridEntropySource};

#[test]
fn test_ionq_threat_parameters() {
    let (qubits, days, logical, toffoli) = ionq_threat_parameters();
    assert_eq!(qubits, 19_397);
    assert!(days > 25.0 && days < 26.0);
    assert_eq!(logical, 1_457);
    assert_eq!(toffoli, 39_000_000);
}

#[test]
fn test_threat_escalation() {
    assert_eq!(estimate_threat(500), QuantumThreatLevel::Low);
    assert_eq!(estimate_threat(3_000), QuantumThreatLevel::Medium);
    assert_eq!(estimate_threat(15_000), QuantumThreatLevel::High);
    assert_eq!(estimate_threat(25_000), QuantumThreatLevel::Critical);
}

#[cfg(feature = "qkd")]
#[test]
fn test_qkd_driver_workflow() {
    let mut driver = ClavisXgDriver::new();
    assert!(driver.establish_session().is_err());

    driver.connect().unwrap();
    let mut session = driver.establish_session().unwrap();
    let data = b"private payload";
    let enc = session.encrypt(data);
    let dec = session.decrypt(&enc);
    assert_eq!(&dec[..], &data[..]);

    driver.close_session(&mut session);
    assert!(!session.is_active());
}

#[cfg(feature = "qkd")]
#[test]
fn test_qkd_session_establish() {
    let session = QkdSession::establish().unwrap();
    assert_eq!(session.key().len(), 32);
}

#[cfg(feature = "pbit")]
#[test]
fn test_hybrid_entropy() {
    let mut source = HybridEntropySource::new(EntropyMode::Hybrid);
    source.init().unwrap();
    let mut buf = [0u8; 48];
    source.fill_bytes(&mut buf).unwrap();
    assert!(buf.iter().any(|&b| b != 0));
}

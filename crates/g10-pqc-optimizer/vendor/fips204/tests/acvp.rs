//! NIST ACVP test vectors for ML-DSA (keyGen, sigGen, sigVer).
//!
//! Fetch them first with `scripts/fetch-acvp.sh`. Groups using HashML-DSA
//! (`preHash: "preHash"`) are skipped: that variant is not implemented yet.

use ml_dsa_threshold_fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use serde_json::Value;
use std::path::PathBuf;

fn load(dir: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/acvp")
        .join(dir)
        .join("internalProjection.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e} (run scripts/fetch-acvp.sh)", path.display()));
    serde_json::from_str(&text).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn field(t: &Value, k: &str) -> Vec<u8> {
    hex(t[k].as_str().unwrap_or_else(|| panic!("missing {k}")))
}

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into()
        .unwrap_or_else(|_| panic!("expected {N} bytes, got {}", v.len()))
}

/// Dispatch one operation to the right parameter set.
macro_rules! with_set {
    ($set:expr, $m:ident => $body:expr) => {
        match $set {
            "ML-DSA-44" => {
                use ml_dsa_44 as $m;
                $body
            }
            "ML-DSA-65" => {
                use ml_dsa_65 as $m;
                $body
            }
            "ML-DSA-87" => {
                use ml_dsa_87 as $m;
                $body
            }
            other => panic!("unknown parameter set {other}"),
        }
    };
}

#[test]
fn acvp_keygen() {
    let v = load("ML-DSA-keyGen-FIPS204");
    let mut n = 0;
    for g in v["testGroups"].as_array().unwrap() {
        let set = g["parameterSet"].as_str().unwrap();
        for t in g["tests"].as_array().unwrap() {
            let seed: [u8; 32] = arr(&field(t, "seed"));
            let (pk, sk) = with_set!(set, m => {
                let (pk, sk) = m::keygen_internal(&seed);
                (pk.to_vec(), sk.to_vec())
            });
            assert_eq!(pk, field(t, "pk"), "pk tcId {}", t["tcId"]);
            assert_eq!(sk, field(t, "sk"), "sk tcId {}", t["tcId"]);
            n += 1;
        }
    }
    assert_eq!(n, 75);
}

#[test]
fn acvp_siggen() {
    let v = load("ML-DSA-sigGen-FIPS204");
    let (mut n, mut skipped) = (0, 0);
    for g in v["testGroups"].as_array().unwrap() {
        if g["preHash"] == "preHash" {
            skipped += g["tests"].as_array().unwrap().len();
            continue;
        }
        let set = g["parameterSet"].as_str().unwrap();
        let deterministic = g["deterministic"].as_bool().unwrap();
        let external = g["signatureInterface"] == "external";
        let external_mu = g["externalMu"].as_bool().unwrap();
        for t in g["tests"].as_array().unwrap() {
            let rnd: [u8; 32] = if deterministic {
                [0; 32]
            } else {
                arr(&field(t, "rnd"))
            };
            let sig = with_set!(set, m => {
                let sk: m::SecretKey = arr(&field(t, "sk"));
                let sig = if external_mu {
                    m::sign_mu(&sk, &arr(&field(t, "mu")), &rnd)
                } else if external {
                    m::sign(&sk, &field(t, "message"), &field(t, "context"), &rnd).unwrap()
                } else {
                    m::sign_internal(&sk, &field(t, "message"), &rnd)
                };
                sig.to_vec()
            });
            assert_eq!(sig, field(t, "signature"), "tcId {}", t["tcId"]);
            n += 1;
        }
    }
    assert_eq!((n, skipped), (270, 90));
}

#[test]
fn acvp_sigver() {
    let v = load("ML-DSA-sigVer-FIPS204");
    let (mut n, mut skipped, mut rejected) = (0, 0, 0);
    for g in v["testGroups"].as_array().unwrap() {
        if g["preHash"] == "preHash" {
            skipped += g["tests"].as_array().unwrap().len();
            continue;
        }
        let set = g["parameterSet"].as_str().unwrap();
        let external = g["signatureInterface"] == "external";
        let external_mu = g["externalMu"].as_bool().unwrap();
        for t in g["tests"].as_array().unwrap() {
            let ok = with_set!(set, m => {
                let pk: m::PublicKey = arr(&field(t, "pk"));
                let sig: m::Signature = arr(&field(t, "signature"));
                if external_mu {
                    m::verify_mu(&pk, &arr(&field(t, "mu")), &sig)
                } else if external {
                    m::verify(&pk, &field(t, "message"), &field(t, "context"), &sig)
                } else {
                    m::verify_internal(&pk, &field(t, "message"), &sig)
                }
            });
            let want = t["testPassed"].as_bool().unwrap();
            assert_eq!(ok, want, "tcId {} ({})", t["tcId"], t["reason"]);
            if !want {
                rejected += 1;
            }
            n += 1;
        }
    }
    assert!(rejected > 0);
    assert_eq!((n, skipped), (135, 45));
}

#[test]
fn sign_then_verify_roundtrip() {
    let (pk, sk) = ml_dsa_65::keygen_internal(&[7u8; 32]);
    let msg = b"pay 2 USDT";
    let sig = ml_dsa_65::sign(&sk, msg, b"ctx", &[1u8; 32]).unwrap();
    assert!(ml_dsa_65::verify(&pk, msg, b"ctx", &sig));
    assert!(!ml_dsa_65::verify(&pk, b"pay 3 USDT", b"ctx", &sig));
    assert!(!ml_dsa_65::verify(&pk, msg, b"other", &sig));
    let mut bad = sig;
    bad[100] ^= 1;
    assert!(!ml_dsa_65::verify(&pk, msg, b"ctx", &bad));
}

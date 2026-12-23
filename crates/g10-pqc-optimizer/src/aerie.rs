//! Backend REAL de agregación ML-DSA-87 para G10: **Dovetail** (a16z /
//! LayerZero Labs, ePrint 2026/3543, MIT OR Apache-2.0), vendorizado en
//! `vendor/dovetail`.
//!
//! Contexto: el plan pedía integrar "Aerie" para ML-DSA-87. El repositorio
//! público de Aerie (`a16z/aerie`, ePrint 2026/2501) solo agrega Falcon-512
//! y Falcon-1024; la extensión a ML-DSA del paper ePrint 2026/2936 (Zhang &
//! Zhang) no tiene implementación pública enlazada. La implementación real
//! disponible de agregación ML-DSA-44/65/87 es **Dovetail** (publicada el
//! 2026-12-22), que además reporta agregados ~14× más pequeños que 2026/2936.
//! G10 usa Dovetail como backend real de `AggregateBatch` para ML-DSA-87.
//!
//! Esta ronda genera N firmas ML-DSA-87 reales con el cold wallet
//! (`quantum_wallet::dilithium::DilithiumKeyPair`, FIPS 204, modo puro con
//! contexto vacío), comprueba que cada registro cumple los límites acotados
//! de Dovetail, construye el `Statement`, prueba el lote completo, verifica
//! la prueba y mide tamaño y tiempos reales.

use std::time::Instant;

use dovetail::mldsa87::{prove, verify_with_setup, PublicRecord, Statement, VerifierSetup};
use dovetail_mldsa::{bounded::BoundedVerifyingKey, Error as MldsaError, ParameterSet};
use quantum_wallet::dilithium::DilithiumKeyPair;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

/// Implementación real usada como backend.
pub const BACKEND_IMPLEMENTATION: &str =
    "dovetail 1.0.0 (github.com/a16z/dovetail @ fe0def4; ePrint 2026/3543)";
/// Perfil agregado.
pub const BACKEND_PROFILE: &str = "ML-DSA-87 (FIPS 204, modo puro, contexto vacío)";
/// Tamaño de firma ML-DSA-87 cruda (FIPS 204).
pub const RAW_SIGNATURE_BYTES: usize = 4_627;
/// Tamaño de clave pública ML-DSA-87 (FIPS 204).
pub const RAW_PUBLIC_KEY_BYTES: usize = 2_592;
/// Umbral de tamaño del plan (Aerie/2026/2936: ~677–700 KB a 8 192 firmas).
pub const PLAN_THRESHOLD_BYTES: usize = 700_000;
/// Umbral de tiempo del plan a 8 192 firmas (~1,1–1,5 s, hardware de 16
/// núcleos del paper).
pub const PLAN_THRESHOLD_SECS: f64 = 1.5;
/// Tamaños de lote admitidos por Dovetail (potencias de dos, 256..=65536).
pub const ALLOWED_RECORDS: [usize; 9] =
    [256, 512, 1_024, 2_048, 4_096, 8_192, 16_384, 32_768, 65_536];
/// Número máximo de reintentos de clave por registro (límites acotados).
const MAX_ATTEMPTS: u32 = 4_096;

/// Configuración de la ronda.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AerieRoundConfig {
    pub signers: usize,
    pub threads: usize,
}

impl Default for AerieRoundConfig {
    fn default() -> Self {
        Self {
            signers: 8_192,
            threads: std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(1),
        }
    }
}

/// Resultado medido con criptografía real de Dovetail.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AerieRoundReport {
    pub implementation: String,
    pub profile: String,
    pub signers: usize,
    pub distinct_keys: usize,
    pub threads: usize,
    pub replacements: u64,
    pub keygen_sign_secs: f64,
    pub setup_secs: f64,
    pub prove_secs: f64,
    pub verify_secs: f64,
    pub raw_signature_bytes: usize,
    pub proof_bytes: usize,
    pub bytes_per_signature: f64,
    pub compression_ratio: f64,
    pub verified: bool,
    pub plan_threshold_bytes: usize,
    pub plan_threshold_secs: f64,
    pub size_ok: bool,
    pub time_ok: bool,
    pub paper_n8192_proof_bytes: usize,
    pub paper_n8192_prove_secs: f64,
    pub paper_hardware: String,
    pub verdict: String,
}

/// Deriva el seed de 48 B para la clave `index` con el intento `attempt`.
fn derive_master_seed(index: usize, attempt: u32) -> [u8; 48] {
    let mut hasher = Sha512::new();
    hasher.update(b"G10-AERIE-DOVETAIL-MLDSAA87|");
    hasher.update((index as u64).to_le_bytes());
    hasher.update(attempt.to_le_bytes());
    let digest = hasher.finalize();
    let mut seed = [0u8; 48];
    seed.copy_from_slice(&digest[..48]);
    seed
}

/// Mensaje determinista por registro (bytes de mensaje únicos).
fn record_message(index: usize) -> Vec<u8> {
    format!("G10-AERIE-DOVETAIL-87|slot={index:05}").into_bytes()
}

/// Registro real: (clave pública, mensaje, firma, intentos de límite acotado).
type Record = (Vec<u8>, Vec<u8>, Vec<u8>, u32);

/// Genera un registro real (clave ML-DSA-87 del cold wallet + firma FIPS 204)
/// que cumple los límites acotados de Dovetail.
fn build_record(index: usize) -> Result<Record, String> {
    let message = record_message(index);
    for attempt in 0..MAX_ATTEMPTS {
        let seed = derive_master_seed(index, attempt);
        let keypair = DilithiumKeyPair::from_seed(&seed);
        let public_key = keypair.public_key_bytes();
        if public_key.len() != RAW_PUBLIC_KEY_BYTES {
            return Err(format!(
                "pk ML-DSA-87 de {} B (esperado {RAW_PUBLIC_KEY_BYTES})",
                public_key.len()
            ));
        }
        let bounded = match BoundedVerifyingKey::new(ParameterSet::MlDsa87, &public_key) {
            Ok(bounded) => bounded,
            Err(MldsaError::MatrixCapacity) => continue,
            Err(error) => return Err(format!("BoundedVerifyingKey: {error}")),
        };
        let signature = keypair.sign(&message);
        if signature.len() != RAW_SIGNATURE_BYTES {
            return Err(format!(
                "firma ML-DSA-87 de {} B (esperado {RAW_SIGNATURE_BYTES})",
                signature.len()
            ));
        }
        match bounded.prepare(&message, &signature) {
            Ok(_) => return Ok((public_key, message, signature, attempt)),
            Err(MldsaError::ChallengeCapacity) => continue,
            Err(error) => return Err(format!("prepare: {error}")),
        }
    }
    Err(format!(
        "registro {index}: agotados los {MAX_ATTEMPTS} intentos de límites acotados"
    ))
}

/// Ejecuta la ronda real de agregación ML-DSA-87 con Dovetail.
///
/// Requiere que el pool global de rayon ya esté configurado (el binario
/// `g10_aerie_round` lo hace con `--threads` y stacks de 8 MiB, como exige
/// Dovetail).
pub fn run_aerie_round(
    cfg: &AerieRoundConfig,
    progress: &mut dyn FnMut(&str),
) -> Result<AerieRoundReport, String> {
    if !ALLOWED_RECORDS.contains(&cfg.signers) {
        return Err(format!(
            "Dovetail solo admite potencias de dos entre 256 y 65536; recibido {}",
            cfg.signers
        ));
    }
    if cfg.threads == 0 {
        return Err("threads debe ser >= 1".to_string());
    }

    progress(&format!(
        "generando {} claves y firmas ML-DSA-87 reales (cold wallet, FIPS 204)",
        cfg.signers
    ));
    let started = Instant::now();
    let records: Vec<Record> = (0..cfg.signers)
        .into_par_iter()
        .map(build_record)
        .collect::<Result<Vec<_>, String>>()?;
    let keygen_sign_secs = started.elapsed().as_secs_f64();
    let replacements: u64 = records.iter().map(|r| u64::from(r.3)).sum();

    progress("construyendo Statement público de Dovetail");
    let public_records: Vec<PublicRecord> = records
        .iter()
        .map(|(pk, msg, _, _)| PublicRecord::new(pk, msg).map_err(|e| format!("PublicRecord: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    let distinct_keys = {
        let mut keys = std::collections::HashSet::with_capacity(public_records.len());
        for (pk, _, _, _) in &records {
            keys.insert(pk.as_slice());
        }
        keys.len()
    };
    let statement = Statement::new(public_records).map_err(|e| format!("Statement: {e}"))?;

    let setup_started = Instant::now();
    let setup = VerifierSetup::new(cfg.signers).map_err(|e| format!("VerifierSetup: {e}"))?;
    let setup_secs = setup_started.elapsed().as_secs_f64();

    let signature_refs: Vec<&[u8]> = records
        .iter()
        .map(|(_, _, sig, _)| sig.as_slice())
        .collect();
    progress(&format!(
        "probando el lote de {} firmas ML-DSA-87 (Dovetail, {} hilos)",
        cfg.signers, cfg.threads
    ));
    let prove_started = Instant::now();
    let proof = prove(&statement, &signature_refs).map_err(|e| format!("prove: {e}"))?;
    let prove_secs = prove_started.elapsed().as_secs_f64();

    progress("verificando la prueba agregada con Dovetail");
    let verify_started = Instant::now();
    let verified = verify_with_setup(&setup, &statement, &proof).is_ok();
    let verify_secs = verify_started.elapsed().as_secs_f64();
    if !verified {
        return Err("verify_with_setup rechazó la prueba".to_string());
    }
    if distinct_keys != cfg.signers {
        return Err(format!(
            "claves distintas {distinct_keys} != firmantes {}",
            cfg.signers
        ));
    }

    let proof_bytes = proof.len();
    let raw_signature_bytes = cfg.signers * RAW_SIGNATURE_BYTES;
    let bytes_per_signature = proof_bytes as f64 / cfg.signers as f64;
    let compression_ratio = raw_signature_bytes as f64 / proof_bytes as f64;
    let size_ok = proof_bytes <= PLAN_THRESHOLD_BYTES;
    let time_ok = prove_secs <= PLAN_THRESHOLD_SECS;
    let verdict = format!(
        "Dovetail real ML-DSA-87 N={} ({} claves distintas, {} hilos): prueba {} B ({:.2} B/firma, {:.1}x vs crudo), \
         prove {:.3} s, verify {:.3} s, generación+forma {:.2} s. Umbrales del plan: <= {} B {} / <= {:.2} s {} (tiempo dependiente del hardware)",
        cfg.signers,
        distinct_keys,
        cfg.threads,
        proof_bytes,
        bytes_per_signature,
        compression_ratio,
        prove_secs,
        verify_secs,
        keygen_sign_secs,
        PLAN_THRESHOLD_BYTES,
        if size_ok { "PASA" } else { "FALLA" },
        PLAN_THRESHOLD_SECS,
        if time_ok { "PASA" } else { "FALLA" },
    );

    Ok(AerieRoundReport {
        implementation: BACKEND_IMPLEMENTATION.to_string(),
        profile: BACKEND_PROFILE.to_string(),
        signers: cfg.signers,
        distinct_keys,
        threads: cfg.threads,
        replacements,
        keygen_sign_secs,
        setup_secs,
        prove_secs,
        verify_secs,
        raw_signature_bytes,
        proof_bytes,
        bytes_per_signature,
        compression_ratio,
        verified,
        plan_threshold_bytes: PLAN_THRESHOLD_BYTES,
        plan_threshold_secs: PLAN_THRESHOLD_SECS,
        size_ok,
        time_ok,
        paper_n8192_proof_bytes: 113_178,
        paper_n8192_prove_secs: 0.726,
        paper_hardware:
            "Apple M5 Max, 18 núcleos, 128 GiB (tabla ML-DSA-87 del README de Dovetail)".to_string(),
        verdict,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rejects_non_dovetail_batch_sizes() {
        let mut progress = |_: &str| {};
        let cfg = AerieRoundConfig {
            signers: 1_000,
            ..Default::default()
        };
        assert!(run_aerie_round(&cfg, &mut progress).is_err());
        let cfg = AerieRoundConfig {
            signers: 128,
            ..Default::default()
        };
        assert!(run_aerie_round(&cfg, &mut progress).is_err());
        let cfg = AerieRoundConfig {
            signers: 8_192,
            threads: 0,
        };
        assert!(run_aerie_round(&cfg, &mut progress).is_err());
    }

    #[test]
    fn production_sizes_are_fips204_mldsa87() {
        assert_eq!(RAW_SIGNATURE_BYTES, 4_627);
        assert_eq!(RAW_PUBLIC_KEY_BYTES, 2_592);
        assert_eq!(PLAN_THRESHOLD_BYTES, 700_000);
        assert_eq!(ALLOWED_RECORDS[5], 8_192);
        assert_eq!(8_192 * RAW_SIGNATURE_BYTES, 37_904_384);
    }

    #[test]
    fn seeded_message_and_key_are_deterministic_and_distinct() {
        let a = build_record(0).expect("registro 0");
        let b = build_record(1).expect("registro 1");
        assert_ne!(a.0, b.0);
        assert_ne!(a.1, b.1);
        assert_eq!(a.0.len(), RAW_PUBLIC_KEY_BYTES);
        assert_eq!(a.2.len(), RAW_SIGNATURE_BYTES);
        let again = build_record(0).expect("registro 0 repetido");
        assert_eq!(a.0, again.0);
        assert_eq!(a.2, again.2);
        assert_eq!(a.3, again.3);
    }
}

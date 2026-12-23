//! Integración de **Lemur real** (`lemur-rs`, github.com/lemur-sig/lemur,
//! ePrint 2026/1161, MIT) para la ronda de agregación de 2^13 firmantes.
//!
//! Sustituye la ronda paramétrica de `lemur.rs` (modelo de Lemur+, ePrint
//! 2026/2054: 57 344 B y 7,75 s) por criptografía real con la implementación
//! vendorizada en `vendor/lemur-rs` y el perfil embarcado `D256_K4`
//! (d=256, k=4, τ=20, N=1024). Se mide el tamaño serializado real de la firma
//! agregada (`agg_sig_encode`, N=8192) y los tiempos reales de agregación
//! (pre-verificación + randomizers + agregación KOTS + agregación HVC +
//! comprobación aVrfy) y de verificación agregada.
//!
//! **Fixture replicado y memoria**: el keygen de Lemur es O(2^τ) (τ=20,
//! ~10^6 hojas HVC) y tarda minutos por firmante único; igual que el
//! benchmark oficial, se generan `unique_signers` claves reales (2) y se
//! replican a N=8192. Materializar 8192 aperturas HVC completas costaría
//! ~8 GB de RAM (más que la máquina); por eso la agregación se ejecuta con
//! las mismas funciones internas de lemur-rs (`aggregate_kots_z`,
//! `aggregate_openings_any`, `hash_to_randomizers_pub`, `lemur_ivrfy`,
//! `lemur_avrfy`) sobre las listas de N referencias/pesos reales, sin
//! duplicar los openings. La equivalencia byte a byte con `lemur_aggregate`
//! se comprueba en la misma ejecución para N=16 firmantes replicados.

use std::time::Instant;

use lemur_rs::codec::{
    agg_sig_decode, agg_sig_encode, pk_encode_with_profile, sig_decode, sig_encode, sizes,
};
use lemur_rs::hvc::{aggregate_openings_any, HvcOpening};
use lemur_rs::kots::KotsSig;
use lemur_rs::lemur::{
    bench_internals::{aggregate_kots_z, concat_pk_bytes_pub, hash_to_randomizers_pub},
    lemur_aggregate, lemur_avrfy, lemur_ivrfy, lemur_keygen, lemur_setup_with_profile,
    lemur_sign_stateful_mut, LemurAggSig, LemurPk, LemurPp, LemurSig,
};
use lemur_rs::profile::D256_K4;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::pqc::LemurPlusParams;

/// Identificación de la implementación real.
pub const REAL_IMPLEMENTATION: &str = "lemur-rs 0.1.0 (github.com/lemur-sig/lemur @ 0a32529)";
/// Perfil embarcado de lemur-rs.
pub const REAL_PROFILE: &str = "d256_k4";
/// Profundidad del árbol HVC del perfil.
pub const REAL_TAU: usize = 20;
/// N de la comprobación de equivalencia con `lemur_aggregate`.
pub const EQUIVALENCE_N: usize = 16;

/// Configuración de la ronda real.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealRoundConfig {
    pub signers: usize,
    pub unique_signers: usize,
    pub slot: usize,
    pub message: String,
}

impl Default for RealRoundConfig {
    fn default() -> Self {
        Self {
            signers: 8_192,
            unique_signers: 2,
            slot: 0,
            message: "G10 Lemur real round".to_string(),
        }
    }
}

/// Resultado medido con criptografía real de Lemur.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealLemurRound {
    pub implementation: String,
    pub profile: String,
    pub tau: usize,
    pub signers: usize,
    pub unique_signers: usize,
    pub slot: usize,
    pub keygen_secs: Vec<f64>,
    pub stateful_sign_secs: Vec<f64>,
    pub pk_bytes: usize,
    pub individual_sig_bytes: usize,
    pub aggregation_secs: f64,
    pub avrfy_secs: f64,
    pub aggregate_bytes: usize,
    pub predicted_aggregate_bytes: usize,
    pub attempt: usize,
    pub verified: bool,
    pub encoding_roundtrip: bool,
    pub equivalence_n16_ok: bool,
    pub lemur_plus_model_bytes: u32,
    pub lemur_plus_model_secs: f64,
    pub size_deviation_pct: f64,
    pub time_deviation_pct: f64,
    pub size_ok_model_threshold: bool,
    pub time_ok_model_threshold: bool,
    pub verdict: String,
}

fn derive_seed(index: usize) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"G10-LEMUR-REAL-SEED|");
    hasher.update((index as u64).to_le_bytes());
    let digest = hasher.finalize();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&digest);
    seed
}

/// Agregación real de Lemur sobre un fixture replicado (`pks[i]` usa
/// `unique_sigs[i % unique_sigs.len()]`), replicando el algoritmo de
/// `lemur_aggregate` sin materializar N aperturas HVC duplicadas.
///
/// Incluye en el tiempo la pre-verificación individual de las N posiciones,
/// igual que `lemur_aggregate` (rayon-parallel).
pub fn aggregate_replicated(
    pp: &LemurPp,
    pks: &[LemurPk],
    t: usize,
    msg: &[u8],
    unique_sigs: &[LemurSig],
) -> Result<(LemurAggSig, f64), String> {
    let n = pks.len();
    let u = unique_sigs.len();
    if n == 0 || u == 0 || n < u {
        return Err("fixture replicado inválido".to_string());
    }
    let profile = pp.profile;
    let started = Instant::now();

    // 1. Pre-verificación individual de las N posiciones (paralela).
    (0..n).into_par_iter().try_for_each(|i| {
        lemur_ivrfy(pp, &pks[i], t, msg, &unique_sigs[i % u]).map_err(|e| e.to_string())
    })?;

    let pks_bytes = concat_pk_bytes_pub(pks);

    // Fixture ligero: N z reales (copia de las u únicas), openings vacías.
    // Solo `aggregate_kots_z` consume `sigs_light`; los openings se agregan
    // por referencias a las u aperturas reales.
    let sigs_light: Vec<LemurSig> = (0..n)
        .map(|i| LemurSig {
            z: KotsSig(unique_sigs[i % u].z.0.clone()),
            opening: HvcOpening {
                path_labels: Vec::new(),
                sibling_labels: Vec::new(),
                u: Vec::new(),
            },
        })
        .collect();
    let opening_refs: Vec<&HvcOpening> = (0..n).map(|i| &unique_sigs[i % u].opening).collect();

    let gamma = profile.gamma;
    for attempt in 1..=gamma {
        let ws = hash_to_randomizers_pub(t, msg, &pks_bytes, attempt, n, profile);
        let z_agg = aggregate_kots_z(&ws, &sigs_light, profile);
        let d_agg = aggregate_openings_any(&ws, &opening_refs, profile);
        let sigma_agg = LemurAggSig {
            z_agg: KotsSig(z_agg),
            d_agg,
            attempt,
        };
        if lemur_avrfy(pp, pks, t, msg, &sigma_agg).is_ok() {
            return Ok((sigma_agg, started.elapsed().as_secs_f64()));
        }
    }
    Err(format!(
        "lemur_aggregate replicado: se agotaron los {gamma} intentos"
    ))
}

/// Ejecuta la ronda real de Lemur con N firmantes (`N=8192` por defecto).
///
/// `progress` recibe mensajes de avance (keygen por firmante, agregación...).
pub fn run_real_round(
    cfg: &RealRoundConfig,
    progress: &mut dyn FnMut(&str),
) -> Result<RealLemurRound, String> {
    if cfg.signers < 2 {
        return Err("Lemur es multifirma: se requiere signers >= 2".to_string());
    }
    if cfg.unique_signers == 0 || cfg.unique_signers > cfg.signers {
        return Err("unique_signers debe estar en [1, signers]".to_string());
    }
    if cfg.slot != 0 {
        return Err(
            "esta ronda usa la firma con estado (BDS08) desde el slot 0; use slot=0".to_string(),
        );
    }
    let kots_seed = [0u8; 32];
    let hvc_seed = [1u8; 32];
    let profile = &D256_K4;
    progress("lemur_setup (D256_K4, tau=20)");
    let pp = lemur_setup_with_profile(&kots_seed, &hvc_seed, profile);
    let msg = cfg.message.as_bytes();

    let mut keygen_secs = Vec::with_capacity(cfg.unique_signers);
    let mut sign_secs = Vec::with_capacity(cfg.unique_signers);
    let mut base_pks: Vec<LemurPk> = Vec::with_capacity(cfg.unique_signers);
    let mut base_sigs: Vec<Vec<u8>> = Vec::with_capacity(cfg.unique_signers);
    let mut pk_bytes = 0_usize;
    let mut individual_sig_bytes = 0_usize;
    for i in 0..cfg.unique_signers {
        let seed = derive_seed(i);
        progress(&format!(
            "keygen firmante {}/{} (O(2^tau), tarda minutos)",
            i + 1,
            cfg.unique_signers
        ));
        let t = Instant::now();
        let (_sk, mut state, pk_i) = lemur_keygen(&pp, &seed);
        keygen_secs.push(t.elapsed().as_secs_f64());
        progress(&format!(
            "firmando con estado firmante {}/{}",
            i + 1,
            cfg.unique_signers
        ));
        let t = Instant::now();
        let (sig, slot) = lemur_sign_stateful_mut(&pp, &mut state, msg, Some(cfg.slot))
            .map_err(|e| format!("firma con estado: {e}"))?;
        if slot != cfg.slot {
            return Err(format!("slot devuelto {slot} != {}", cfg.slot));
        }
        sign_secs.push(t.elapsed().as_secs_f64());
        let enc = sig_encode(&sig, &pp.hvc_pp);
        if i == 0 {
            pk_bytes = pk_encode_with_profile(&pk_i, profile).len();
            individual_sig_bytes = enc.len();
        }
        base_pks.push(pk_i);
        base_sigs.push(enc);
    }

    progress("decodificando las firmas únicas reales");
    let unique_sigs: Vec<LemurSig> = base_sigs
        .iter()
        .map(|enc| sig_decode(enc, &pp, cfg.slot).map_err(|e| format!("sig_decode: {e}")))
        .collect::<Result<_, _>>()?;

    // Equivalencia byte a byte entre `lemur_aggregate` y `aggregate_replicated`
    // con N=16 firmantes replicados.
    let eq_n = EQUIVALENCE_N.min(cfg.signers);
    let pks_eq: Vec<LemurPk> = (0..eq_n)
        .map(|i| base_pks[i % cfg.unique_signers].clone())
        .collect();
    let sigs_eq: Vec<LemurSig> = (0..eq_n)
        .map(|i| sig_decode(&base_sigs[i % cfg.unique_signers], &pp, cfg.slot))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("sig_decode eq: {e}"))?;
    let agg_direct = lemur_aggregate(&pp, &pks_eq, cfg.slot, msg, &sigs_eq)
        .map_err(|e| format!("lemur_aggregate eq: {e}"))?;
    let (agg_rep_eq, _) = aggregate_replicated(&pp, &pks_eq, cfg.slot, msg, &unique_sigs)?;
    let equivalence_n16_ok =
        agg_sig_encode(&agg_direct, eq_n, &pp) == agg_sig_encode(&agg_rep_eq, eq_n, &pp);
    if !equivalence_n16_ok {
        return Err("aggregate_replicated difiere de lemur_aggregate en N=16".to_string());
    }
    progress(&format!("equivalencia con lemur_aggregate en N={eq_n}: OK"));

    progress(&format!(
        "ronda real N={} con fixture replicado",
        cfg.signers
    ));
    let pks: Vec<LemurPk> = (0..cfg.signers)
        .map(|i| base_pks[i % cfg.unique_signers].clone())
        .collect();
    let (agg, aggregation_secs) = aggregate_replicated(&pp, &pks, cfg.slot, msg, &unique_sigs)?;
    let encoded = agg_sig_encode(&agg, cfg.signers, &pp);
    let aggregate_bytes = encoded.len();
    let attempt = agg.attempt;

    progress("decodificando y verificando con lemur_avrfy");
    let decoded = agg_sig_decode(&encoded, &pp, cfg.slot, cfg.signers);
    let (encoding_roundtrip, t) = match &decoded {
        Ok(_) => (true, Instant::now()),
        Err(_) => (false, Instant::now()),
    };
    let verified = match &decoded {
        Ok(d) => lemur_avrfy(&pp, &pks, cfg.slot, msg, d).is_ok(),
        Err(_) => false,
    };
    let avrfy_secs = t.elapsed().as_secs_f64();
    if !encoding_roundtrip {
        return Err("agg_sig_decode falló tras agg_sig_encode".to_string());
    }

    let predicted_aggregate_bytes = sizes(&pp, cfg.signers)
        .into_iter()
        .find(|(name, _)| name.starts_with("aggregated sig"))
        .map(|(_, v)| v)
        .unwrap_or(0);
    let model = LemurPlusParams::default();
    let model_bytes = model.aggregate_bytes;
    let model_secs = model.aggregate_secs;
    let size_deviation_pct =
        (aggregate_bytes as f64 - f64::from(model_bytes)) / f64::from(model_bytes) * 100.0;
    let time_deviation_pct = (aggregation_secs - model_secs) / model_secs * 100.0;
    let size_ok_model_threshold = aggregate_bytes <= model_bytes as usize;
    let time_ok_model_threshold = aggregation_secs <= model_secs;

    let verdict =
        format!(
        "Lemur real (lemur-rs, D256_K4) N={}: agregado {} B, agregación {:.3} s, avrfy {:.3} s. \
         Modelo Lemur+ (parámetro): {} B / {:.2} s -> desviación {:+.2} % tamaño, {:+.2} % tiempo. \
         Falsador F3 (<= {} B y <= {:.2} s): {} (tamaño {} / tiempo {})",
        cfg.signers,
        aggregate_bytes,
        aggregation_secs,
        avrfy_secs,
        model_bytes,
        model_secs,
        size_deviation_pct,
        time_deviation_pct,
        model_bytes,
        model_secs,
        if size_ok_model_threshold && time_ok_model_threshold {
            "SE MANTIENE"
        } else {
            "NO SE SOSTIENE con Lemur real"
        },
        if size_ok_model_threshold { "OK" } else { "FALLA" },
        if time_ok_model_threshold { "OK" } else { "FALLA" },
    );

    Ok(RealLemurRound {
        implementation: REAL_IMPLEMENTATION.to_string(),
        profile: REAL_PROFILE.to_string(),
        tau: REAL_TAU,
        signers: cfg.signers,
        unique_signers: cfg.unique_signers,
        slot: cfg.slot,
        keygen_secs,
        stateful_sign_secs: sign_secs,
        pk_bytes,
        individual_sig_bytes,
        aggregation_secs,
        avrfy_secs,
        aggregate_bytes,
        predicted_aggregate_bytes,
        attempt,
        verified,
        encoding_roundtrip,
        equivalence_n16_ok,
        lemur_plus_model_bytes: model_bytes,
        lemur_plus_model_secs: model_secs,
        size_deviation_pct,
        time_deviation_pct,
        size_ok_model_threshold,
        time_ok_model_threshold,
        verdict,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_size_prediction_for_8192_exceeds_lemur_plus_model() {
        // El setup de parámetros es rápido (~10 ms); solo se consulta la
        // estimación real de codec::sizes, sin ejecutar keygen O(2^tau).
        let pp = lemur_setup_with_profile(&[0u8; 32], &[1u8; 32], &D256_K4);
        let rows = sizes(&pp, 8_192);
        let agg = rows
            .iter()
            .find(|(name, _)| name.starts_with("aggregated sig"))
            .map(|(_, v)| *v)
            .expect("fila aggregated sig");
        let model = LemurPlusParams::default();
        assert!(
            agg > model.aggregate_bytes as usize,
            "lemur-rs D256_K4 N=8192 predice {agg} B > modelo Lemur+ {} B",
            model.aggregate_bytes
        );
        assert!(agg > 200_000);
        // Tamaños individuales reales del perfil.
        let pk = rows
            .iter()
            .find(|(n, _)| n.starts_with("pk "))
            .map(|(_, v)| *v)
            .unwrap_or(0);
        assert_eq!(pk, 2_752);
        let sig = rows
            .iter()
            .find(|(n, _)| n.starts_with("individual sig"))
            .map(|(_, v)| *v)
            .unwrap_or(0);
        assert_eq!(sig, 80_064);
    }

    #[test]
    fn real_config_rejects_invalid_inputs() {
        let mut progress = |_: &str| {};
        let cfg = RealRoundConfig {
            signers: 1,
            ..Default::default()
        };
        assert!(run_real_round(&cfg, &mut progress).is_err());
        let cfg = RealRoundConfig {
            unique_signers: 0,
            ..Default::default()
        };
        assert!(run_real_round(&cfg, &mut progress).is_err());
        let cfg = RealRoundConfig {
            slot: 5,
            ..Default::default()
        };
        assert!(run_real_round(&cfg, &mut progress).is_err());
    }
}

//! Puerta de autorización de compras: criptografía + anti-sybil.
//!
//! Orden fail-closed:
//! 1. Verificar firma ML-DSA-87 de la cold wallet y binding pubkey→P2MR.
//! 2. Aplicar las reglas anti-sybil (IP, tx on-chain, atestación, VPN).
//! 3. Solo si ambas pasan se firma la autorización Ed25519.
//!
//! Un rechazo anti-sybil no emite autorización y no debe reintentarse con el
//! mismo challenge: el challenge ya se consumió antes de llegar aquí.

use ed25519_dalek::SigningKey;
use points_core::tiers::TierTable;

use crate::purchase_authorizer::{self, Authorization, AuthorizeError, PurchaseIntent};
use crate::store::Store;
use crate::sybil::{self, Decision, RejectCode, SybilRules, VpnDetector};
use crate::verifier::TxCountVerifier;

/// Señales que no dependen del usuario: IP del request y timestamp.
#[derive(Debug, Clone)]
pub struct SybilContext {
    pub ip: String,
    pub now: i64,
}

/// Origen del `tx_count`. En producción el servidor lo obtiene del indexador
/// y lo pasa como `Provided`; `Provided` desde la CLI exige
/// `--allow-cli-tx-count` (solo tests).
pub enum TxCountSource<'a> {
    Verified(&'a dyn TxCountVerifier),
    Provided(u64),
}

#[derive(Debug)]
pub enum PurchaseAuthorization {
    Approved(Authorization),
    Rejected { code: RejectCode, reason: String },
}

/// Verifica la intención, aplica anti-sybil y, solo si todo pasa, firma.
///
/// Los parámetros van explícitos a propósito: es la puerta de seguridad y cada
/// uno debe verse en la revisión. Agruparlos en un struct ocultaría parte del
/// flujo al auditor, así que se acepta el límite de clippy para esta función.
#[allow(clippy::too_many_arguments)]
pub fn authorize_purchase(
    intent: &PurchaseIntent,
    table: &TierTable,
    backend_key: &SigningKey,
    store: &mut Store,
    rules: &SybilRules,
    vpn: &VpnDetector,
    ctx: &SybilContext,
    tx_source: TxCountSource<'_>,
) -> Result<PurchaseAuthorization, AuthorizeError> {
    // 1. Criptografía: firma ML-DSA-87 + binding a la dirección P2MR.
    let verified = purchase_authorizer::verify_intent(intent, table)?;

    // 2. Actividad on-chain desde el indexador. Si falla, no se autoriza.
    let tx_count = match tx_source {
        TxCountSource::Verified(verifier) => match verifier.tx_count(&intent.btq_address) {
            Ok(count) => count,
            Err(e) => {
                return Ok(PurchaseAuthorization::Rejected {
                    code: RejectCode::TxCountUnavailable,
                    reason: e.to_string(),
                })
            }
        },
        TxCountSource::Provided(count) => count,
    };

    // 3. Anti-sybil. `device_verified` es true porque el paso 1 ya pasó.
    let request = sybil::RegistrationRequest {
        btq_address: intent.btq_address.clone(),
        ip: ctx.ip.clone(),
        tx_count,
        device_verified: true,
    };

    match sybil::evaluate(store, rules, vpn, &request, ctx.now) {
        Decision::Rejected { code, reason } => Ok(PurchaseAuthorization::Rejected { code, reason }),
        Decision::Approved { .. } => Ok(PurchaseAuthorization::Approved(
            purchase_authorizer::issue_authorization(
                intent,
                verified.challenge,
                verified.price_usdc_units,
                backend_key,
            ),
        )),
    }
}

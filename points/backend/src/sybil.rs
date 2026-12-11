//! Motor anti-sybil del programa de puntos (fase CLI de escritorio).
//!
//! Reglas, en orden y fail-closed:
//!
//! 1. Dirección BTQ P2MR plausible.
//! 2. Atestación de dispositivo: el llamante ya verificó la firma ML-DSA-87 de
//!    la cold wallet sobre el challenge del backend (`device_verified`).
//! 3. IP no pertenece a datacenter/VPN conocido.
//! 4. `tx_count` on-chain ≥ mínimo (10 por defecto).
//! 5. Como máximo N wallets distintas por IP dentro de la ventana de lookback
//!    (1 por defecto). La misma wallet desde la misma IP es idempotente.
//!
//! La IP nunca se guarda en claro: se persiste `sha256(salt || ":" || ip)`.
//! Sin WiFi, sin apps móviles: el CLI de escritorio no expone esas señales.

use crate::store::{RegistrationRecord, Store};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::IpAddr;

/// CIDRs de hosting/VPN que nunca cuentan como usuario residencial.
pub const DATACENTER_CIDRS: &[&str] = &[
    "3.0.0.0/8",
    "18.0.0.0/8",
    "34.0.0.0/8",
    "35.0.0.0/8",
    "52.0.0.0/8",
    "54.0.0.0/8",
    "104.16.0.0/12",
    "172.64.0.0/13",
    "185.199.108.0/22",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SybilRules {
    pub max_wallets_per_ip: usize,
    pub min_tx_count: u64,
    pub lookback_days: i64,
    pub server_salt: String,
    pub reject_vpn: bool,
}

impl Default for SybilRules {
    fn default() -> Self {
        Self {
            max_wallets_per_ip: 1,
            min_tx_count: 10,
            lookback_days: 30,
            server_salt: "change-me-in-production".into(),
            reject_vpn: true,
        }
    }
}

/// Petición de registro (una vez verificada la firma ML-DSA-87).
#[derive(Debug, Clone)]
pub struct RegistrationRequest {
    pub btq_address: String,
    pub ip: String,
    pub tx_count: u64,
    /// Resultado de `device_attestation` (firma ML-DSA-87 + binding pubkey→P2MR).
    pub device_verified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectCode {
    InvalidAddress,
    DeviceNotAttested,
    VpnDetected,
    InsufficientTxCount,
    IpAlreadyUsed,
    StoreError,
    /// No se pudo obtener el `tx_count` del indexador (fail-closed).
    TxCountUnavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Decision {
    Approved {
        btq_address: String,
        ip_commitment_hex: String,
        tx_count: u64,
        already_registered: bool,
    },
    Rejected {
        code: RejectCode,
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SybilError {
    InvalidIp,
}

/// Clasificador de IPs contra la lista de datacenter/VPN.
#[derive(Debug, Clone)]
pub struct VpnDetector {
    nets: Vec<IpNet>,
}

impl Default for VpnDetector {
    fn default() -> Self {
        Self::from_cidrs(DATACENTER_CIDRS)
    }
}

impl VpnDetector {
    pub fn from_cidrs(cidrs: &[&str]) -> Self {
        Self {
            nets: cidrs.iter().filter_map(|c| c.parse().ok()).collect(),
        }
    }

    /// `true` si la IP es de datacenter/VPN conocida.
    pub fn is_vpn_or_datacenter(&self, ip: &str) -> Result<bool, SybilError> {
        let addr: IpAddr = ip.parse().map_err(|_| SybilError::InvalidIp)?;
        Ok(self.nets.iter().any(|net| net.contains(&addr)))
    }
}

/// `sha256(server_salt || ":" || ip)` en hex.
pub fn hash_ip(salt: &str, ip: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(ip.as_bytes());
    hex::encode(hasher.finalize())
}

fn rejected(code: RejectCode, reason: impl Into<String>) -> Decision {
    Decision::Rejected {
        code,
        reason: reason.into(),
    }
}

/// Aplica las reglas. Registra en el store solo si aprueba.
pub fn evaluate(
    store: &mut Store,
    rules: &SybilRules,
    vpn: &VpnDetector,
    req: &RegistrationRequest,
    now: i64,
) -> Decision {
    if !points_core::p2mr::is_plausible_address(&req.btq_address) {
        return rejected(
            RejectCode::InvalidAddress,
            format!("dirección BTQ no válida: {}", req.btq_address),
        );
    }

    if !req.device_verified {
        return rejected(
            RejectCode::DeviceNotAttested,
            "falta la atestación ML-DSA-87 de la cold wallet",
        );
    }

    if rules.reject_vpn {
        match vpn.is_vpn_or_datacenter(&req.ip) {
            Ok(true) => {
                return rejected(
                    RejectCode::VpnDetected,
                    format!("la IP {} es de datacenter/VPN", req.ip),
                )
            }
            Ok(false) => {}
            Err(_) => {
                return rejected(
                    RejectCode::VpnDetected,
                    format!("IP no evaluable: {}", req.ip),
                )
            }
        }
    }

    if req.tx_count < rules.min_tx_count {
        return rejected(
            RejectCode::InsufficientTxCount,
            format!(
                "tx_count={} < {} requeridas on-chain",
                req.tx_count, rules.min_tx_count
            ),
        );
    }

    let ip_hash = hash_ip(&rules.server_salt, &req.ip);

    if let Some(existing) = store.registration_for(&req.btq_address) {
        if existing.ip_hash == ip_hash {
            return Decision::Approved {
                btq_address: req.btq_address.clone(),
                ip_commitment_hex: ip_hash,
                tx_count: existing.tx_count.max(req.tx_count),
                already_registered: true,
            };
        }
        // Misma wallet desde otra IP: se actualiza el compromiso, no se duplica.
        let wallets_on_new_ip = store.wallets_for_ip_hash(&ip_hash);
        if wallets_on_new_ip >= rules.max_wallets_per_ip {
            return rejected(
                RejectCode::IpAlreadyUsed,
                format!(
                    "ya hay {} wallet(s) registrada(s) desde esa IP",
                    wallets_on_new_ip
                ),
            );
        }
        let updated = RegistrationRecord {
            btq_address: existing.btq_address.clone(),
            ip_hash: ip_hash.clone(),
            tx_count: req.tx_count,
            registered_at: now,
        };
        if store.upsert_registration(updated).is_err() {
            return rejected(RejectCode::StoreError, "no se pudo actualizar el registro");
        }
        return Decision::Approved {
            btq_address: req.btq_address.clone(),
            ip_commitment_hex: ip_hash,
            tx_count: req.tx_count,
            already_registered: true,
        };
    }

    let cutoff = now - rules.lookback_days * 86_400;
    let recent_on_ip = store
        .data
        .registrations
        .iter()
        .filter(|r| r.ip_hash == ip_hash && r.registered_at >= cutoff)
        .map(|r| r.btq_address.as_str())
        .collect::<std::collections::BTreeSet<_>>()
        .len();

    if recent_on_ip >= rules.max_wallets_per_ip {
        return rejected(
            RejectCode::IpAlreadyUsed,
            format!(
                "ya hay {} wallet(s) registrada(s) desde esa IP en los últimos {} días",
                recent_on_ip, rules.lookback_days
            ),
        );
    }

    let record = RegistrationRecord {
        btq_address: req.btq_address.clone(),
        ip_hash: ip_hash.clone(),
        tx_count: req.tx_count,
        registered_at: now,
    };
    if store.upsert_registration(record).is_err() {
        return rejected(
            RejectCode::StoreError,
            "no se pudo persistir el registro (fail-closed)",
        );
    }

    Decision::Approved {
        btq_address: req.btq_address.clone(),
        ip_commitment_hex: ip_hash,
        tx_count: req.tx_count,
        already_registered: false,
    }
}

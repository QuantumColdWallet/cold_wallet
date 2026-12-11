//! Monitoreo de exposición cuántica (PQ) — Fase 3.
//!
//! Detecta fondos en direcciones vulnerables a computación cuántica y emite
//! alertas de migración. Es **solo lectura**: no firma ni mueve fondos.
//!
//! ## Modelo de amenaza
//!
//! - **Shor**: rompe ECDSA (secp256k1), Schnorr y ed25519 (Curve25519) cuando
//!   la **clave pública está expuesta** on-chain. Una vez expuesta, un actor
//!   cuántico puede derivar la clave privada y gastar los fondos.
//! - **Grover**: acelera la búsqueda sobre hashes (SHA-256, RIPEMD-160,
//!   Keccak). Reduce la seguridad efectiva a ~la mitad de los bits, pero no
//!   revela la clave pública directamente.
//!
//! ## Criterio por cadena
//!
//! - **BTC**: la exposición depende del tipo de script y de si el output ya
//!   fue gastado (gastar revela la pubkey en scriptSig/witness).
//!   - P2PK / P2TR: pubkey siempre expuesta → **Alto**.
//!   - P2PKH / P2WPKH gastado: pubkey revelada → **Alto**.
//!   - P2PKH / P2WPKH no gastado: solo hash → **Medio** (seguro hasta gastar;
//!     la reutilización de direcciones es peligrosa).
//!   - P2MR con hojas Dilithium / P2WSH PQ: **Ninguno/Bajo**.
//! - **ETH**: una EOA que ya envió una tx (nonce > 0) tiene su pubkey
//!   recuperable vía `ecrecover` → **Alto**. EOA virgen (nonce 0): solo
//!   address (hash Keccak de la pubkey) → **Medio**.
//! - **SOL**: la address **es** la pubkey ed25519, siempre expuesta →
//!   **Alto** (Shor sobre Curve25519). Nota: aunque algunas fuentes lo llaman
//!   "riesgo Grover", ed25519 es vulnerable a Shor; la pubkey expuesta es el
//!   vector real.

use crate::network::Network;

/// Monitoreo en vivo contra RPCs reales (Fase 3 live, solo lectura).
#[cfg(feature = "std")]
pub mod live;

/// Nivel de riesgo cuántico de una dirección/cuenta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskLevel {
    /// PQ-seguro (p.ej. P2MR con firmas Dilithium).
    None,
    /// Solo hash expuesto; resistencia Grover razonable, sin pubkey visible.
    Low,
    /// Pubkey aún oculta pero se revelará al gastar; requiere plan de migración.
    Medium,
    /// Pubkey expuesta on-chain → vulnerable a Shor. Migrar con urgencia.
    High,
}

impl RiskLevel {
    /// Etiqueta legible en español.
    pub fn label(&self) -> &'static str {
        match self {
            RiskLevel::None => "NINGUNO (PQ-seguro)",
            RiskLevel::Low => "BAJO",
            RiskLevel::Medium => "MEDIO",
            RiskLevel::High => "ALTO (expuesto a Shor)",
        }
    }

    /// ¿Requiere alerta de migración?
    pub fn needs_migration(&self) -> bool {
        matches!(self, RiskLevel::Medium | RiskLevel::High)
    }
}

/// Tipo de script Bitcoin detectado desde el scriptPubKey.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtcScriptType {
    /// P2PK: `<pubkey> OP_CHECKSIG` — pubkey siempre expuesta.
    P2PK,
    /// P2PKH: `OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG`.
    P2PKH,
    /// P2SH: `OP_HASH160 <20B> OP_EQUAL`.
    P2SH,
    /// P2WPKH: `OP_0 <20B>`.
    P2WPKH,
    /// P2WSH: `OP_0 <32B>`.
    P2WSH,
    /// P2TR: `OP_1 <32B>` — output key (x-only) expuesta.
    P2TR,
    /// P2MR: `OP_2 <32B>` — merkle root (BIP 360, PQ si las hojas son Dilithium).
    P2MR,
    /// Otro / no reconocido.
    Unknown,
}

/// Detecta el tipo de script desde los bytes del scriptPubKey.
pub fn detect_btc_script_type(script_pubkey: &[u8]) -> BtcScriptType {
    // P2PKH: 76 a9 14 <20B> 88 ac
    if script_pubkey.len() == 25
        && script_pubkey[0] == 0x76
        && script_pubkey[1] == 0xa9
        && script_pubkey[2] == 0x14
        && script_pubkey[23] == 0x88
        && script_pubkey[24] == 0xac
    {
        return BtcScriptType::P2PKH;
    }
    // P2SH: a9 14 <20B> 87
    if script_pubkey.len() == 23
        && script_pubkey[0] == 0xa9
        && script_pubkey[1] == 0x14
        && script_pubkey[22] == 0x87
    {
        return BtcScriptType::P2SH;
    }
    // P2WPKH: 00 14 <20B>
    if script_pubkey.len() == 22 && script_pubkey[0] == 0x00 && script_pubkey[1] == 0x14 {
        return BtcScriptType::P2WPKH;
    }
    // P2WSH: 00 20 <32B>
    if script_pubkey.len() == 34 && script_pubkey[0] == 0x00 && script_pubkey[1] == 0x20 {
        return BtcScriptType::P2WSH;
    }
    // P2TR: 51 20 <32B>
    if script_pubkey.len() == 34 && script_pubkey[0] == 0x51 && script_pubkey[1] == 0x20 {
        return BtcScriptType::P2TR;
    }
    // P2MR: 52 20 <32B>
    if script_pubkey.len() == 34 && script_pubkey[0] == 0x52 && script_pubkey[1] == 0x20 {
        return BtcScriptType::P2MR;
    }
    // P2PK: <33B o 65B pubkey> OP_CHECKSIG (ac)
    if (script_pubkey.len() == 35 && script_pubkey[0] == 0x21 && script_pubkey[34] == 0xac)
        || (script_pubkey.len() == 67 && script_pubkey[0] == 0x41 && script_pubkey[66] == 0xac)
    {
        return BtcScriptType::P2PK;
    }
    BtcScriptType::Unknown
}

/// Evalúa el riesgo cuántico de un output BTC.
///
/// `spent` indica si el output ya fue gastado (lo que revela la pubkey para
/// los tipos con hash). Para P2MR se asume PQ-seguro si las hojas son Dilithium.
pub fn assess_btc_output(script_pubkey: &[u8], spent: bool) -> (RiskLevel, &'static str) {
    let script_type = detect_btc_script_type(script_pubkey);
    match script_type {
        BtcScriptType::P2PK => (
            RiskLevel::High,
            "P2PK: pubkey ECDSA expuesta on-chain (Shor)",
        ),
        BtcScriptType::P2TR => (
            RiskLevel::High,
            "P2TR: output key Schnorr expuesta (Shor); key-path spend vulnerable",
        ),
        BtcScriptType::P2PKH | BtcScriptType::P2WPKH => {
            if spent {
                (
                    RiskLevel::High,
                    "P2PKH/P2WPKH gastado: pubkey ECDSA revelada en scriptSig/witness (Shor)",
                )
            } else {
                (
                    RiskLevel::Medium,
                    "P2PKH/P2WPKH no gastado: solo hash expuesto; la pubkey se revelará al gastar",
                )
            }
        }
        BtcScriptType::P2SH | BtcScriptType::P2WSH => (
            RiskLevel::Medium,
            "P2SH/P2WSH: depende del witness/redeem script; verificar si es PQ",
        ),
        BtcScriptType::P2MR => (
            RiskLevel::None,
            "P2MR (BIP 360): merkle root con hojas Dilithium → PQ-seguro",
        ),
        BtcScriptType::Unknown => (
            RiskLevel::Medium,
            "Script no reconocido; asumir exposición hasta verificar",
        ),
    }
}

/// Evalúa el riesgo cuántico de una cuenta Ethereum (EOA).
///
/// `nonce > 0` ⇒ la cuenta ya firmó una tx ⇒ pubkey recuperable vía ecrecover.
pub fn assess_eth_account(nonce: u64, _balance_wei: u128) -> (RiskLevel, &'static str) {
    if nonce > 0 {
        (
            RiskLevel::High,
            "EOA con nonce > 0: pubkey ECDSA recuperable de sus firmas (Shor)",
        )
    } else {
        (
            RiskLevel::Medium,
            "EOA virgen (nonce 0): solo address (hash Keccak); pubkey se revelará al primer envío",
        )
    }
}

/// Evalúa el riesgo cuántico de una cuenta Solana.
///
/// La address de Solana **es** la pubkey ed25519 (siempre expuesta). ed25519
/// sobre Curve25519 es vulnerable a Shor (log discreto), no solo a Grover.
pub fn assess_sol_account(_balance_lamports: u64) -> (RiskLevel, &'static str) {
    (
        RiskLevel::High,
        "SOL: la address es la pubkey ed25519, siempre expuesta (Shor sobre Curve25519)",
    )
}

/// Evaluación de exposición de una dirección/cuenta individual.
#[derive(Debug, Clone)]
pub struct ExposureAssessment {
    pub network: Network,
    pub address: String,
    pub risk: RiskLevel,
    pub reason: String,
    /// Balance en la unidad mínima de la cadena (sats/wei/lamports), si se conoce.
    pub balance: Option<u128>,
}

impl ExposureAssessment {
    /// Recomendación de acción según el riesgo.
    pub fn recommendation(&self) -> &'static str {
        match self.risk {
            RiskLevel::None => "Sin acción: dirección PQ-segura.",
            RiskLevel::Low => "Monitorear; mantener buenas prácticas (no reutilizar direcciones).",
            RiskLevel::Medium => {
                "Planificar migración a dirección PQ (P2MR/Dilithium) antes de gastar."
            }
            RiskLevel::High => {
                "⚠️ MIGRAR CON URGENCIA: fondos en dirección PQ-vulnerable con pubkey expuesta."
            }
        }
    }
}

/// Genera un reporte de alerta legible a partir de evaluaciones.
///
/// Ordena por riesgo descendente y emite la alerta local
/// "⚠️ fondos en dirección PQ-vulnerable, migrar" para los casos Medium/High.
pub fn generate_report(assessments: &[ExposureAssessment]) -> String {
    let mut sorted: Vec<&ExposureAssessment> = assessments.iter().collect();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.risk));

    let mut out = String::new();
    out.push_str("=== Reporte de Exposición Cuántica (PQ) ===\n");
    if sorted.is_empty() {
        out.push_str("Sin direcciones evaluadas.\n");
        return out;
    }

    let mut alert_count = 0;
    for a in &sorted {
        out.push_str(&format!(
            "\n[{}] {} ({})\n",
            a.risk.label(),
            a.address,
            a.network.name()
        ));
        out.push_str(&format!("  Motivo: {}\n", a.reason));
        if let Some(balance) = a.balance {
            out.push_str(&format!("  Balance (unidad mínima): {}\n", balance));
        }
        out.push_str(&format!("  Acción: {}\n", a.recommendation()));
        if a.risk.needs_migration() {
            alert_count += 1;
        }
    }

    out.push_str(&format!(
        "\n--- Resumen: {} dirección(es) requieren migración PQ ---\n",
        alert_count
    ));
    if alert_count > 0 {
        out.push_str("⚠️ fondos en dirección PQ-vulnerable, migrar\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p2pkh_spk() -> Vec<u8> {
        let mut s = vec![0x76, 0xa9, 0x14];
        s.extend_from_slice(&[0x11u8; 20]);
        s.extend_from_slice(&[0x88, 0xac]);
        s
    }

    fn p2wpkh_spk() -> Vec<u8> {
        let mut s = vec![0x00, 0x14];
        s.extend_from_slice(&[0x22u8; 20]);
        s
    }

    fn p2tr_spk() -> Vec<u8> {
        let mut s = vec![0x51, 0x20];
        s.extend_from_slice(&[0x33u8; 32]);
        s
    }

    fn p2mr_spk() -> Vec<u8> {
        let mut s = vec![0x52, 0x20];
        s.extend_from_slice(&[0x44u8; 32]);
        s
    }

    fn p2pk_spk() -> Vec<u8> {
        let mut s = vec![0x21];
        s.extend_from_slice(&[0x02u8; 33]);
        s.push(0xac);
        s
    }

    #[test]
    fn test_detect_script_types() {
        assert_eq!(detect_btc_script_type(&p2pkh_spk()), BtcScriptType::P2PKH);
        assert_eq!(detect_btc_script_type(&p2wpkh_spk()), BtcScriptType::P2WPKH);
        assert_eq!(detect_btc_script_type(&p2tr_spk()), BtcScriptType::P2TR);
        assert_eq!(detect_btc_script_type(&p2mr_spk()), BtcScriptType::P2MR);
        assert_eq!(detect_btc_script_type(&p2pk_spk()), BtcScriptType::P2PK);
    }

    #[test]
    fn test_p2pk_always_high() {
        let (risk, _) = assess_btc_output(&p2pk_spk(), false);
        assert_eq!(risk, RiskLevel::High);
    }

    #[test]
    fn test_p2tr_always_high() {
        let (risk, _) = assess_btc_output(&p2tr_spk(), false);
        assert_eq!(risk, RiskLevel::High);
    }

    #[test]
    fn test_p2wpkh_unspent_medium_spent_high() {
        let (risk_unspent, _) = assess_btc_output(&p2wpkh_spk(), false);
        assert_eq!(risk_unspent, RiskLevel::Medium);
        let (risk_spent, _) = assess_btc_output(&p2wpkh_spk(), true);
        assert_eq!(risk_spent, RiskLevel::High);
    }

    #[test]
    fn test_p2pkh_unspent_medium_spent_high() {
        let (risk_unspent, _) = assess_btc_output(&p2pkh_spk(), false);
        assert_eq!(risk_unspent, RiskLevel::Medium);
        let (risk_spent, _) = assess_btc_output(&p2pkh_spk(), true);
        assert_eq!(risk_spent, RiskLevel::High);
    }

    #[test]
    fn test_p2mr_safe() {
        let (risk, _) = assess_btc_output(&p2mr_spk(), false);
        assert_eq!(risk, RiskLevel::None);
        assert!(!risk.needs_migration());
    }

    #[test]
    fn test_eth_nonce_exposure() {
        let (risk_virgin, _) = assess_eth_account(0, 1_000_000);
        assert_eq!(risk_virgin, RiskLevel::Medium);
        let (risk_active, _) = assess_eth_account(5, 1_000_000);
        assert_eq!(risk_active, RiskLevel::High);
    }

    #[test]
    fn test_sol_always_high() {
        let (risk, _) = assess_sol_account(1_000_000);
        assert_eq!(risk, RiskLevel::High);
    }

    #[test]
    fn test_risk_ordering() {
        assert!(RiskLevel::High > RiskLevel::Medium);
        assert!(RiskLevel::Medium > RiskLevel::Low);
        assert!(RiskLevel::Low > RiskLevel::None);
    }

    #[test]
    fn test_report_generation() {
        let assessments = vec![
            ExposureAssessment {
                network: Network::BitcoinQuantumTestnet,
                address: "tbtq1zsafe".into(),
                risk: RiskLevel::None,
                reason: "P2MR Dilithium".into(),
                balance: Some(100_000),
            },
            ExposureAssessment {
                network: Network::BitcoinTestnet4,
                address: "tb1qexposed".into(),
                risk: RiskLevel::High,
                reason: "P2WPKH gastado".into(),
                balance: Some(500_000),
            },
            ExposureAssessment {
                network: Network::EthereumSepolia,
                address: "0xactive".into(),
                risk: RiskLevel::High,
                reason: "EOA nonce > 0".into(),
                balance: Some(1_000_000),
            },
        ];
        let report = generate_report(&assessments);
        assert!(report.contains("ALTO"));
        assert!(report.contains("⚠️ fondos en dirección PQ-vulnerable, migrar"));
        assert!(report.contains("2 dirección(es) requieren migración"));
        // El primer elemento debe ser el de mayor riesgo.
        let first_high = report.find("ALTO").unwrap();
        let none_pos = report.find("NINGUNO").unwrap();
        assert!(first_high < none_pos);
    }

    #[test]
    fn test_report_empty() {
        let report = generate_report(&[]);
        assert!(report.contains("Sin direcciones evaluadas"));
    }

    #[test]
    fn test_report_no_alert_when_safe() {
        let assessments = vec![ExposureAssessment {
            network: Network::BitcoinQuantumTestnet,
            address: "tbtq1zsafe".into(),
            risk: RiskLevel::None,
            reason: "P2MR".into(),
            balance: None,
        }];
        let report = generate_report(&assessments);
        assert!(!report.contains("⚠️ fondos en dirección PQ-vulnerable"));
        assert!(report.contains("0 dirección(es) requieren migración"));
    }
}

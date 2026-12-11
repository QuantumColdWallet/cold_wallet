//! Monitoreo PQ **en vivo** (Fase 3, integración live).
//!
//! Conecta la lógica de evaluación de [`crate::monitoring`] a RPCs públicos
//! reales para detectar fondos en direcciones PQ-vulnerables. Es **solo
//! lectura**: nunca firma, transmite ni mueve fondos.
//!
//! ## Clientes por cadena
//!
//! | Cadena | Fuente                          | Métodos                          |
//! |--------|---------------------------------|----------------------------------|
//! | BTC    | Esplora (mempool.space)         | `GET /address/:addr` (stats)     |
//! | BTQ    | Explorer BTQ / nodo local       | UTXOs (P2MR se asume PQ-seguro)  |
//! | ETH    | JSON-RPC público                | `eth_getBalance`, `eth_getTransactionCount` |
//! | SOL    | JSON-RPC público                | `getBalance`                     |
//!
//! ## Reporter
//!
//! [`crate::monitoring::live::Reporter::run_once`] evalúa todos los objetivos, escribe
//! `YYYY-MM-DD.json` + `YYYY-MM-DD.txt` en el directorio de reportes
//! (por defecto `~/.qwallet/reports/`) y emite una alerta si hay fondos en
//! direcciones con riesgo Medium/High. Pensado para ejecutarse por cron
//! cada 6 h; es idempotente dentro del mismo día UTC.
//!
//! Solo disponible con la feature `std` (requiere `reqwest`).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::chains::bitcoin::decode_segwit_script_pubkey;
use crate::chains::Chain;
use crate::monitoring::{
    assess_btc_output, assess_eth_account, assess_sol_account, generate_report, ExposureAssessment,
};
use crate::network::Network;
use crate::rpc::btq::BtqRpc;
use crate::rpc::ethereum::EthereumRpc;
use crate::rpc::solana::SolanaRpc;
use crate::rpc::{http_client, RpcClient};

/// Estadísticas de dirección estilo Esplora (subconjunto usado).
#[derive(Debug, Clone, Deserialize)]
pub struct EsploraAddressStats {
    /// Stats confirmados on-chain.
    pub chain_stats: EsploraChainStats,
    /// Stats en mempool (puede venir ausente en algunos explorers).
    #[serde(default)]
    pub mempool_stats: EsploraChainStats,
}

/// Contadores de outputs de una dirección.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct EsploraChainStats {
    /// Suma recibida (sats).
    #[serde(default)]
    pub funded_txo_sum: u128,
    /// Suma gastada (sats).
    #[serde(default)]
    pub spent_txo_sum: u128,
    /// Número de outputs gastados (>0 ⇒ pubkey revelada para P2PKH/P2WPKH).
    #[serde(default)]
    pub spent_txo_count: u64,
}

/// Evaluación BTC pura a partir de stats del explorer (testeable sin red).
///
/// `spent_txo_count > 0` indica que la dirección ya gastó outputs, lo que
/// revela la pubkey ECDSA en scriptSig/witness (vector Shor).
pub fn assess_btc_from_stats(
    network: Network,
    address: &str,
    script_pubkey: &[u8],
    stats: &EsploraAddressStats,
) -> ExposureAssessment {
    let spent = stats.chain_stats.spent_txo_count > 0 || stats.mempool_stats.spent_txo_count > 0;
    let (risk, reason) = assess_btc_output(script_pubkey, spent);
    let confirmed = stats
        .chain_stats
        .funded_txo_sum
        .saturating_sub(stats.chain_stats.spent_txo_sum);
    let pending = stats
        .mempool_stats
        .funded_txo_sum
        .saturating_sub(stats.mempool_stats.spent_txo_sum);
    ExposureAssessment {
        network,
        address: address.to_string(),
        risk,
        reason: reason.to_string(),
        balance: Some(confirmed.saturating_add(pending)),
    }
}

/// Consulta Esplora y evalúa el riesgo PQ de una dirección BTC/BTQ-segwit.
pub fn probe_btc_esplora(
    network: Network,
    address: &str,
    endpoint: &str,
) -> Result<ExposureAssessment, String> {
    let url = format!("{}/address/{}", endpoint.trim_end_matches('/'), address);
    let resp = http_client()
        .get(&url)
        .send()
        .map_err(|e| format!("Esplora HTTP: {}", e))?;
    let status = resp.status();
    let text = resp.text().map_err(|e| format!("Esplora read: {}", e))?;
    if !status.is_success() {
        return Err(format!("Esplora HTTP {} para {}", status, address));
    }
    let stats: EsploraAddressStats =
        serde_json::from_str(&text).map_err(|e| format!("Esplora JSON: {}", e))?;
    let spk = decode_segwit_script_pubkey(address)?;
    Ok(assess_btc_from_stats(network, address, &spk, &stats))
}

/// Consulta UTXOs BTQ (explorer/nodo) y evalúa el riesgo PQ.
///
/// P2MR con hojas Dilithium → `None`. P2WPKH BTQ: el explorer de UTXOs no
/// informa historial de gasto, así que se asume no gastado (Medium) mientras
/// tenga fondos; es la lectura conservadora para planificar migración.
pub fn probe_btq(
    network: Network,
    address: &str,
    endpoint: &str,
) -> Result<ExposureAssessment, String> {
    let rpc = BtqRpc {
        endpoint: endpoint.to_string(),
        testnet: network.is_testnet(),
    };
    let utxos = rpc.get_utxos(address)?;
    let balance: u128 = utxos.iter().map(|u| u.value as u128).sum();
    let spk = decode_segwit_script_pubkey(address)?;
    let (risk, reason) = assess_btc_output(&spk, false);
    Ok(ExposureAssessment {
        network,
        address: address.to_string(),
        risk,
        reason: reason.to_string(),
        balance: Some(balance),
    })
}

/// Consulta balance + nonce ETH y evalúa el riesgo PQ de la EOA.
pub fn probe_eth(
    network: Network,
    address: &str,
    endpoint: &str,
) -> Result<ExposureAssessment, String> {
    let rpc = EthereumRpc {
        endpoint: endpoint.to_string(),
    };
    let balance = rpc.get_balance(address)?;
    let nonce = rpc.get_nonce(address)?;
    let (risk, reason) = assess_eth_account(nonce, balance);
    Ok(ExposureAssessment {
        network,
        address: address.to_string(),
        risk,
        reason: reason.to_string(),
        balance: Some(balance),
    })
}

/// Consulta balance SOL y evalúa el riesgo PQ (siempre High: pubkey expuesta).
pub fn probe_sol(
    network: Network,
    address: &str,
    endpoint: &str,
) -> Result<ExposureAssessment, String> {
    let rpc = SolanaRpc {
        endpoint: endpoint.to_string(),
    };
    let balance = rpc.get_balance(address)?;
    let (risk, reason) = assess_sol_account(balance as u64);
    Ok(ExposureAssessment {
        network,
        address: address.to_string(),
        risk,
        reason: reason.to_string(),
        balance: Some(balance),
    })
}

/// Evalúa un objetivo contra el primer endpoint RPC de su red.
pub fn probe(network: Network, address: &str) -> Result<ExposureAssessment, String> {
    let endpoint = network
        .rpc_endpoints()
        .first()
        .ok_or_else(|| format!("sin endpoint RPC para {}", network.name()))?;
    match network.chain() {
        Chain::Bitcoin if network.is_btq() => probe_btq(network, address, endpoint),
        Chain::Bitcoin => probe_btc_esplora(network, address, endpoint),
        Chain::Ethereum => probe_eth(network, address, endpoint),
        Chain::Solana => probe_sol(network, address, endpoint),
        other => Err(format!(
            "cadena no soportada por monitoring::live: {:?}",
            other
        )),
    }
}

/// Entrada serializable del reporte en vivo.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveEntry {
    /// Nombre de la red (`network.name()`).
    pub network: String,
    /// Dirección/cuenta evaluada.
    pub address: String,
    /// Etiqueta del nivel de riesgo.
    pub risk: String,
    /// Motivo técnico de la evaluación.
    pub reason: String,
    /// Balance en unidad mínima (sats/wei/lamports), si se conoce.
    pub balance: Option<u128>,
}

/// Reporte en vivo persistido en `YYYY-MM-DD.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveReport {
    /// Segundos Unix (UTC) de generación.
    pub generated_at_unix: u64,
    /// Fecha UTC `YYYY-MM-DD` (nombre base de los archivos).
    pub date_utc: String,
    /// Evaluaciones exitosas.
    pub entries: Vec<LiveEntry>,
    /// Errores de consulta (red caída, endpoint inválido, etc.).
    pub errors: Vec<String>,
    /// Direcciones Medium/High (con o sin fondos).
    pub addresses_requiring_migration: usize,
    /// Direcciones Medium/High **con fondos** → alerta de migración urgente.
    pub vulnerable_with_funds: usize,
}

/// Convierte segundos Unix a fecha UTC `YYYY-MM-DD` (sin dependencias).
///
/// Implementa el algoritmo civil-from-days de Howard Hinnant.
pub fn utc_date(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}", year, m, d)
}

/// Segundos Unix actuales (UTC).
fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Genera reportes periódicos de exposición PQ sobre objetivos concretos.
///
/// Solo lectura. Pensado para cron cada 6 h; sobrescribe el reporte del
/// mismo día UTC (idempotente).
pub struct Reporter {
    /// Objetivos `(red, dirección)` a evaluar.
    pub targets: Vec<(Network, String)>,
    /// Directorio donde se escriben `YYYY-MM-DD.json` y `.txt`.
    pub report_dir: PathBuf,
}

impl Reporter {
    /// Crea un reporter con los objetivos y directorio dados.
    pub fn new(targets: Vec<(Network, String)>, report_dir: PathBuf) -> Self {
        Reporter {
            targets,
            report_dir,
        }
    }

    /// Ejecuta una pasada contra los RPCs reales y persiste el reporte.
    pub fn run_once(&self) -> Result<LiveReport, String> {
        self.run_with(probe)
    }

    /// Ejecuta una pasada con una función de sondeo inyectable (tests).
    ///
    /// Los errores de sondeo se registran en `report.errors` y no abortan
    /// el resto de objetivos.
    pub fn run_with<F>(&self, probe_fn: F) -> Result<LiveReport, String>
    where
        F: Fn(Network, &str) -> Result<ExposureAssessment, String>,
    {
        let unix = now_unix();
        let date = utc_date(unix);
        let mut assessments = Vec::new();
        let mut errors = Vec::new();
        for (network, address) in &self.targets {
            match probe_fn(*network, address) {
                Ok(a) => assessments.push(a),
                Err(e) => errors.push(format!("{} {}: {}", network.name(), address, e)),
            }
        }

        let entries: Vec<LiveEntry> = assessments
            .iter()
            .map(|a| LiveEntry {
                network: a.network.name().to_string(),
                address: a.address.clone(),
                risk: a.risk.label().to_string(),
                reason: a.reason.clone(),
                balance: a.balance,
            })
            .collect();
        let addresses_requiring_migration = assessments
            .iter()
            .filter(|a| a.risk.needs_migration())
            .count();
        let vulnerable_with_funds = assessments
            .iter()
            .filter(|a| a.risk.needs_migration() && a.balance.unwrap_or(0) > 0)
            .count();

        let report = LiveReport {
            generated_at_unix: unix,
            date_utc: date.clone(),
            entries,
            errors,
            addresses_requiring_migration,
            vulnerable_with_funds,
        };

        std::fs::create_dir_all(&self.report_dir)
            .map_err(|e| format!("crear {}: {}", self.report_dir.display(), e))?;
        let json_path = self.report_dir.join(format!("{}.json", date));
        let json = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("serializar reporte: {}", e))?;
        std::fs::write(&json_path, json)
            .map_err(|e| format!("escribir {}: {}", json_path.display(), e))?;
        let txt_path = self.report_dir.join(format!("{}.txt", date));
        std::fs::write(&txt_path, generate_report(&assessments))
            .map_err(|e| format!("escribir {}: {}", txt_path.display(), e))?;

        if vulnerable_with_funds > 0 {
            eprintln!(
                "⚠️ {} dirección(es) PQ-vulnerable(s) CON FONDOS — migrar (reporte: {})",
                vulnerable_with_funds,
                json_path.display()
            );
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitoring::RiskLevel;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Monotonic counter for unique test directories across threads.
    ///
    /// Guards against concurrent tests in the same process picking the same
    /// directory name (previous bug: `{pid}-{second}` collided on multi-threaded
    /// runs → remove_dir_all racing with concurrent writes; observed flaky on
    /// macOS CI, run 329aa7e).
    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Builds a unique per-test temp directory.
    ///
    /// Uniqueness relies on three independent sources:
    /// - PID: uniqueness across processes (survives leftover dirs from
    ///   crashed previous runs).
    /// - Nanosecond timestamp: uniqueness across re-execs within the same PID.
    /// - Atomic counter: uniqueness across concurrent tests in the same
    ///   process (covers the pathological "same nanosecond" case).
    fn unique_test_dir() -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "qwallet-monitor-test-{}-{}-{}",
            std::process::id(),
            nanos,
            n
        ))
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

    fn stats(funded: u128, spent_sum: u128, spent_count: u64) -> EsploraAddressStats {
        EsploraAddressStats {
            chain_stats: EsploraChainStats {
                funded_txo_sum: funded,
                spent_txo_sum: spent_sum,
                spent_txo_count: spent_count,
            },
            mempool_stats: EsploraChainStats::default(),
        }
    }

    #[test]
    fn test_utc_date_vectors() {
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(86_399), "1970-01-01");
        assert_eq!(utc_date(86_400), "1970-01-02");
        // Vector verificado de forma independiente (Python datetime, UTC).
        assert_eq!(utc_date(1_795_134_506), "2026-11-20");
    }

    #[test]
    fn test_esplora_json_parse() {
        let raw = r#"{
            "address": "tb1qexample",
            "chain_stats": {"funded_txo_count": 2, "funded_txo_sum": 164188,
                            "spent_txo_count": 0, "spent_txo_sum": 0, "tx_count": 2},
            "mempool_stats": {"funded_txo_count": 0, "funded_txo_sum": 0,
                              "spent_txo_count": 0, "spent_txo_sum": 0, "tx_count": 0}
        }"#;
        let s: EsploraAddressStats = serde_json::from_str(raw).unwrap();
        let a = assess_btc_from_stats(Network::BitcoinTestnet4, "tb1qexample", &p2wpkh_spk(), &s);
        assert_eq!(a.risk, RiskLevel::Medium);
        assert_eq!(a.balance, Some(164_188));
    }

    #[test]
    fn test_esplora_missing_mempool_stats_defaults() {
        let raw =
            r#"{"chain_stats": {"funded_txo_sum": 500, "spent_txo_sum": 0, "spent_txo_count": 0}}"#;
        let s: EsploraAddressStats = serde_json::from_str(raw).unwrap();
        let a = assess_btc_from_stats(Network::BitcoinTestnet4, "tb1qx", &p2wpkh_spk(), &s);
        assert_eq!(a.balance, Some(500));
        assert_eq!(a.risk, RiskLevel::Medium);
    }

    #[test]
    fn test_btc_spent_reveals_pubkey() {
        let s = stats(100_000, 40_000, 1);
        let a = assess_btc_from_stats(Network::BitcoinTestnet4, "tb1qx", &p2wpkh_spk(), &s);
        assert_eq!(a.risk, RiskLevel::High);
        assert_eq!(a.balance, Some(60_000));
    }

    #[test]
    fn test_btc_p2tr_always_high() {
        let s = stats(1_000, 0, 0);
        let a = assess_btc_from_stats(Network::BitcoinTestnet4, "tb1px", &p2tr_spk(), &s);
        assert_eq!(a.risk, RiskLevel::High);
    }

    #[test]
    fn test_btc_p2mr_safe() {
        let s = stats(1_000, 0, 0);
        let a = assess_btc_from_stats(Network::BitcoinQuantumTestnet, "tbtq1zx", &p2mr_spk(), &s);
        assert_eq!(a.risk, RiskLevel::None);
        assert!(!a.risk.needs_migration());
    }

    fn mock_reporter(targets: Vec<(Network, String)>) -> (Reporter, PathBuf) {
        let dir = unique_test_dir();
        (Reporter::new(targets, dir.clone()), dir)
    }

    #[test]
    fn test_reporter_writes_json_and_txt_with_alert() {
        let (reporter, dir) = mock_reporter(vec![
            (Network::BitcoinTestnet4, "tb1qexposed".into()),
            (Network::BitcoinQuantumTestnet, "tbtq1zsafe".into()),
        ]);
        let report = reporter
            .run_with(|network, address| {
                let (risk, balance) = if address.starts_with("tb1q") {
                    (RiskLevel::High, Some(500_000u128))
                } else {
                    (RiskLevel::None, Some(100_000u128))
                };
                Ok(ExposureAssessment {
                    network,
                    address: address.to_string(),
                    risk,
                    reason: "mock".into(),
                    balance,
                })
            })
            .unwrap();

        assert_eq!(report.entries.len(), 2);
        assert_eq!(report.addresses_requiring_migration, 1);
        assert_eq!(report.vulnerable_with_funds, 1);
        assert!(report.errors.is_empty());

        let json_path = dir.join(format!("{}.json", report.date_utc));
        let txt_path = dir.join(format!("{}.txt", report.date_utc));
        assert!(json_path.exists() && txt_path.exists());

        let persisted: LiveReport =
            serde_json::from_str(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
        assert_eq!(persisted.vulnerable_with_funds, 1);
        assert_eq!(persisted.entries.len(), 2);

        let txt = std::fs::read_to_string(&txt_path).unwrap();
        assert!(txt.contains("⚠️ fondos en dirección PQ-vulnerable, migrar"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_reporter_no_alert_without_funds() {
        let (reporter, dir) = mock_reporter(vec![(Network::BitcoinTestnet4, "tb1qempty".into())]);
        let report = reporter
            .run_with(|network, address| {
                Ok(ExposureAssessment {
                    network,
                    address: address.to_string(),
                    risk: RiskLevel::Medium,
                    reason: "mock".into(),
                    balance: Some(0),
                })
            })
            .unwrap();
        assert_eq!(report.addresses_requiring_migration, 1);
        assert_eq!(report.vulnerable_with_funds, 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_reporter_collects_errors_without_aborting() {
        let (reporter, dir) = mock_reporter(vec![
            (Network::BitcoinTestnet4, "tb1qfail".into()),
            (Network::BitcoinQuantumTestnet, "tbtq1zok".into()),
        ]);
        let report = reporter
            .run_with(|network, address| {
                if address == "tb1qfail" {
                    Err("HTTP 500".into())
                } else {
                    Ok(ExposureAssessment {
                        network,
                        address: address.to_string(),
                        risk: RiskLevel::None,
                        reason: "mock".into(),
                        balance: Some(0),
                    })
                }
            })
            .unwrap();
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.errors.len(), 1);
        assert!(report.errors[0].contains("HTTP 500"));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Integración live contra endpoints públicos (solo lectura).
    /// Se omite por defecto; ejecutar con `MONITOR_LIVE=1 cargo test`.
    #[test]
    fn test_live_public_endpoints() {
        if std::env::var("MONITOR_LIVE").is_err() {
            eprintln!("MONITOR_LIVE no definido; test live omitido");
            return;
        }
        // Vectores BIP173 / cuentas neutras: sin fondos del usuario.
        let a = probe(
            Network::BitcoinTestnet4,
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        )
        .expect("Esplora testnet4");
        assert!(a.balance.is_some());

        let b = probe_eth(
            Network::EthereumSepolia,
            "0x0000000000000000000000000000000000000000",
            Network::EthereumSepolia.rpc_endpoints()[0],
        )
        .expect("ETH sepolia");
        assert!(b.balance.is_some());

        let c = probe_sol(
            Network::SolanaDevnet,
            "11111111111111111111111111111111",
            Network::SolanaDevnet.rpc_endpoints()[0],
        )
        .expect("SOL devnet");
        assert_eq!(c.risk, RiskLevel::High);
    }
}

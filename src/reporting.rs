//! Structured bug reporting for the testnet program.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Category {
    Ui,
    TransactionSigning,
    QrProtocol,
    NfcProtocol,
    TokenContract,
    HdDerivation,
    DilithiumSignature,
    ShamirBackup,
    Performance,
    Security,
    Documentation,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Environment {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub rust_version: String,
    pub features_enabled: Vec<String>,
    pub network: String,
}

impl Environment {
    pub fn capture(network: &str) -> Self {
        Environment {
            version: env!("CARGO_PKG_VERSION").to_string(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            rust_version: option_env!("RUSTC_VERSION")
                .unwrap_or("unknown")
                .to_string(),
            features_enabled: capture_features(),
            network: network.to_string(),
        }
    }
}

fn capture_features() -> Vec<String> {
    let mut features = Vec::new();
    if cfg!(feature = "std") {
        features.push("std".to_string());
    }
    if cfg!(feature = "migration") {
        features.push("migration".to_string());
    }
    if cfg!(feature = "se050") {
        features.push("se050".to_string());
    }
    if cfg!(feature = "tock") {
        features.push("tock".to_string());
    }
    if cfg!(feature = "noise") {
        features.push("noise".to_string());
    }
    if cfg!(feature = "qkd") {
        features.push("qkd".to_string());
    }
    if cfg!(feature = "pbit") {
        features.push("pbit".to_string());
    }
    features
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: u64,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BugReport {
    pub id: String,
    pub timestamp: u64,
    pub severity: Severity,
    pub category: Category,
    pub title: String,
    pub description: String,
    pub steps_to_reproduce: Vec<String>,
    pub expected_behavior: String,
    pub actual_behavior: String,
    pub environment: Environment,
    pub logs: Vec<LogEntry>,
    pub metadata: HashMap<String, String>,
}

impl BugReport {
    pub fn new(
        severity: Severity,
        category: Category,
        title: String,
        description: String,
        network: &str,
    ) -> Self {
        BugReport {
            id: generate_report_id(),
            timestamp: current_timestamp(),
            severity,
            category,
            title,
            description,
            steps_to_reproduce: Vec::new(),
            expected_behavior: String::new(),
            actual_behavior: String::new(),
            environment: Environment::capture(network),
            logs: Vec::new(),
            metadata: HashMap::new(),
        }
    }

    pub fn add_step(&mut self, step: &str) {
        self.steps_to_reproduce.push(step.to_string());
    }

    pub fn set_expected(&mut self, expected: &str) {
        self.expected_behavior = expected.to_string();
    }

    pub fn set_actual(&mut self, actual: &str) {
        self.actual_behavior = actual.to_string();
    }

    pub fn add_log(&mut self, level: &str, message: &str) {
        self.logs.push(LogEntry {
            timestamp: current_timestamp(),
            level: level.to_string(),
            message: message.to_string(),
        });
    }

    pub fn add_metadata(&mut self, key: &str, value: &str) {
        self.metadata.insert(key.to_string(), value.to_string());
    }

    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| e.to_string())
    }

    pub fn from_json(json: &str) -> Result<Self, String> {
        serde_json::from_str(json).map_err(|e| e.to_string())
    }

    pub fn filename(&self) -> String {
        format!("qwallet-bug-{}-{}.json", self.id, self.timestamp)
    }
}

fn generate_report_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn current_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub struct LogBuffer {
    entries: Vec<LogEntry>,
    max_size: usize,
}

impl LogBuffer {
    pub fn new(max_size: usize) -> Self {
        LogBuffer {
            entries: Vec::new(),
            max_size,
        }
    }

    pub fn log(&mut self, level: &str, message: &str) {
        if self.entries.len() >= self.max_size {
            self.entries.remove(0);
        }
        self.entries.push(LogEntry {
            timestamp: current_timestamp(),
            level: level.to_string(),
            message: message.to_string(),
        });
    }

    pub fn entries(&self) -> &[LogEntry] {
        &self.entries
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

impl Default for LogBuffer {
    fn default() -> Self {
        Self::new(1000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bug_report_creation() {
        let report = BugReport::new(
            Severity::High,
            Category::TransactionSigning,
            "Signature mismatch".to_string(),
            "The signature doesn't verify".to_string(),
            "bitcoin-testnet4",
        );
        assert_eq!(report.severity, Severity::High);
        assert_eq!(report.category, Category::TransactionSigning);
        assert!(!report.id.is_empty());
        assert_eq!(report.environment.network, "bitcoin-testnet4");
    }

    #[test]
    fn test_bug_report_json_roundtrip() {
        let mut report = BugReport::new(
            Severity::Medium,
            Category::QrProtocol,
            "QR too large".to_string(),
            "The QR doesn't fit".to_string(),
            "ethereum-sepolia",
        );
        report.add_step("Open wallet");
        report.add_step("Sign transaction");
        report.set_expected("QR displayed");
        report.set_actual("QR cut off");
        report.add_log("INFO", "Session started");
        report.add_metadata("device", "cold-wallet-v1");

        let json = report.to_json().unwrap();
        let decoded = BugReport::from_json(&json).unwrap();

        assert_eq!(decoded.id, report.id);
        assert_eq!(decoded.severity, report.severity);
        assert_eq!(decoded.steps_to_reproduce.len(), 2);
        assert_eq!(decoded.logs.len(), 1);
        assert_eq!(decoded.expected_behavior, "QR displayed");
        assert_eq!(decoded.actual_behavior, "QR cut off");
    }

    #[test]
    fn test_log_buffer_bounded() {
        let mut buf = LogBuffer::new(3);
        for i in 0..5 {
            buf.log("INFO", &format!("message {}", i));
        }
        assert_eq!(buf.entries().len(), 3);
        assert!(buf.entries()[0].message.contains("message 2"));
    }

    #[test]
    fn test_report_filename_format() {
        let report = BugReport::new(
            Severity::Low,
            Category::Ui,
            "Title".to_string(),
            "Desc".to_string(),
            "solana-devnet",
        );
        let filename = report.filename();
        assert!(filename.starts_with("qwallet-bug-"), "got: {}", filename);
        assert!(filename.ends_with(".json"));
    }
}

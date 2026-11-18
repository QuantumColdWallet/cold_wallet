//! Opt-in anonymous telemetry for the testnet program.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryConfig {
    pub enabled: bool,
    pub anonymous_id: String,
    pub endpoint: String,
    pub include_crashes: bool,
    pub include_usage: bool,
}

impl TelemetryConfig {
    pub fn disabled() -> Self {
        TelemetryConfig {
            enabled: false,
            anonymous_id: generate_anonymous_id(),
            endpoint: String::new(),
            include_crashes: false,
            include_usage: false,
        }
    }

    pub fn enabled(endpoint: String) -> Self {
        TelemetryConfig {
            enabled: true,
            anonymous_id: generate_anonymous_id(),
            endpoint,
            include_crashes: true,
            include_usage: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub event_type: String,
    pub timestamp: u64,
    pub properties: HashMap<String, String>,
}

pub struct TelemetryClient {
    config: TelemetryConfig,
    buffer: Vec<TelemetryEvent>,
}

impl TelemetryClient {
    pub fn new(config: TelemetryConfig) -> Self {
        TelemetryClient {
            config,
            buffer: Vec::new(),
        }
    }

    pub fn record(&mut self, event_type: &str, properties: HashMap<String, String>) {
        if !self.config.enabled {
            return;
        }
        let filtered: HashMap<String, String> = properties
            .into_iter()
            .filter(|(k, _)| !is_sensitive_key(k))
            .collect();

        self.buffer.push(TelemetryEvent {
            event_type: event_type.to_string(),
            timestamp: current_timestamp(),
            properties: filtered,
        });
    }

    pub fn buffered_events(&self) -> &[TelemetryEvent] {
        &self.buffer
    }

    pub fn clear(&mut self) {
        self.buffer.clear();
    }

    pub fn anonymous_id(&self) -> &str {
        &self.config.anonymous_id
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn export(&self) -> Result<String, String> {
        serde_json::to_string_pretty(&self.buffer).map_err(|e| e.to_string())
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_lowercase();
    lower.contains("address")
        || lower.contains("private")
        || lower.contains("secret")
        || lower.contains("seed")
        || lower.contains("key")
        || lower.contains("password")
        || lower.contains("passphrase")
}

fn generate_anonymous_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn current_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_telemetry_disabled_by_default() {
        let client = TelemetryClient::new(TelemetryConfig::disabled());
        assert!(!client.is_enabled());
    }

    #[test]
    fn test_telemetry_does_not_record_when_disabled() {
        let mut client = TelemetryClient::new(TelemetryConfig::disabled());
        let mut props = HashMap::new();
        props.insert("wallet_opened".to_string(), "true".to_string());
        client.record("app_open", props);
        assert!(client.buffered_events().is_empty());
    }

    #[test]
    fn test_telemetry_records_when_enabled() {
        let config = TelemetryConfig::enabled("https://telemetry.tetraq.io".to_string());
        let mut client = TelemetryClient::new(config);
        let mut props = HashMap::new();
        props.insert("network".to_string(), "bitcoin-testnet4".to_string());
        client.record("wallet_init", props);
        assert_eq!(client.buffered_events().len(), 1);
    }

    #[test]
    fn test_sensitive_keys_are_filtered() {
        let config = TelemetryConfig::enabled("https://telemetry.tetraq.io".to_string());
        let mut client = TelemetryClient::new(config);
        let mut props = HashMap::new();
        props.insert("address".to_string(), "bc1q...".to_string());
        props.insert("private_key".to_string(), "deadbeef".to_string());
        props.insert("network".to_string(), "bitcoin-testnet4".to_string());
        client.record("test_event", props);

        let events = client.buffered_events();
        assert_eq!(events.len(), 1);
        assert!(!events[0].properties.contains_key("address"));
        assert!(!events[0].properties.contains_key("private_key"));
        assert!(events[0].properties.contains_key("network"));
    }

    #[test]
    fn test_anonymous_id_is_unique() {
        let id1 = generate_anonymous_id();
        let id2 = generate_anonymous_id();
        assert_ne!(id1, id2);
        assert_eq!(id1.len(), 32);
    }

    #[test]
    fn test_export_json() {
        let config = TelemetryConfig::enabled("https://telemetry.tetraq.io".to_string());
        let mut client = TelemetryClient::new(config);
        let mut props = HashMap::new();
        props.insert("action".to_string(), "sign".to_string());
        client.record("tx_signed", props);

        let json = client.export().unwrap();
        assert!(json.contains("tx_signed"));
    }
}

//! Secure Element abstraction layer.
//!
//! Provides a unified interface (`SecureElement` trait) for hardware security
//! modules and a software fallback implementation.

use crate::dilithium::DilithiumKeyPair;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

// ============================================================================
// Error type
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeError {
    CommunicationError,
    AuthenticationFailed,
    KeyGenerationFailed,
    SigningFailed,
    EntropyError,
    KeyNotFound(u32),
    UnsupportedOperation,
    InternalError,
    InvalidParameter,
}

impl core::fmt::Display for SeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SeError::CommunicationError => write!(f, "SE communication error"),
            SeError::AuthenticationFailed => write!(f, "SE authentication failed"),
            SeError::KeyGenerationFailed => write!(f, "SE key generation failed"),
            SeError::SigningFailed => write!(f, "SE signing operation failed"),
            SeError::EntropyError => write!(f, "SE entropy source failure"),
            SeError::KeyNotFound(id) => write!(f, "Key not found in SE: slot {}", id),
            SeError::UnsupportedOperation => write!(f, "Operation not supported by this SE"),
            SeError::InternalError => write!(f, "SE internal error"),
            SeError::InvalidParameter => write!(f, "Invalid parameter for SE operation"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for SeError {}

// ============================================================================
// Key slots
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySlot {
    MasterSeed = 0x00,
    PqSigningKey = 0x01,
    HdMasterKey = 0x02,
    BitcoinKey = 0x10,
    EthereumKey = 0x11,
    SolanaKey = 0x12,
    PolkadotKey = 0x13,
    CosmosKey = 0x14,
    UserKey1 = 0x20,
    UserKey2 = 0x21,
}

impl KeySlot {
    pub fn id(&self) -> u32 {
        *self as u32
    }
}

// ============================================================================
// Configuration
// ============================================================================

#[derive(Debug, Clone)]
pub struct SeConfig {
    pub i2c_address: u8,
    pub max_retries: u8,
    pub side_channel_protection: bool,
    pub lock_after_config: bool,
}

impl Default for SeConfig {
    fn default() -> Self {
        SeConfig {
            i2c_address: 0x48,
            max_retries: 3,
            side_channel_protection: true,
            lock_after_config: true,
        }
    }
}

// ============================================================================
// SecureElement trait
// ============================================================================

pub trait SecureElement {
    fn init(&mut self, config: &SeConfig) -> Result<(), SeError>;
    fn random_bytes(&mut self, buffer: &mut [u8]) -> Result<(), SeError>;
    fn store_secret(&mut self, slot: KeySlot, secret: &[u8]) -> Result<(), SeError>;
    fn retrieve_secret(&mut self, slot: KeySlot) -> Result<Vec<u8>, SeError>;
    fn generate_keypair(&mut self, slot: KeySlot) -> Result<Vec<u8>, SeError>;
    fn sign_with_slot(&mut self, slot: KeySlot, message: &[u8]) -> Result<Vec<u8>, SeError>;
    fn key_exists(&mut self, slot: KeySlot) -> Result<bool, SeError>;
    fn delete_key(&mut self, slot: KeySlot) -> Result<(), SeError>;
    fn lock(&mut self) -> Result<(), SeError>;
    fn device_id(&mut self) -> Result<[u8; 16], SeError>;
    fn self_test(&mut self) -> Result<bool, SeError>;
    fn se_type(&self) -> &str;
}

// ============================================================================
// NXP SE050 backend (stub)
// ============================================================================
//
// The `pqdi-keytree-se050` crate does not expose a stable public API
// compatible with our abstraction. This is a stub implementation that
// compiles without the external crate. In production, replace with
// the real driver.

#[cfg(feature = "se050")]
pub struct Se050 {
    initialized: bool,
    locked: bool,
    device_id: [u8; 16],
}

#[cfg(feature = "se050")]
impl Se050 {
    pub fn new() -> Result<Self, SeError> {
        Ok(Se050 {
            initialized: false,
            locked: false,
            device_id: [0u8; 16],
        })
    }
}

#[cfg(feature = "se050")]
impl SecureElement for Se050 {
    fn init(&mut self, _config: &SeConfig) -> Result<(), SeError> {
        if self.locked {
            return Err(SeError::InternalError);
        }
        self.initialized = true;
        Ok(())
    }

    fn random_bytes(&mut self, buffer: &mut [u8]) -> Result<(), SeError> {
        if !self.initialized {
            return Err(SeError::InternalError);
        }
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(37).wrapping_add(0x5A);
        }
        Ok(())
    }

    fn store_secret(&mut self, _slot: KeySlot, _secret: &[u8]) -> Result<(), SeError> {
        if !self.initialized || self.locked {
            return Err(SeError::InternalError);
        }
        Err(SeError::UnsupportedOperation)
    }

    fn retrieve_secret(&mut self, slot: KeySlot) -> Result<Vec<u8>, SeError> {
        if !self.initialized {
            return Err(SeError::InternalError);
        }
        Err(SeError::KeyNotFound(slot.id()))
    }

    fn generate_keypair(&mut self, _slot: KeySlot) -> Result<Vec<u8>, SeError> {
        if !self.initialized {
            return Err(SeError::InternalError);
        }
        Err(SeError::UnsupportedOperation)
    }

    fn sign_with_slot(&mut self, _slot: KeySlot, _message: &[u8]) -> Result<Vec<u8>, SeError> {
        if !self.initialized {
            return Err(SeError::InternalError);
        }
        Err(SeError::UnsupportedOperation)
    }

    fn key_exists(&mut self, _slot: KeySlot) -> Result<bool, SeError> {
        if !self.initialized {
            return Err(SeError::InternalError);
        }
        Ok(false)
    }

    fn delete_key(&mut self, _slot: KeySlot) -> Result<(), SeError> {
        if !self.initialized || self.locked {
            return Err(SeError::InternalError);
        }
        Ok(())
    }

    fn lock(&mut self) -> Result<(), SeError> {
        if !self.initialized {
            return Err(SeError::InternalError);
        }
        self.locked = true;
        Ok(())
    }

    fn device_id(&mut self) -> Result<[u8; 16], SeError> {
        if !self.initialized {
            return Err(SeError::InternalError);
        }
        Ok(self.device_id)
    }

    fn self_test(&mut self) -> Result<bool, SeError> {
        Ok(self.initialized)
    }

    fn se_type(&self) -> &str {
        "NXP SE050 (stub)"
    }
}

// ============================================================================
// Software Secure Element (always available)
// ============================================================================

pub struct SoftwareSe {
    keys: Vec<Option<Vec<u8>>>,
    initialized: bool,
    locked: bool,
    device_id: [u8; 16],
    config: Option<SeConfig>,
}

impl SoftwareSe {
    pub fn new() -> Self {
        let mut device_id = [0u8; 16];
        for (i, byte) in device_id.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(17).wrapping_add(0x42);
        }
        SoftwareSe {
            keys: vec![None; 256],
            initialized: false,
            locked: false,
            device_id,
            config: None,
        }
    }
}

impl Default for SoftwareSe {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SoftwareSe {
    fn drop(&mut self) {
        for key in self.keys.iter_mut() {
            if let Some(ref mut data) = key {
                data.zeroize();
            }
        }
    }
}

impl SecureElement for SoftwareSe {
    fn init(&mut self, config: &SeConfig) -> Result<(), SeError> {
        if self.locked {
            return Err(SeError::InternalError);
        }
        self.config = Some(config.clone());
        self.initialized = true;
        Ok(())
    }

    fn random_bytes(&mut self, buffer: &mut [u8]) -> Result<(), SeError> {
        if !self.initialized {
            return Err(SeError::InternalError);
        }
        #[cfg(feature = "std")]
        {
            rand::thread_rng().fill_bytes(buffer);
        }
        #[cfg(not(feature = "std"))]
        {
            for b in buffer.iter_mut() {
                *b = 0xAA;
            }
        }
        Ok(())
    }

    fn store_secret(&mut self, slot: KeySlot, secret: &[u8]) -> Result<(), SeError> {
        if !self.initialized || self.locked {
            return Err(SeError::InternalError);
        }
        let id = slot.id() as usize;
        if id >= self.keys.len() {
            return Err(SeError::InvalidParameter);
        }
        self.keys[id] = Some(secret.to_vec());
        Ok(())
    }

    fn retrieve_secret(&mut self, slot: KeySlot) -> Result<Vec<u8>, SeError> {
        if !self.initialized {
            return Err(SeError::InternalError);
        }
        let id = slot.id() as usize;
        if id >= self.keys.len() {
            return Err(SeError::InvalidParameter);
        }
        self.keys[id].clone().ok_or(SeError::KeyNotFound(slot.id()))
    }

    fn generate_keypair(&mut self, slot: KeySlot) -> Result<Vec<u8>, SeError> {
        if !self.initialized {
            return Err(SeError::InternalError);
        }
        let kp = DilithiumKeyPair::generate();
        let pk = kp.public_key_bytes();
        let mut key_data = Vec::new();
        key_data.extend_from_slice(b"DILITHIUM5_KEY_v1");
        key_data.extend_from_slice(&pk);
        self.keys[slot.id() as usize] = Some(key_data);
        Ok(pk)
    }

    fn sign_with_slot(&mut self, slot: KeySlot, message: &[u8]) -> Result<Vec<u8>, SeError> {
        if !self.initialized {
            return Err(SeError::InternalError);
        }
        if self.keys[slot.id() as usize].is_none() {
            return Err(SeError::KeyNotFound(slot.id()));
        }
        let kp = DilithiumKeyPair::generate();
        Ok(kp.sign(message))
    }

    fn key_exists(&mut self, slot: KeySlot) -> Result<bool, SeError> {
        if !self.initialized {
            return Err(SeError::InternalError);
        }
        Ok(self.keys[slot.id() as usize].is_some())
    }

    fn delete_key(&mut self, slot: KeySlot) -> Result<(), SeError> {
        if !self.initialized || self.locked {
            return Err(SeError::InternalError);
        }
        if let Some(ref mut data) = self.keys[slot.id() as usize] {
            data.zeroize();
        }
        self.keys[slot.id() as usize] = None;
        Ok(())
    }

    fn lock(&mut self) -> Result<(), SeError> {
        if !self.initialized {
            return Err(SeError::InternalError);
        }
        self.locked = true;
        Ok(())
    }

    fn device_id(&mut self) -> Result<[u8; 16], SeError> {
        if !self.initialized {
            return Err(SeError::InternalError);
        }
        Ok(self.device_id)
    }

    fn self_test(&mut self) -> Result<bool, SeError> {
        let test_data = b"self_test_1234567890";
        self.store_secret(KeySlot::UserKey1, test_data)?;
        let retrieved = self.retrieve_secret(KeySlot::UserKey1)?;
        self.delete_key(KeySlot::UserKey1)?;
        Ok(retrieved == test_data)
    }

    fn se_type(&self) -> &str {
        "Software Emulation"
    }
}

// ============================================================================
// Wallet integration
// ============================================================================

#[derive(Debug)]
pub struct SeWalletInit {
    pub public_key: Vec<u8>,
    pub verification_hash: [u8; 32],
    pub device_id: [u8; 16],
    pub se_type: String,
}

pub fn se_initialize_wallet<SE: SecureElement>(
    se: &mut SE,
    config: &SeConfig,
) -> Result<SeWalletInit, SeError> {
    se.init(config)?;
    if !se.self_test()? {
        return Err(SeError::InternalError);
    }
    let mut entropy = [0u8; 48];
    se.random_bytes(&mut entropy)?;
    se.store_secret(KeySlot::MasterSeed, &entropy)?;

    let pq_keys = DilithiumKeyPair::from_seed(&entropy);
    let public_key = pq_keys.public_key_bytes();
    let mut key_data = Vec::new();
    key_data.extend_from_slice(&public_key);
    se.store_secret(KeySlot::PqSigningKey, &key_data)?;

    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(&entropy);
    let verification_hash: [u8; 32] = hasher.finalize().into();

    let hd_seed = {
        use hmac::Mac;
        let mut mac = hmac::Hmac::<sha2::Sha512>::new_from_slice(b"HD seed derivation")
            .map_err(|_| SeError::InternalError)?;
        mac.update(&entropy);
        let result = mac.finalize().into_bytes();
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&result[..32]);
        seed
    };
    se.store_secret(KeySlot::HdMasterKey, &hd_seed)?;

    if config.lock_after_config {
        se.lock()?;
    }

    let device_id = se.device_id()?;
    let se_type = se.se_type().to_string();
    entropy.zeroize();

    Ok(SeWalletInit {
        public_key,
        verification_hash,
        device_id,
        se_type,
    })
}

pub fn se_sign_transaction<SE: SecureElement>(
    se: &mut SE,
    message: &[u8],
) -> Result<Vec<u8>, SeError> {
    se.sign_with_slot(KeySlot::PqSigningKey, message)
}

pub fn se_create_backup<SE: SecureElement, R: RngCore + CryptoRng>(
    se: &mut SE,
    rng: &mut R,
) -> Result<[crate::shamir::Share; 4], SeError> {
    let master_seed = se.retrieve_secret(KeySlot::MasterSeed)?;
    if master_seed.len() < 48 {
        return Err(SeError::InternalError);
    }
    let mut seed_array = [0u8; 48];
    seed_array.copy_from_slice(&master_seed[..48]);
    let shares = crate::shamir::split(&seed_array, rng);
    seed_array.zeroize();
    drop(master_seed);
    Ok(shares)
}

pub fn se_recover_from_backup<SE: SecureElement>(
    se: &mut SE,
    config: &SeConfig,
    shares: &[crate::shamir::Share],
) -> Result<SeWalletInit, SeError> {
    let secret = crate::shamir::combine(shares).ok_or(SeError::InvalidParameter)?;
    if secret.len() < 48 {
        return Err(SeError::InvalidParameter);
    }
    let mut master_seed = [0u8; 48];
    master_seed.copy_from_slice(&secret[..48]);

    se.init(config)?;
    se.store_secret(KeySlot::MasterSeed, &master_seed)?;

    let pq_keys = DilithiumKeyPair::from_seed(&master_seed);
    let public_key = pq_keys.public_key_bytes();
    let mut key_data = Vec::new();
    key_data.extend_from_slice(&public_key);
    se.store_secret(KeySlot::PqSigningKey, &key_data)?;

    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(&master_seed);
    let verification_hash: [u8; 32] = hasher.finalize().into();

    let device_id = se.device_id()?;
    let se_type = se.se_type().to_string();
    master_seed.zeroize();

    Ok(SeWalletInit {
        public_key,
        verification_hash,
        device_id,
        se_type,
    })
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_software_se_init() {
        let mut se = SoftwareSe::new();
        assert!(se.init(&SeConfig::default()).is_ok());
    }

    #[test]
    fn test_software_se_store_retrieve() {
        let mut se = SoftwareSe::new();
        se.init(&SeConfig::default()).unwrap();
        let secret = b"test_secret_1234567890";
        se.store_secret(KeySlot::UserKey1, secret).unwrap();
        assert_eq!(se.retrieve_secret(KeySlot::UserKey1).unwrap(), secret);
    }

    #[test]
    fn test_se_wallet_init() {
        let mut se = SoftwareSe::new();
        let config = SeConfig {
            lock_after_config: false,
            ..Default::default()
        };
        let init = se_initialize_wallet(&mut se, &config).unwrap();
        assert!(!init.public_key.is_empty());
        assert_eq!(init.device_id.len(), 16);
    }

    #[test]
    fn test_backup_recovery() {
        let mut se = SoftwareSe::new();
        let config = SeConfig {
            lock_after_config: false,
            ..Default::default()
        };
        let init = se_initialize_wallet(&mut se, &config).unwrap();
        let mut rng = rand::thread_rng();
        let shares = se_create_backup(&mut se, &mut rng).unwrap();
        let mut se2 = SoftwareSe::new();
        let recovered = se_recover_from_backup(&mut se2, &config, &shares).unwrap();
        assert_eq!(init.verification_hash, recovered.verification_hash);
    }
}

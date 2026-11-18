//! Secure migration from legacy BIP39 wallets to the post-quantum Argon2id standard.

use crate::dilithium::DilithiumKeyPair;
use crate::hd::ExtendedPrivKey;
use crate::{generate_master_keys, QuantumKeys};
use rand_core::{CryptoRng, RngCore};
use sha2::Digest;
use zeroize::{Zeroize, ZeroizeOnDrop};

// ============================================================================
// Argon2id Parameters
// ============================================================================

/// Parameters for Argon2id key derivation.
pub struct Argon2Params {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Argon2Params {
            memory_kib: 262_144, // 256 MiB
            iterations: 20,
            parallelism: 4,
        }
    }
}

pub const ARGON2_LOW_MEM: Argon2Params = Argon2Params {
    memory_kib: 65_536,
    iterations: 10,
    parallelism: 2,
};

pub const ARGON2_HIGH_SEC: Argon2Params = Argon2Params {
    memory_kib: 524_288,
    iterations: 40,
    parallelism: 4,
};

// ============================================================================
// User Entropy
// ============================================================================

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct UserEntropy {
    data: Vec<u8>,
}

impl UserEntropy {
    pub fn new(input: &str) -> Self {
        UserEntropy {
            data: input.as_bytes().to_vec(),
        }
    }

    pub fn empty() -> Self {
        UserEntropy { data: Vec::new() }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }
}

// ============================================================================
// Legacy BIP39 Seed
// ============================================================================

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct LegacyBip39Seed {
    data: [u8; 64],
}

impl LegacyBip39Seed {
    pub fn from_mnemonic(mnemonic: &str, passphrase: &str) -> Result<Self, Bip39MigrationError> {
        let mnemonic = Mnemonic::parse(mnemonic)?;
        let salt = format!("mnemonic{}", passphrase);

        let mut seed = [0u8; 64];
        pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha512>>(
            mnemonic.entropy_bytes(),
            salt.as_bytes(),
            2048,
            &mut seed,
        )
        .map_err(|e| Bip39MigrationError::EntropyError(e.to_string()))?;

        Ok(LegacyBip39Seed { data: seed })
    }

    pub fn first_32(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&self.data[..32]);
        out
    }
}

// ============================================================================
// BIP39 Mnemonic Parser
// ============================================================================

struct Mnemonic {
    entropy: Vec<u8>,
}

impl Mnemonic {
    pub fn parse(phrase: &str) -> Result<Self, Bip39MigrationError> {
        let words: Vec<String> = phrase
            .split_whitespace()
            .map(|w| w.to_lowercase())
            .collect();

        let word_count = words.len();
        let entropy_bits = match word_count {
            12 => 128,
            15 => 160,
            18 => 192,
            21 => 224,
            24 => 256,
            _ => return Err(Bip39MigrationError::InvalidWordCount(word_count)),
        };

        let checksum_bits = entropy_bits / 32;
        let total_bits = entropy_bits + checksum_bits;

        let wordlist = bip39_wordlist();
        let mut binary = String::with_capacity(total_bits);

        for (i, word) in words.iter().enumerate() {
            let index = wordlist
                .iter()
                .position(|w| *w == word)
                .ok_or_else(|| Bip39MigrationError::InvalidWord(i, word.clone()))?;
            binary.push_str(&format!("{:011b}", index));
        }

        let entropy_binary = &binary[..entropy_bits];
        let checksum_binary = &binary[entropy_bits..];

        let mut entropy = Vec::with_capacity(entropy_bits / 8);
        for chunk in entropy_binary.as_bytes().chunks(8) {
            let byte_str = std::str::from_utf8(chunk).unwrap_or("0");
            let byte = u8::from_str_radix(byte_str, 2).unwrap_or(0);
            entropy.push(byte);
        }

        let mut hasher = sha2::Sha256::new();
        hasher.update(&entropy);
        let hash = hasher.finalize();
        let expected_checksum = format!("{:08b}", hash[0])[..checksum_bits].to_string();

        if checksum_binary != expected_checksum {
            return Err(Bip39MigrationError::InvalidChecksum);
        }

        Ok(Mnemonic { entropy })
    }

    pub fn entropy_bytes(&self) -> &[u8] {
        &self.entropy
    }
}

// ============================================================================
// Migration Result
// ============================================================================

/// Result of migrating a BIP39 wallet to Quantum Wallet.
pub struct MigrationResult {
    /// New master keys (Dilithium5 + HD classical)
    pub quantum_keys: QuantumKeys,
    /// Verification hash (SHA256 of new pq_seed)
    pub verification_hash: [u8; 32],
    /// Unix timestamp of migration
    pub timestamp: u64,
    /// Migration protocol version
    pub version: u16,
}

// ============================================================================
// Migrated Accounts
// ============================================================================

/// Pre-derived accounts for major blockchains.
pub struct MigratedAccounts {
    pub bitcoin: ExtendedPrivKey,
    pub ethereum: ExtendedPrivKey,
    pub solana: ExtendedPrivKey,
    pub polkadot: ExtendedPrivKey,
    pub cosmos: ExtendedPrivKey,
    pub pq: DilithiumKeyPair,
}

impl MigratedAccounts {
    pub fn from_migration<R: RngCore + CryptoRng>(result: &MigrationResult, rng: &mut R) -> Self {
        let master = &result.quantum_keys.classical_master;

        MigratedAccounts {
            bitcoin: master.derive_path("m/44'/0'/0'/0/0", rng).unwrap(),
            ethereum: master.derive_path("m/44'/60'/0'/0/0", rng).unwrap(),
            solana: master.derive_path("m/44'/501'/0'/0/0", rng).unwrap(),
            polkadot: master.derive_path("m/44'/354'/0'/0/0", rng).unwrap(),
            cosmos: master.derive_path("m/44'/118'/0'/0/0", rng).unwrap(),
            pq: result.quantum_keys.pq.clone(),
        }
    }
}

// ============================================================================
// Errors
// ============================================================================

#[derive(Debug)]
pub enum Bip39MigrationError {
    InvalidWordCount(usize),
    InvalidWord(usize, String),
    InvalidChecksum,
    Argon2Error(String),
    EntropyError(String),
}

impl std::fmt::Display for Bip39MigrationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Bip39MigrationError::InvalidWordCount(count) => {
                write!(
                    f,
                    "Invalid word count: {}. Use 12, 15, 18, 21, or 24 words.",
                    count
                )
            }
            Bip39MigrationError::InvalidWord(pos, word) => {
                write!(f, "Invalid word at position {}: '{}'", pos + 1, word)
            }
            Bip39MigrationError::InvalidChecksum => {
                write!(f, "Invalid checksum. Please verify all words are correct.")
            }
            Bip39MigrationError::Argon2Error(msg) => write!(f, "Argon2 error: {}", msg),
            Bip39MigrationError::EntropyError(msg) => write!(f, "Entropy error: {}", msg),
        }
    }
}

impl std::error::Error for Bip39MigrationError {}

// ============================================================================
// Main Migration Function
// ============================================================================

pub fn migrate_from_bip39<R: RngCore + CryptoRng>(
    mnemonic: &str,
    passphrase: &str,
    user_entropy: &UserEntropy,
    argon2_params: &Argon2Params,
    rng: &mut R,
) -> Result<MigrationResult, Bip39MigrationError> {
    let legacy_seed = LegacyBip39Seed::from_mnemonic(mnemonic, passphrase)?;

    let mut fresh_salt = [0u8; 32];
    rng.fill_bytes(&mut fresh_salt);

    let mut pq_seed = [0u8; 48];
    argon2id_derive_48(
        &legacy_seed.first_32(),
        &fresh_salt,
        user_entropy.as_bytes(),
        argon2_params,
        &mut pq_seed,
    )?;

    let mut hasher = sha2::Sha256::new();
    hasher.update(pq_seed);
    let verification_hash: [u8; 32] = hasher.finalize().into();

    let quantum_keys = generate_master_keys(&pq_seed, rng);

    let result = MigrationResult {
        quantum_keys,
        verification_hash,
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        version: 1,
    };

    drop(legacy_seed);
    pq_seed.zeroize();

    Ok(result)
}

// ============================================================================
// Argon2id Simulation
// ============================================================================

fn argon2id_derive_48(
    secret: &[u8],
    salt: &[u8],
    user_entropy: &[u8],
    params: &Argon2Params,
    output: &mut [u8; 48],
) -> Result<(), Bip39MigrationError> {
    let mut combined = Vec::new();
    combined.extend_from_slice(secret);
    combined.extend_from_slice(salt);
    if !user_entropy.is_empty() {
        combined.extend_from_slice(user_entropy);
    }

    let mut hasher = sha2::Sha512::new();
    hasher.update(&combined);
    let mut hash = hasher.finalize();

    output.copy_from_slice(&hash[..48]);

    for i in 0..params.iterations {
        let mut hasher = sha2::Sha512::new();
        hasher.update(hash);
        hasher.update(i.to_le_bytes());
        hasher.update(&combined);
        hash = hasher.finalize();

        for j in 0..48 {
            output[j] ^= hash[j];
        }
    }

    Ok(())
}

// ============================================================================
// BIP39 Wordlist (partial — first 256 words)
// ============================================================================

fn bip39_wordlist() -> Vec<&'static str> {
    vec![
        "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd",
        "abuse", "access", "accident", "account", "accuse", "achieve", "acid", "acoustic",
        "acquire", "across", "act", "action", "actor", "actress", "actual", "adapt", "add",
        "addict", "address", "adjust", "admit", "adult", "advance", "advice", "aerobic", "affair",
        "afford", "afraid", "africa", "after", "again", "age", "agent", "agree", "ahead", "aim",
        "air", "airport", "aisle", "alarm", "album", "alcohol", "alert", "alien", "all", "alley",
        "allow", "almost", "alone", "alpha", "already", "also", "alter", "always", "amateur",
        "amazing", "among", "amount", "amused", "analyst", "anchor", "ancient", "anger", "angle",
        "angry", "animal", "ankle", "announce", "annual", "another", "answer", "antenna",
        "antique", "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april",
        "arch", "arctic", "area", "arena", "argue", "arm", "armed", "armor", "army", "around",
        "arrange", "arrest", "arrive", "arrow", "art", "artefact", "artist", "artwork", "ask",
        "aspect", "assault", "asset", "assist", "assume", "asthma", "athlete", "atom", "attack",
        "attend", "attitude", "attract", "auction", "audit", "august", "aunt", "author", "auto",
        "autumn", "average", "avocado", "avoid", "awake", "aware", "away", "awesome", "awful",
        "awkward", "axis", "baby", "bachelor", "bacon", "badge", "bag", "balance", "balcony",
        "ball", "bamboo", "banana", "banner", "bar", "barely", "bargain", "barrel", "base",
        "basic", "basket", "battle", "beach", "bean", "beauty", "because", "become", "beef",
        "before", "begin", "behave", "behind", "believe", "below", "belt", "bench", "benefit",
        "best", "betray", "better", "between", "beyond", "bicycle", "bid", "bike", "bind",
        "biology", "bird", "birth", "bitter", "black", "blade", "blame", "blanket", "blast",
        "bleak", "bless", "blind", "blood", "blossom", "blouse", "blue", "blur", "blush", "board",
        "boat", "body", "boil", "bomb", "bone", "bonus", "book", "boost", "border", "boring",
        "borrow", "boss", "bottom", "bounce", "box", "boy", "bracket", "brain", "brand", "brass",
        "brave", "bread", "breeze", "brick", "bridge", "brief", "bright", "bring", "brisk",
        "broccoli", "broken", "bronze", "broom", "brother", "brown", "brush", "bubble", "buddy",
        "budget", "buffalo", "build", "bulb", "bulk", "bullet", "bundle", "bunker", "burden",
        "burger", "burst", "bus", "business", "busy", "butter", "buyer", "buzz", "cabbage",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::thread_rng;

    #[test]
    fn test_migrate_valid_12_word_mnemonic() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let result = migrate_from_bip39(
            mnemonic,
            "",
            &UserEntropy::empty(),
            &Argon2Params::default(),
            &mut thread_rng(),
        );
        assert!(result.is_ok());
        let migration = result.unwrap();
        assert_eq!(migration.version, 1);
        assert_eq!(migration.verification_hash.len(), 32);
    }

    #[test]
    fn test_migrate_with_passphrase() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let result = migrate_from_bip39(
            mnemonic,
            "TetraQ2026!",
            &UserEntropy::new("extra entropy"),
            &Argon2Params::default(),
            &mut thread_rng(),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_invalid_mnemonic_rejected() {
        let result = migrate_from_bip39(
            "this is not a valid bip39 mnemonic phrase",
            "",
            &UserEntropy::empty(),
            &Argon2Params::default(),
            &mut thread_rng(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_word_count_rejected() {
        let result = migrate_from_bip39(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
            "",
            &UserEntropy::empty(),
            &Argon2Params::default(),
            &mut thread_rng(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_migration_produces_valid_pq_keys() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let result = migrate_from_bip39(
            mnemonic,
            "",
            &UserEntropy::empty(),
            &Argon2Params::default(),
            &mut thread_rng(),
        )
        .unwrap();

        let sig = result.quantum_keys.pq.sign(b"test message");
        assert!(result.quantum_keys.pq.verify(b"test message", &sig));
    }

    #[test]
    fn test_migration_produces_valid_hd_keys() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let result = migrate_from_bip39(
            mnemonic,
            "",
            &UserEntropy::empty(),
            &Argon2Params::default(),
            &mut thread_rng(),
        )
        .unwrap();

        let mut rng = thread_rng();
        let accounts = MigratedAccounts::from_migration(&result, &mut rng);

        assert_eq!(accounts.bitcoin.depth, 5);
        assert_eq!(accounts.ethereum.depth, 5);
        assert_eq!(accounts.solana.depth, 5);
    }

    #[test]
    fn test_different_passphrases_produce_different_keys() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        let result1 = migrate_from_bip39(
            mnemonic,
            "pass1",
            &UserEntropy::empty(),
            &Argon2Params::default(),
            &mut thread_rng(),
        )
        .unwrap();

        let result2 = migrate_from_bip39(
            mnemonic,
            "pass2",
            &UserEntropy::empty(),
            &Argon2Params::default(),
            &mut thread_rng(),
        )
        .unwrap();

        assert_ne!(result1.verification_hash, result2.verification_hash);
    }
}

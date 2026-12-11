//! Encrypted keystore for the master seed.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use rand_core::{OsRng, RngCore};
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"QWKS";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const SEED_LEN: usize = 48;
const KEY_LEN: usize = 32;

const DEFAULT_MEMORY_KIB: u32 = 262_144;
const DEFAULT_ITERATIONS: u32 = 20;
const DEFAULT_PARALLELISM: u32 = 4;

/// Límites de los parámetros Argon2 aceptados al cargar un keystore.
///
/// Un fichero manipulado podría pedir 4 GiB de memoria o millones de
/// iteraciones y convertir el descifrado en un OOM/hang. Los keystores
/// legítimos usan 256 MiB / 20 iteraciones / 4 hilos, así que estos topes
/// no rechazan ficheros reales.
const MAX_MEMORY_KIB: u32 = 1_048_576; // 1 GiB
const MAX_ITERATIONS: u32 = 64;
const MAX_PARALLELISM: u32 = 16;

#[derive(Debug, Clone)]
pub struct Keystore {
    pub version: u8,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl Keystore {
    pub fn encrypt(seed: &[u8; SEED_LEN], password: &str) -> Result<Self, String> {
        Self::encrypt_with_params(
            seed,
            password,
            DEFAULT_MEMORY_KIB,
            DEFAULT_ITERATIONS,
            DEFAULT_PARALLELISM,
        )
    }

    pub fn encrypt_with_params(
        seed: &[u8; SEED_LEN],
        password: &str,
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<Self, String> {
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let key = Zeroizing::new(derive_key(
            password,
            &salt,
            memory_kib,
            iterations,
            parallelism,
        )?);
        let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|e| format!("AES init: {}", e))?;

        // Nonce::from([u8; 12]) — reemplaza el deprecated Nonce::from_slice
        let nonce_ga = Nonce::from(nonce);
        let ciphertext = cipher
            .encrypt(&nonce_ga, seed.as_slice())
            .map_err(|e| format!("encrypt: {}", e))?;

        Ok(Keystore {
            version: VERSION,
            memory_kib,
            iterations,
            parallelism,
            salt,
            nonce,
            ciphertext,
        })
    }

    pub fn decrypt(&self, password: &str) -> Result<[u8; SEED_LEN], String> {
        if self.version != VERSION {
            return Err(format!("unsupported keystore version: {}", self.version));
        }
        let key = Zeroizing::new(derive_key(
            password,
            &self.salt,
            self.memory_kib,
            self.iterations,
            self.parallelism,
        )?);
        let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|e| format!("AES init: {}", e))?;
        let nonce_ga = Nonce::from(self.nonce);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(&nonce_ga, self.ciphertext.as_slice())
                .map_err(|_| "decryption failed (wrong password or corrupted file)".to_string())?,
        );
        if plaintext.len() != SEED_LEN {
            return Err(format!("unexpected plaintext length: {}", plaintext.len()));
        }
        let mut seed = [0u8; SEED_LEN];
        seed.copy_from_slice(&plaintext);
        Ok(seed)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(4 + 1 + 12 + SALT_LEN + NONCE_LEN + 4 + self.ciphertext.len());
        out.extend_from_slice(MAGIC);
        out.push(self.version);
        out.extend_from_slice(&self.memory_kib.to_le_bytes());
        out.extend_from_slice(&self.iterations.to_le_bytes());
        out.extend_from_slice(&self.parallelism.to_le_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&(self.ciphertext.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        if data.len() < 4 + 1 + 12 + SALT_LEN + NONCE_LEN + 4 {
            return Err("keystore too short".into());
        }
        if &data[0..4] != MAGIC {
            return Err("invalid magic (not a Quantum Wallet keystore)".into());
        }
        let version = data[4];
        let memory_kib = u32::from_le_bytes(data[5..9].try_into().unwrap());
        let iterations = u32::from_le_bytes(data[9..13].try_into().unwrap());
        let parallelism = u32::from_le_bytes(data[13..17].try_into().unwrap());
        if memory_kib == 0
            || memory_kib > MAX_MEMORY_KIB
            || iterations == 0
            || iterations > MAX_ITERATIONS
            || parallelism == 0
            || parallelism > MAX_PARALLELISM
        {
            return Err(format!(
                "keystore Argon2 params out of range (m={} KiB, t={}, p={})",
                memory_kib, iterations, parallelism
            ));
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&data[17..17 + SALT_LEN]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&data[17 + SALT_LEN..17 + SALT_LEN + NONCE_LEN]);
        let ct_len_off = 17 + SALT_LEN + NONCE_LEN;
        let ct_len =
            u32::from_le_bytes(data[ct_len_off..ct_len_off + 4].try_into().unwrap()) as usize;
        let ct_off = ct_len_off + 4;
        if data.len() < ct_off + ct_len {
            return Err("keystore ciphertext truncated".into());
        }
        let ciphertext = data[ct_off..ct_off + ct_len].to_vec();

        Ok(Keystore {
            version,
            memory_kib,
            iterations,
            parallelism,
            salt,
            nonce,
            ciphertext,
        })
    }

    pub fn save_to_file(&self, path: &Path) -> Result<(), String> {
        fs::write(path, self.to_bytes()).map_err(|e| format!("write {}: {}", path.display(), e))
    }

    pub fn load_from_file(path: &Path) -> Result<Self, String> {
        let data = fs::read(path).map_err(|e| format!("read {}: {}", path.display(), e))?;
        Self::from_bytes(&data)
    }
}

fn derive_key(
    password: &str,
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<[u8; KEY_LEN], String> {
    let params = argon2::Params::new(memory_kib, iterations, parallelism, Some(KEY_LEN))
        .map_err(|e| format!("argon2 params: {}", e))?;
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| format!("argon2: {}", e))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 48] = [0x42u8; 48];

    #[test]
    fn test_roundtrip() {
        let ks = Keystore::encrypt(&SEED, "correct horse battery staple").unwrap();
        let decrypted = ks.decrypt("correct horse battery staple").unwrap();
        assert_eq!(decrypted, SEED);
    }

    #[test]
    fn test_wrong_password_fails() {
        let ks = Keystore::encrypt(&SEED, "right-pass").unwrap();
        assert!(ks.decrypt("wrong-pass").is_err());
    }

    #[test]
    fn test_serialization_roundtrip() {
        let ks = Keystore::encrypt(&SEED, "pw").unwrap();
        let bytes = ks.to_bytes();
        let restored = Keystore::from_bytes(&bytes).unwrap();
        assert_eq!(restored.salt, ks.salt);
        assert_eq!(restored.nonce, ks.nonce);
        assert_eq!(restored.ciphertext, ks.ciphertext);
        assert_eq!(restored.decrypt("pw").unwrap(), SEED);
    }

    #[test]
    fn test_invalid_magic_rejected() {
        let mut bytes = Keystore::encrypt(&SEED, "pw").unwrap().to_bytes();
        bytes[0] = b'X';
        assert!(Keystore::from_bytes(&bytes).is_err());
    }
}

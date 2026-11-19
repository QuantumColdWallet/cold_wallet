//! ML-DSA post-quantum signatures wrapper (RustCrypto `ml-dsa` 0.1.1).
//!
//! Contiene dos tipos:
//! - `DilithiumKeyPair`: ML-DSA-87 (NIST Level 5) para Bitcoin/Ethereum/Solana.
//! - `BtqDilithiumKeyPair`: ML-DSA-44 (NIST Level 2) para BTQ (Bitcoin Quantum).
//!
//! BTQ Core verifica `OP_CHECKSIGDILITHIUM` contra firmas de 2,420 B y
//! pubkeys de 1,312 B, que corresponden a ML-DSA-44 (Dilithium2).
//!
//! ## Nota sobre `expanded_secret_key_bytes`
//!
//! `ExpandedSigningKey::to_expanded()` está deprecated en `ml-dsa` 0.1.1
//! en favor de `SigningKey::to_seed()`. Pero `to_seed()` solo devuelve los
//! **32 bytes del seed**, no los bytes expandidos (2,560 B para ML-DSA-44,
//! 4,896 B para ML-DSA-87). BTQ Core's `importdilithiumkey` requiere los
//! bytes expandidos para construir el WIF.
//!
//! Usamos `#[expect(deprecated)]` (no `#[allow]`): documenta la razón y
//! falla el build si la deprecación desaparece (auto-limpieza).

use ml_dsa::{
    signature::{Keypair, SignatureEncoding, Signer, Verifier},
    EncodedVerifyingKey, ExpandedSigningKey, KeyExport, KeyInit, MlDsa44, MlDsa87, Signature,
    SigningKey, VerifyingKey, B32,
};
use zeroize::Zeroize;

pub const MASTER_SEED_SIZE: usize = 48;
pub const ML_DSA_SEED_SIZE: usize = 32;

/// Verifica una firma ML-DSA-44 contra **bytes de pubkey crudos** (1,312 B).
///
/// A diferencia de [`BtqDilithiumKeyPair::verify`], esta función no requiere
/// poseer la clave privada: reconstruye la `VerifyingKey` a partir de los bytes
/// públicos. Es necesaria para multisig P2MR, donde cada co-firmante aporta su
/// pubkey y el finalizador debe verificar firmas de claves que no controla.
///
/// `signature` son los 2,420 bytes crudos (sin el byte de sighash).
pub fn btq_verify_raw(pubkey_bytes: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::<MlDsa44>::new_from_slice(pubkey_bytes) else {
        return false;
    };
    let Ok(sig) = Signature::<MlDsa44>::try_from(signature) else {
        return false;
    };
    vk.verify(message, &sig).is_ok()
}

// ============================================================================
// ML-DSA-87 (Bitcoin / Ethereum / Solana)
// ============================================================================

#[derive(Clone)]
pub struct DilithiumKeyPair {
    signing_key: SigningKey<MlDsa87>,
    verifying_key: VerifyingKey<MlDsa87>,
}

impl DilithiumKeyPair {
    pub fn generate() -> Self {
        use rand::RngCore;
        let mut seed32 = [0u8; ML_DSA_SEED_SIZE];
        rand::thread_rng().fill_bytes(&mut seed32);
        let b32 = B32::from(seed32);
        let signing_key = SigningKey::<MlDsa87>::from_seed(&b32);
        let verifying_key = signing_key.verifying_key();
        seed32.zeroize();
        DilithiumKeyPair {
            signing_key,
            verifying_key,
        }
    }

    pub fn from_seed(seed: &[u8; MASTER_SEED_SIZE]) -> Self {
        use hmac::{Hmac, Mac};
        use sha2::Sha512;

        let mut mac = Hmac::<Sha512>::new_from_slice(b"QuantumWallet ML-DSA-87 keygen")
            .expect("HMAC acepta cualquier clave");
        mac.update(seed);
        let expanded = mac.finalize().into_bytes();

        let mut seed32 = [0u8; ML_DSA_SEED_SIZE];
        seed32.copy_from_slice(&expanded[..ML_DSA_SEED_SIZE]);
        let b32 = B32::from(seed32);
        let signing_key = SigningKey::<MlDsa87>::from_seed(&b32);
        let verifying_key = signing_key.verifying_key();
        seed32.zeroize();
        DilithiumKeyPair {
            signing_key,
            verifying_key,
        }
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let sig: Signature<MlDsa87> = self.signing_key.sign(message);
        sig.to_bytes().to_vec()
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(sig) = Signature::<MlDsa87>::try_from(signature) else {
            return false;
        };
        self.verifying_key.verify(message, &sig).is_ok()
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.verifying_key.to_bytes().to_vec()
    }

    pub fn verifying_key(&self) -> VerifyingKey<MlDsa87> {
        self.verifying_key.clone()
    }

    /// Exporta la clave privada ML-DSA-87 expandida (4,896 bytes).
    ///
    /// Ver la nota del módulo: `to_expanded()` está deprecated pero es la
    /// única API pública en `ml-dsa` 0.1.1 que expone los bytes expandidos.
    /// Usamos `#[expect(deprecated)]` con `reason` para documentar la
    /// decisión y forzar revisión cuando el crate ofrezca una alternativa.
    #[expect(
        deprecated,
        reason = "ml-dsa 0.1.1 deprecates to_expanded() in favor of to_seed(), \
                  but to_seed() returns only the 32-byte seed, not the 4,896-byte \
                  expanded private key needed for BTQ Core's WIF import."
    )]
    pub fn expanded_secret_key_bytes(&self) -> Vec<u8> {
        let seed: B32 = self.signing_key.to_seed();
        let expanded = ExpandedSigningKey::<MlDsa87>::from_seed(&seed);
        expanded.to_expanded().as_slice().to_vec()
    }
}

/// Verificación independiente ML-DSA-87.
pub fn verify_detached(public_key_bytes: &[u8], message: &[u8], signature_bytes: &[u8]) -> bool {
    let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa87>::try_from(public_key_bytes) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa87>::decode(&enc_vk);
    let Ok(sig) = Signature::<MlDsa87>::try_from(signature_bytes) else {
        return false;
    };
    vk.verify(message, &sig).is_ok()
}

// ============================================================================
// ML-DSA-44 (BTQ / Bitcoin Quantum)
// ============================================================================

#[derive(Clone)]
pub struct BtqDilithiumKeyPair {
    signing_key: SigningKey<MlDsa44>,
    verifying_key: VerifyingKey<MlDsa44>,
}

impl BtqDilithiumKeyPair {
    pub fn generate() -> Self {
        use rand::RngCore;
        let mut seed32 = [0u8; ML_DSA_SEED_SIZE];
        rand::thread_rng().fill_bytes(&mut seed32);
        let b32 = B32::from(seed32);
        let signing_key = SigningKey::<MlDsa44>::from_seed(&b32);
        let verifying_key = signing_key.verifying_key();
        seed32.zeroize();
        BtqDilithiumKeyPair {
            signing_key,
            verifying_key,
        }
    }

    pub fn from_seed(seed: &[u8; MASTER_SEED_SIZE]) -> Self {
        use hmac::{Hmac, Mac};
        use sha2::Sha512;

        let mut mac = Hmac::<Sha512>::new_from_slice(b"QuantumWallet BTQ ML-DSA-44 keygen")
            .expect("HMAC acepta cualquier clave");
        mac.update(seed);
        let expanded = mac.finalize().into_bytes();

        let mut seed32 = [0u8; ML_DSA_SEED_SIZE];
        seed32.copy_from_slice(&expanded[..ML_DSA_SEED_SIZE]);
        let b32 = B32::from(seed32);
        let signing_key = SigningKey::<MlDsa44>::from_seed(&b32);
        let verifying_key = signing_key.verifying_key();
        seed32.zeroize();
        BtqDilithiumKeyPair {
            signing_key,
            verifying_key,
        }
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let sig: Signature<MlDsa44> = self.signing_key.sign(message);
        sig.to_bytes().to_vec()
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(sig) = Signature::<MlDsa44>::try_from(signature) else {
            return false;
        };
        self.verifying_key.verify(message, &sig).is_ok()
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.verifying_key.to_bytes().to_vec()
    }

    pub fn verifying_key(&self) -> VerifyingKey<MlDsa44> {
        self.verifying_key.clone()
    }

    /// Exporta la clave privada ML-DSA-44 expandida (2,560 bytes).
    ///
    /// Ver la nota del módulo: `to_expanded()` está deprecated pero es la
    /// única API pública en `ml-dsa` 0.1.1 que expone los bytes expandidos.
    /// Es requerida por `importdilithiumkey` de BTQ Core (WIF payload =
    /// prefix || SK_expandida || PK).
    #[expect(
        deprecated,
        reason = "ml-dsa 0.1.1 deprecates to_expanded() in favor of to_seed(), \
                  but to_seed() returns only the 32-byte seed, not the 2,560-byte \
                  expanded private key needed for BTQ Core's WIF import."
    )]
    pub fn expanded_secret_key_bytes(&self) -> Vec<u8> {
        let seed: B32 = self.signing_key.to_seed();
        let expanded = ExpandedSigningKey::<MlDsa44>::from_seed(&seed);
        expanded.to_expanded().as_slice().to_vec()
    }

    /// WIF estándar de BTQ: `Base58Check( prefix || SK (2560) || PK (1312) )`.
    ///
    /// - `testnet=true` → prefijo `0xef` (mismo que Bitcoin Core).
    /// - `testnet=false` → prefijo `0x80`.
    ///
    /// Coincide con `EncodeDilithiumSecret` de `src/key_io.cpp`:
    ///
    /// ```text
    /// data = Base58Prefix(SECRET_KEY) || key.begin() ... key.end()
    /// WIF  = EncodeBase58Check(data)
    /// ```
    ///
    /// donde `key.begin()..key.end()` son `GetKeySize()` = SK + PK bytes.
    pub fn to_wif(&self, testnet: bool) -> String {
        let prefix: u8 = if testnet { 0xef } else { 0x80 };
        self.to_wif_with_prefix(prefix)
    }

    /// Variante con el orden `PK || SK` (por si BTQ Core espera el orden invertido).
    pub fn to_wif_pk_sk(&self, testnet: bool) -> String {
        let prefix: u8 = if testnet { 0xef } else { 0x80 };
        let sk = self.expanded_secret_key_bytes();
        let pk = self.public_key_bytes();
        let mut payload = Vec::with_capacity(1 + pk.len() + sk.len());
        payload.push(prefix);
        payload.extend_from_slice(&pk);
        payload.extend_from_slice(&sk);
        base58check(&payload)
    }

    /// WIF con prefijo explícito (para probar prefijos alternativos de BTQ).
    pub fn to_wif_with_prefix(&self, prefix: u8) -> String {
        let sk = self.expanded_secret_key_bytes();
        let pk = self.public_key_bytes();
        let mut payload = Vec::with_capacity(1 + sk.len() + pk.len());
        payload.push(prefix);
        payload.extend_from_slice(&sk);
        payload.extend_from_slice(&pk);
        base58check(&payload)
    }

    /// WIF con componentes y orden explícitos (para diagnóstico exhaustivo).
    pub fn to_wif_with_components(&self, prefix: u8, pk_first: bool) -> String {
        let sk = self.expanded_secret_key_bytes();
        let pk = self.public_key_bytes();
        let mut payload = Vec::with_capacity(1 + sk.len() + pk.len());
        payload.push(prefix);
        if pk_first {
            payload.extend_from_slice(&pk);
            payload.extend_from_slice(&sk);
        } else {
            payload.extend_from_slice(&sk);
            payload.extend_from_slice(&pk);
        }
        base58check(&payload)
    }
}

/// `Base58Check(payload)` = Base58(payload || first_4_bytes(double_SHA256(payload))).
fn base58check(payload: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let first = Sha256::digest(payload);
    let second = Sha256::digest(first);
    let mut buf = payload.to_vec();
    buf.extend_from_slice(&second[..4]);
    let s = bs58::encode(&buf).into_string();
    // Zeroize el buffer temporal (contiene la SK en claro).
    buf.zeroize();
    s
}

/// Verificación independiente ML-DSA-44.
pub fn btq_verify_detached(
    public_key_bytes: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> bool {
    let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa44>::try_from(public_key_bytes) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa44>::decode(&enc_vk);
    let Ok(sig) = Signature::<MlDsa44>::try_from(signature_bytes) else {
        return false;
    };
    vk.verify(message, &sig).is_ok()
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // --- ML-DSA-87 ---

    #[test]
    fn test_ml_dsa_87_sign_and_verify() {
        let kp = DilithiumKeyPair::generate();
        let msg = b"test";
        let sig = kp.sign(msg);
        assert!(kp.verify(msg, &sig));
    }

    #[test]
    fn test_ml_dsa_87_deterministic_from_seed() {
        let seed = [0x42u8; MASTER_SEED_SIZE];
        let kp1 = DilithiumKeyPair::from_seed(&seed);
        let kp2 = DilithiumKeyPair::from_seed(&seed);
        assert_eq!(kp1.public_key_bytes(), kp2.public_key_bytes());
        assert_eq!(kp1.sign(b"x"), kp2.sign(b"x"));
    }

    #[test]
    fn test_ml_dsa_87_sizes() {
        let kp = DilithiumKeyPair::generate();
        assert_eq!(kp.public_key_bytes().len(), 2592);
        assert_eq!(kp.sign(b"test").len(), 4627);
    }

    #[test]
    fn test_ml_dsa_87_verify_detached() {
        let kp = DilithiumKeyPair::from_seed(&[0x11u8; MASTER_SEED_SIZE]);
        let pk = kp.public_key_bytes();
        let msg = b"independent verify";
        let sig = kp.sign(msg);
        assert!(verify_detached(&pk, msg, &sig));
        assert!(!verify_detached(&pk, b"wrong", &sig));
    }

    #[test]
    fn test_ml_dsa_87_expanded_key_size() {
        let kp = DilithiumKeyPair::from_seed(&[0x42u8; MASTER_SEED_SIZE]);
        assert_eq!(kp.expanded_secret_key_bytes().len(), 4896);
    }

    // --- ML-DSA-44 (BTQ) ---

    #[test]
    fn test_btq_ml_dsa_44_sign_and_verify() {
        let kp = BtqDilithiumKeyPair::generate();
        let msg = b"btq test";
        let sig = kp.sign(msg);
        assert!(kp.verify(msg, &sig));
    }

    #[test]
    fn test_btq_ml_dsa_44_deterministic_from_seed() {
        let seed = [0x42u8; MASTER_SEED_SIZE];
        let kp1 = BtqDilithiumKeyPair::from_seed(&seed);
        let kp2 = BtqDilithiumKeyPair::from_seed(&seed);
        assert_eq!(kp1.public_key_bytes(), kp2.public_key_bytes());
        assert_eq!(kp1.sign(b"x"), kp2.sign(b"x"));
    }

    #[test]
    fn test_btq_ml_dsa_44_sizes() {
        let kp = BtqDilithiumKeyPair::generate();
        assert_eq!(kp.public_key_bytes().len(), 1312);
        assert_eq!(kp.sign(b"test").len(), 2420);
    }

    #[test]
    fn test_btq_ml_dsa_44_verify_detached() {
        let kp = BtqDilithiumKeyPair::from_seed(&[0x11u8; MASTER_SEED_SIZE]);
        let pk = kp.public_key_bytes();
        let msg = b"independent verify";
        let sig = kp.sign(msg);
        assert!(btq_verify_detached(&pk, msg, &sig));
        assert!(!btq_verify_detached(&pk, b"wrong", &sig));
    }

    #[test]
    fn test_btq_ml_dsa_44_expanded_key_size() {
        let kp = BtqDilithiumKeyPair::from_seed(&[0x42u8; MASTER_SEED_SIZE]);
        assert_eq!(kp.expanded_secret_key_bytes().len(), 2560);
    }

    #[test]
    fn test_btq_ml_dsa_44_wif_length_is_reasonable() {
        // WIF payload = prefix (1) + SK (2560) + PK (1312) = 3873 B
        // + checksum (4) = 3877 B.
        // Base58 de 3877 B ≈ 3877 × log(256)/log(58) ≈ 5,295 chars.
        let kp = BtqDilithiumKeyPair::from_seed(&[0x42u8; MASTER_SEED_SIZE]);
        let wif = kp.to_wif(true);
        assert!(
            wif.len() > 5000 && wif.len() < 5600,
            "longitud del WIF inesperada: {}",
            wif.len()
        );
    }

    #[test]
    fn test_btq_ml_dsa_44_wif_decodes_with_correct_prefix_and_payload() {
        let kp = BtqDilithiumKeyPair::from_seed(&[0x42u8; MASTER_SEED_SIZE]);
        let wif = kp.to_wif(true);

        let decoded = bs58::decode(&wif).into_vec().expect("base58 válido");
        assert!(decoded.len() > 4);

        let (payload, checksum) = decoded.split_at(decoded.len() - 4);

        use sha2::{Digest, Sha256};
        let first = Sha256::digest(payload);
        let second = Sha256::digest(first);
        assert_eq!(checksum, &second[..4], "checksum incorrecto");

        assert_eq!(payload.len(), 1 + 2560 + 1312);
        assert_eq!(payload[0], 0xef, "prefijo testnet incorrecto");

        let embedded_sk = &payload[1..1 + 2560];
        assert_eq!(embedded_sk, kp.expanded_secret_key_bytes().as_slice());

        let embedded_pk = &payload[1 + 2560..];
        assert_eq!(embedded_pk, kp.public_key_bytes().as_slice());
    }

    #[test]
    fn test_btq_ml_dsa_44_wif_pk_sk_order_differs() {
        let kp = BtqDilithiumKeyPair::from_seed(&[0x42u8; MASTER_SEED_SIZE]);
        let wif_sk_pk = kp.to_wif_with_components(0xef, false);
        let wif_pk_sk = kp.to_wif_with_components(0xef, true);
        assert_ne!(wif_sk_pk, wif_pk_sk);
        assert!(wif_sk_pk.len() > 5000);
        assert!(wif_pk_sk.len() > 5000);
    }

    #[test]
    fn test_ml_dsa_87_and_44_domains_are_separated() {
        let seed = [0x42u8; MASTER_SEED_SIZE];
        let kp87 = DilithiumKeyPair::from_seed(&seed);
        let kp44 = BtqDilithiumKeyPair::from_seed(&seed);
        assert_ne!(kp87.public_key_bytes(), kp44.public_key_bytes());
    }
}

//! Android JNI bridge for the TetraQ cold wallet.
//!
//! This module exposes the Rust core to the Android app and handles
//! communication with the StrongBox KeyMint for post-quantum signing.

use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jbyteArray, jlong, jstring};
use jni::JNIEnv;

use crate::dilithium::DilithiumKeyPair;
use crate::generate_master_keys;

// ============================================================================
// Key Generation
// ============================================================================

/// Generates a new ML-DSA-87 key pair inside the StrongBox.
///
/// The private key never leaves the hardware. The public key is returned
/// to the Android app for storage and sharing.
#[no_mangle]
pub extern "system" fn Java_io_tetraq_wallet_NativeBridge_generateKeyPair(
    mut env: JNIEnv,
    _class: JClass,
) -> jbyteArray {
    // In a real implementation, this would call the StrongBox KeyMint API.
    // For now, we simulate by generating a key pair and returning the public key.
    let kp = DilithiumKeyPair::generate();
    let pk_bytes = kp.public_key_bytes();

    let result = env.byte_array_from_slice(&pk_bytes).unwrap();
    result.into_raw()
}

/// Signs a message using the key stored in the StrongBox.
///
/// The Android app passes the message, and Rust requests the signature
/// from the hardware.
#[no_mangle]
pub extern "system" fn Java_io_tetraq_wallet_NativeBridge_signMessage(
    mut env: JNIEnv,
    _class: JClass,
    message: JByteArray,
) -> jbyteArray {
    let msg_bytes = env.convert_byte_array(message).unwrap();

    // In a real implementation, this would call the StrongBox KeyMint API
    // to sign the hash of the message with the hardware-backed key.
    // For now, we simulate by signing with a new key pair.
    let kp = DilithiumKeyPair::generate();
    let signature = kp.sign(&msg_bytes);

    env.byte_array_from_slice(&signature).unwrap().into_raw()
}

// ============================================================================
// Utility Functions
// ============================================================================

/// Returns the version of the TetraQ core.
#[no_mangle]
pub extern "system" fn Java_io_tetraq_wallet_NativeBridge_getVersion(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let version = env!("CARGO_PKG_VERSION");
    let output = env.new_string(version).unwrap();
    output.into_raw()
}

/// Derives a Bitcoin address from a given seed and path.
#[no_mangle]
pub extern "system" fn Java_io_tetraq_wallet_NativeBridge_deriveAddress(
    mut env: JNIEnv,
    _class: JClass,
    seed: JByteArray,
    path: JString,
) -> jstring {
    let seed_bytes = env.convert_byte_array(seed).unwrap();
    let path_str: String = env.get_string(path).unwrap().into();

    // Simplified: Derive a public key from the seed and path.
    // In a real implementation, use the HD derivation logic from `src/hd.rs`.
    let mut seed_array = [0u8; 48];
    seed_array.copy_from_slice(&seed_bytes[..48]);
    let keys = generate_master_keys(&seed_array, &mut rand::thread_rng());
    let derived = keys
        .classical_master
        .derive_path(&path_str, &mut rand::thread_rng())
        .unwrap();

    let address = derived.to_base58check([0x00, 0x00, 0x00, 0x00]); // Placeholder
    let output = env.new_string(address).unwrap();
    output.into_raw()
}

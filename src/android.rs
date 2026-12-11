//! Android JNI bridge for the TetraQ cold wallet.
//!
//! This module exposes the Rust core to the Android app and handles
//! communication with the StrongBox KeyMint for post-quantum signing.
//!
//! ## Contrato de errores
//!
//! Una función `extern "system"` no puede dejar escapar un panic: el unwinding
//! a través de FFI es comportamiento indefinido y, en la práctica, cierra la
//! app. Cada función devuelve `null` cuando el entorno JNI falla o la entrada
//! no es válida, y la app lo interpreta como error.

use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jbyteArray, jstring};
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
    env: JNIEnv,
    _class: JClass,
) -> jbyteArray {
    // In a real implementation, this would call the StrongBox KeyMint API.
    // For now, we simulate by generating a key pair and returning the public key.
    let kp = DilithiumKeyPair::generate();
    let pk_bytes = kp.public_key_bytes();

    match env.byte_array_from_slice(&pk_bytes) {
        Ok(array) => array.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Signs a message using the key stored in the StrongBox.
///
/// The Android app passes the message, and Rust requests the signature
/// from the hardware.
#[no_mangle]
pub extern "system" fn Java_io_tetraq_wallet_NativeBridge_signMessage(
    env: JNIEnv,
    _class: JClass,
    message: JByteArray,
) -> jbyteArray {
    let Ok(msg_bytes) = env.convert_byte_array(message) else {
        return std::ptr::null_mut();
    };

    // In a real implementation, this would call the StrongBox KeyMint API
    // to sign the hash of the message with the hardware-backed key.
    // For now, we simulate by signing with a new key pair.
    let kp = DilithiumKeyPair::generate();
    let signature = kp.sign(&msg_bytes);

    match env.byte_array_from_slice(&signature) {
        Ok(array) => array.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

// ============================================================================
// Utility Functions
// ============================================================================

/// Returns the version of the TetraQ core.
#[no_mangle]
pub extern "system" fn Java_io_tetraq_wallet_NativeBridge_getVersion(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let version = env!("CARGO_PKG_VERSION");
    match env.new_string(version) {
        Ok(output) => output.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Derives a Bitcoin address from a given seed and path.
#[no_mangle]
pub extern "system" fn Java_io_tetraq_wallet_NativeBridge_deriveAddress(
    mut env: JNIEnv,
    _class: JClass,
    seed: JByteArray,
    path: JString,
) -> jstring {
    let Ok(seed_bytes) = env.convert_byte_array(seed) else {
        return std::ptr::null_mut();
    };
    if seed_bytes.len() < 48 {
        return std::ptr::null_mut();
    }
    let Ok(path_jstring) = env.get_string(&path) else {
        return std::ptr::null_mut();
    };
    let path_str: String = path_jstring.into();

    // Simplified: Derive a public key from the seed and path.
    // In a real implementation, use the HD derivation logic from `src/hd.rs`.
    let mut seed_array = [0u8; 48];
    seed_array.copy_from_slice(&seed_bytes[..48]);
    let keys = generate_master_keys(&seed_array, &mut rand::thread_rng());
    let Ok(derived) = keys
        .classical_master
        .derive_path(&path_str, &mut rand::thread_rng())
    else {
        return std::ptr::null_mut();
    };

    let address = derived.to_base58check([0x00, 0x00, 0x00, 0x00]); // Placeholder
    match env.new_string(address) {
        Ok(output) => output.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

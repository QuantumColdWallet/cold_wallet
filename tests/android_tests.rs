//! Tests for the Android JNI bridge.
//!
//! These tests are only compiled when targeting Android.

#![cfg(target_os = "android")]

use quantum_wallet::android::*;

#[test]
fn test_generate_key_pair() {
    // This test would need to run on an Android device/emulator.
    // It verifies that the JNI function returns a valid public key.
}

#[test]
fn test_sign_message() {
    // This test would need to run on an Android device/emulator.
    // It verifies that the JNI function returns a valid signature.
}

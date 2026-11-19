//! TockOS platform support for the Quantum Cold Wallet.
//!
//! This module is only compiled when the `tock` feature is enabled
//! in Cargo.toml. It provides wrappers around Tock system calls for
//! console output, timers, and entropy generation on TockOS hardware.
//!
//! Note: this is a stub module for host builds. TockOS is a bare-metal
//! RTOS for embedded ARM; to build for real TockOS hardware, cross-
//! compile with a proper Tock toolchain and ensure the `libtock` target
//! dependency is available.

/// Abstraction over Tock OS services.
#[cfg(feature = "tock")]
pub struct TockPlatform;

#[cfg(feature = "tock")]
impl TockPlatform {
    /// Creates a new Tock platform instance.
    pub fn new() -> Self {
        TockPlatform
    }

    /// Writes a message to the Tock console.
    /// Tock-specific (libtock-rs API): uncomment and adapt.
    pub fn console_write(&self, _msg: &str) {
        // In real TockOS: libtock::syscalls::command(1, 1, msg.len(), 0);
    }

    /// Delays for the given number of milliseconds.
    /// Tock-specific (libtock-rs API): uncomment and adapt.
    pub fn delay_ms(&self, _ms: u32) {
        // In real TockOS: libtock::syscalls::command(3, 0, ms as usize, 0);
    }

    /// Fills a buffer with random bytes from Tock's RNG.
    /// Returns Err on host builds — TockOS requires the libtock target
    /// dependency to implement entropy generation.
    #[cfg(feature = "tock")]
    pub fn entropy(&self, _buffer: &mut [u8]) -> Result<(), &'static str> {
        // On host: OS RNG via getrandom. TockOS: libtock::syscalls::command(5, 0, ...).
        Err("tock feature requires libtock target dependency")
    }

    /// Prints a welcome banner.
    pub fn init_wallet(&self) {
        self.console_write("TetraQ Cold Wallet - Tock OS\n");
    }
}

#[cfg(feature = "tock")]
impl Default for TockPlatform {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "tock")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tock_platform_creation() {
        let tp = TockPlatform::new();
        tp.init_wallet();
    }
}

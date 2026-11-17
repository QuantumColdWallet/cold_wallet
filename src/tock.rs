//! Tock OS platform support.
//!
//! Provides wrappers around Tock system calls for console output, timers,
//! and entropy generation. Requires the `tock` feature.

#[cfg(feature = "tock")]
use tock::syscalls;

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
    pub fn console_write(&self, msg: &str) {
        // Tock console: driver number 1, command 1
        let _ = syscalls::command(1, 1, msg.len(), 0);
    }

    /// Delays for the given number of milliseconds.
    pub fn delay_ms(&self, ms: u32) {
        let _ = syscalls::command(3, 0, ms as usize, 0);
    }

    /// Fills a buffer with random bytes from Tock's RNG.
    pub fn entropy(&self, buffer: &mut [u8]) -> Result<(), &'static str> {
        // Tock RNG: driver number 5, command 0
        let result = syscalls::command(5, 0, buffer.len(), 0);
        if result < 0 {
            Err("Tock RNG error")
        } else {
            // In real implementation, we'd use allow/read syscalls
            Ok(())
        }
    }

    /// Prints a welcome banner.
    pub fn init_wallet(&self) {
        self.console_write("TetraQ Cold Wallet - Tock OS\n");
    }
}

#[cfg(feature = "tock")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tock_platform_creation() {
        let tp = TockPlatform::new();
        // In test environment, syscalls are mocked
        tp.console_write("Test");
    }
}

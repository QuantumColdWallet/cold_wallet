//! Entropy source based on probabilistic bits (p-bits).
//!
//! Based on the 2026 research on Ti/SiOx/Ti threshold switching devices
//! that provide controllable stochastic entropy via self-oscillation.
//! The sigmoidal dependence of output probability on input amplitude
//! enables experimentally tunable randomness.

use zeroize::Zeroize;

/// Trait for a physical entropy source.
pub trait EntropySource {
    /// Fills the buffer with true random bytes.
    fn fill_bytes(&mut self, buffer: &mut [u8]) -> Result<(), EntropyError>;
    /// Returns the estimated entropy rate in bits per second.
    fn entropy_rate(&self) -> f64;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntropyError {
    HardwareError,
    NotInitialized,
    InsufficientEntropy,
}

/// Simulated p-bit entropy source for development.
///
/// In production, this would communicate with a Ti/SiOx/Ti cross-point
/// array via I2C/SPI to read the stochastic oscillation outputs.
pub struct PBitEntropySource {
    counter: u64,
    initialized: bool,
}

impl PBitEntropySource {
    pub fn new() -> Self {
        PBitEntropySource {
            counter: 0,
            initialized: false,
        }
    }

    /// Initializes the p-bit hardware (or simulation).
    pub fn init(&mut self) -> Result<(), EntropyError> {
        self.initialized = true;
        Ok(())
    }
}

impl EntropySource for PBitEntropySource {
    fn fill_bytes(&mut self, buffer: &mut [u8]) -> Result<(), EntropyError> {
        if !self.initialized {
            return Err(EntropyError::NotInitialized);
        }
        for (i, byte) in buffer.iter_mut().enumerate() {
            self.counter = self.counter.wrapping_add(1);
            // Simulación: mezcla del contador con una constante de dispersión
            let mixed = self.counter
                .wrapping_mul(0x9E3779B97F4A7C15)
                .wrapping_add(i as u64);
            *byte = (mixed >> 32) as u8;
        }
        Ok(())
    }

    fn entropy_rate(&self) -> f64 {
        1_000_000.0 // 1 Mbps simulado (p-bits reales: ~10 Mbps)
    }
}

impl Drop for PBitEntropySource {
    fn drop(&mut self) {
        self.counter.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pbit_entropy() {
        let mut source = PBitEntropySource::new();
        source.init().unwrap();
        let mut buf1 = [0u8; 32];
        let mut buf2 = [0u8; 32];
        source.fill_bytes(&mut buf1).unwrap();
        source.fill_bytes(&mut buf2).unwrap();
        assert_ne!(buf1, buf2);
    }

    #[test]
    fn test_pbit_not_initialized() {
        let mut source = PBitEntropySource::new();
        let mut buf = [0u8; 32];
        assert!(source.fill_bytes(&mut buf).is_err());
    }
}

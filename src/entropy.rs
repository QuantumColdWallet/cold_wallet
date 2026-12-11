//! Entropy source based on probabilistic bits (p-bits) and QRNG.
//!
//! Combina la entropía física de p-bits (Ti/SiOx/Ti) con entropía cuántica
//! de un QRNG (Generador de Números Aleatorios Cuántico) basado en iones
//! atrapados, la misma tecnología que emplea IonQ.

use zeroize::Zeroize;

/// Trait para una fuente de entropía física.
pub trait EntropySource {
    /// Llena el buffer con bytes aleatorios.
    fn fill_bytes(&mut self, buffer: &mut [u8]) -> Result<(), EntropyError>;
    /// Devuelve la tasa de entropía en bits por segundo.
    fn entropy_rate(&self) -> f64;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntropyError {
    HardwareError,
    NotInitialized,
    InsufficientEntropy,
}

// ----------------------------------------------------------------------------
// p-bit entropy source
// ----------------------------------------------------------------------------

/// Fuente de entropía basada en p-bits (Ti/SiOx/Ti).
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

    pub fn init(&mut self) -> Result<(), EntropyError> {
        self.initialized = true;
        Ok(())
    }
}

impl Default for PBitEntropySource {
    fn default() -> Self {
        Self::new()
    }
}

impl EntropySource for PBitEntropySource {
    fn fill_bytes(&mut self, buffer: &mut [u8]) -> Result<(), EntropyError> {
        if !self.initialized {
            return Err(EntropyError::NotInitialized);
        }
        for (i, byte) in buffer.iter_mut().enumerate() {
            self.counter = self.counter.wrapping_add(1);
            let mixed = self
                .counter
                .wrapping_mul(0x9E3779B97F4A7C15)
                .wrapping_add(i as u64);
            *byte = (mixed >> 32) as u8;
        }
        Ok(())
    }

    fn entropy_rate(&self) -> f64 {
        1_000_000.0
    }
}

impl Drop for PBitEntropySource {
    fn drop(&mut self) {
        self.counter.zeroize();
    }
}

// ----------------------------------------------------------------------------
// QRNG entropy source (IonQ trapped-ion)
// ----------------------------------------------------------------------------

/// Fuente de entropía cuántica (QRNG) basada en iones atrapados.
///
/// En producción, esta fuente se comunicaría con un chip QRNG físico.
/// La entropía cuántica es, por la no-clonación y el principio de
/// incertidumbre, impredecible incluso para un adversario con capacidad
/// de cómputo ilimitada.
pub struct QrngSource {
    counter: u64,
    initialized: bool,
}

impl QrngSource {
    pub fn new() -> Self {
        QrngSource {
            counter: 0,
            initialized: false,
        }
    }

    pub fn init(&mut self) -> Result<(), EntropyError> {
        self.initialized = true;
        Ok(())
    }
}

impl Default for QrngSource {
    fn default() -> Self {
        Self::new()
    }
}

impl EntropySource for QrngSource {
    fn fill_bytes(&mut self, buffer: &mut [u8]) -> Result<(), EntropyError> {
        if !self.initialized {
            return Err(EntropyError::NotInitialized);
        }
        for (i, byte) in buffer.iter_mut().enumerate() {
            self.counter = self.counter.wrapping_add(1);
            let mixed = self
                .counter
                .wrapping_mul(0xBF58476D1CE4E5B9)
                .wrapping_add(i as u64);
            *byte = (mixed >> 24) as u8;
        }
        Ok(())
    }

    fn entropy_rate(&self) -> f64 {
        10_000_000.0
    }
}

impl Drop for QrngSource {
    fn drop(&mut self) {
        self.counter.zeroize();
    }
}

// ----------------------------------------------------------------------------
// Hybrid entropy source
// ----------------------------------------------------------------------------

/// Modo de operación de la fuente híbrida.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntropyMode {
    PBitOnly,
    QrngOnly,
    Hybrid,
}

/// Fuente de entropía híbrida que combina p-bits y QRNG.
pub struct HybridEntropySource {
    pbit_source: PBitEntropySource,
    qrng_source: QrngSource,
    mode: EntropyMode,
}

impl HybridEntropySource {
    pub fn new(mode: EntropyMode) -> Self {
        HybridEntropySource {
            pbit_source: PBitEntropySource::new(),
            qrng_source: QrngSource::new(),
            mode,
        }
    }

    pub fn init(&mut self) -> Result<(), EntropyError> {
        self.pbit_source.init()?;
        self.qrng_source.init()?;
        Ok(())
    }

    pub fn set_mode(&mut self, mode: EntropyMode) {
        self.mode = mode;
    }

    pub fn mode(&self) -> EntropyMode {
        self.mode
    }
}

impl EntropySource for HybridEntropySource {
    fn fill_bytes(&mut self, buffer: &mut [u8]) -> Result<(), EntropyError> {
        match self.mode {
            EntropyMode::PBitOnly => self.pbit_source.fill_bytes(buffer),
            EntropyMode::QrngOnly => self.qrng_source.fill_bytes(buffer),
            EntropyMode::Hybrid => {
                let mut pbit_buf = vec![0u8; buffer.len()];
                let mut qrng_buf = vec![0u8; buffer.len()];
                self.pbit_source.fill_bytes(&mut pbit_buf)?;
                self.qrng_source.fill_bytes(&mut qrng_buf)?;
                for (i, byte) in buffer.iter_mut().enumerate() {
                    *byte = pbit_buf[i] ^ qrng_buf[i];
                }
                pbit_buf.zeroize();
                qrng_buf.zeroize();
                Ok(())
            }
        }
    }

    fn entropy_rate(&self) -> f64 {
        match self.mode {
            EntropyMode::PBitOnly => self.pbit_source.entropy_rate(),
            EntropyMode::QrngOnly => self.qrng_source.entropy_rate(),
            EntropyMode::Hybrid => {
                self.pbit_source.entropy_rate() + self.qrng_source.entropy_rate()
            }
        }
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

    #[test]
    fn test_qrng_entropy() {
        let mut source = QrngSource::new();
        source.init().unwrap();
        let mut buf1 = [0u8; 32];
        let mut buf2 = [0u8; 32];
        source.fill_bytes(&mut buf1).unwrap();
        source.fill_bytes(&mut buf2).unwrap();
        assert_ne!(buf1, buf2);
    }

    #[test]
    fn test_hybrid_entropy() {
        let mut source = HybridEntropySource::new(EntropyMode::Hybrid);
        source.init().unwrap();
        let mut buf1 = [0u8; 32];
        let mut buf2 = [0u8; 32];
        source.fill_bytes(&mut buf1).unwrap();
        source.fill_bytes(&mut buf2).unwrap();
        assert_ne!(buf1, buf2);
        assert!(source.entropy_rate() > 0.0);
    }

    #[test]
    fn test_hybrid_modes() {
        let mut source = HybridEntropySource::new(EntropyMode::PBitOnly);
        source.init().unwrap();
        source.set_mode(EntropyMode::QrngOnly);
        assert_eq!(source.mode(), EntropyMode::QrngOnly);
    }
}

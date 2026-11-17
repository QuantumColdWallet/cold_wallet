//! Quantum Key Distribution layer using IonQ's Clavis XG technology.
//!
//! Clavis XG Multiplex permite que el tráfico cuántico y clásico coexistan
//! en la misma fibra metropolitana, proporcionando claves derivadas de
//! principios físicos para una seguridad de nivel de información.

use zeroize::Zeroize;

/// Sesión QKD con clave derivada del hardware Clavis XG.
#[derive(Clone)]
pub struct QkdSession {
    key: [u8; 32],
    pub session_id: u64,
    active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QkdError {
    HardwareUnavailable,
    SessionExpired,
    KeyExchangeFailed,
    AuthenticationFailed,
}

impl QkdSession {
    /// Crea una sesión a partir de una clave ya derivada.
    pub fn from_key(key: [u8; 32]) -> Self {
        QkdSession {
            key,
            session_id: 1,
            active: true,
        }
    }

    /// Establece una nueva sesión QKD (simulada en desarrollo).
    pub fn establish() -> Result<Self, QkdError> {
        let mut key = [0u8; 32];
        #[cfg(feature = "std")]
        {
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut key);
        }
        Ok(QkdSession {
            key,
            session_id: 1,
            active: true,
        })
    }

    /// Devuelve la clave de sesión.
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// Cifra datos usando la clave QKD (XOR stream cipher).
    pub fn encrypt(&self, data: &[u8]) -> Vec<u8> {
        data.iter()
            .zip(self.key.iter().cycle())
            .map(|(d, k)| d ^ k)
            .collect()
    }

    /// Descifra datos usando la clave QKD (simétrico).
    pub fn decrypt(&self, data: &[u8]) -> Vec<u8> {
        self.encrypt(data)
    }

    /// Termina la sesión.
    pub fn close(&mut self) {
        self.active = false;
        self.key.zeroize();
    }

    /// Devuelve si la sesión está activa.
    pub fn is_active(&self) -> bool {
        self.active
    }
}

// ----------------------------------------------------------------------------
// QKD Driver trait and Clavis XG implementation
// ----------------------------------------------------------------------------

/// Trait que abstrae cualquier hardware QKD.
pub trait QkdDriver {
    /// Establece una nueva sesión QKD con el hardware.
    fn establish_session(&mut self) -> Result<QkdSession, QkdError>;
    /// Cierra una sesión QKD.
    fn close_session(&mut self, session: &mut QkdSession);
}

/// Driver simulado para el hardware Clavis XG Multiplex de IonQ / ID Quantique.
///
/// En producción, este driver se comunicaría por I2C/SPI/USB con el módulo
/// Clavis XG real para obtener claves derivadas del canal cuántico.
pub struct ClavisXgDriver {
    connected: bool,
    last_session_id: u64,
}

impl ClavisXgDriver {
    /// Crea un nuevo driver (desconectado por defecto).
    pub fn new() -> Self {
        ClavisXgDriver {
            connected: false,
            last_session_id: 0,
        }
    }

    /// Simula la conexión con el hardware.
    pub fn connect(&mut self) -> Result<(), QkdError> {
        self.connected = true;
        Ok(())
    }

    /// Simula la desconexión.
    pub fn disconnect(&mut self) {
        self.connected = false;
    }
}

impl Default for ClavisXgDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl QkdDriver for ClavisXgDriver {
    fn establish_session(&mut self) -> Result<QkdSession, QkdError> {
        if !self.connected {
            return Err(QkdError::HardwareUnavailable);
        }
        let mut key = [0u8; 32];
        #[cfg(feature = "std")]
        {
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut key);
        }
        self.last_session_id += 1;
        Ok(QkdSession {
            key,
            session_id: self.last_session_id,
            active: true,
        })
    }

    fn close_session(&mut self, session: &mut QkdSession) {
        session.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_qkd_session_roundtrip() {
        let session = QkdSession::establish().unwrap();
        let data = b"TetraQ cold wallet transaction";
        let encrypted = session.encrypt(data);
        let decrypted = session.decrypt(&encrypted);
        assert_eq!(&decrypted[..], &data[..]);
    }

    #[test]
    fn test_qkd_close() {
        let mut session = QkdSession::establish().unwrap();
        session.close();
        assert_eq!(session.key(), &[0u8; 32]);
        assert!(!session.is_active());
    }

    #[test]
    fn test_clavis_xg_driver_requires_connection() {
        let mut driver = ClavisXgDriver::new();
        assert!(driver.establish_session().is_err());
        driver.connect().unwrap();
        assert!(driver.establish_session().is_ok());
    }

    #[test]
    fn test_clavis_xg_session_ids() {
        let mut driver = ClavisXgDriver::new();
        driver.connect().unwrap();
        let s1 = driver.establish_session().unwrap();
        let s2 = driver.establish_session().unwrap();
        assert_ne!(s1.session_id, s2.session_id);
    }
}

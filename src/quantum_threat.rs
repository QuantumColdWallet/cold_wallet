//! Evaluación de amenaza cuántica basada en los avances públicos de IonQ (2026).
//!
//! IonQ publicó en septiembre de 2026 el blueprint completo que demuestra
//! que un ordenador de ~19,400 qubits físicos podría romper secp256k1
//! (Bitcoin) en ~25.7 días usando 1,457 qubits lógicos y ~39M compuertas Toffoli.
//!
//! Este módulo traduce esos parámetros en niveles de amenaza accionables
//! para TetraQ.

/// Nivel de amenaza cuántica basado en el número de qubits físicos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuantumThreatLevel {
    /// Amenaza baja: >10 años para romper ECC.
    Low,
    /// Amenaza media: 5-10 años.
    Medium,
    /// Amenaza alta: 2-5 años (sistemas de ~5,000 qubits).
    High,
    /// Amenaza crítica: <2 años (sistemas de ~20,000 qubits, umbral IonQ).
    Critical,
}

/// Estima el nivel de amenaza basado en el número de qubits físicos.
pub fn estimate_threat(physical_qubits: u64) -> QuantumThreatLevel {
    match physical_qubits {
        0..=1_000 => QuantumThreatLevel::Low,
        1_001..=5_000 => QuantumThreatLevel::Medium,
        5_001..=19_999 => QuantumThreatLevel::High,
        _ => QuantumThreatLevel::Critical,
    }
}

/// Recomendación de acción según el nivel de amenaza.
pub fn recommended_action(level: QuantumThreatLevel) -> &'static str {
    match level {
        QuantumThreatLevel::Low => "Continuar con PQC híbrido (ML-DSA-87 + ECDSA).",
        QuantumThreatLevel::Medium => "Migrar a ML-DSA-87 en un plazo de 2 años.",
        QuantumThreatLevel::High => "Migrar a ML-DSA-87 inmediatamente + QKD.",
        QuantumThreatLevel::Critical => {
            "Migración urgente + QKD + p-bits como raíz de entropía."
        }
    }
}

/// Devuelve los parámetros del blueprint de IonQ (septiembre 2026).
///
/// Formato: (qubits_físicos, días_por_intento, qubits_lógicos, puertas_toffoli)
pub fn ionq_threat_parameters() -> (u64, f64, u64, u64) {
    (19_397, 25.7, 1_457, 39_000_000)
}

/// Devuelve `true` si un sistema con `physical_qubits` ya puede romper secp256k1.
pub fn can_break_secp256k1(physical_qubits: u64) -> bool {
    physical_qubits >= 19_397
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_threat_levels() {
        assert_eq!(estimate_threat(500), QuantumThreatLevel::Low);
        assert_eq!(estimate_threat(2_000), QuantumThreatLevel::Medium);
        assert_eq!(estimate_threat(10_000), QuantumThreatLevel::High);
        assert_eq!(estimate_threat(25_000), QuantumThreatLevel::Critical);
    }

    #[test]
    fn test_ionq_parameters() {
        let (qubits, days, logical, toffoli) = ionq_threat_parameters();
        assert_eq!(qubits, 19_397);
        assert!((days - 25.7).abs() < 0.01);
        assert_eq!(logical, 1_457);
        assert_eq!(toffoli, 39_000_000);
    }

    #[test]
    fn test_can_break_secp256k1() {
        assert!(!can_break_secp256k1(10_000));
        assert!(can_break_secp256k1(19_397));
        assert!(can_break_secp256k1(50_000));
    }

    #[test]
    fn test_recommended_action_critical() {
        let msg = recommended_action(QuantumThreatLevel::Critical);
        assert!(msg.contains("QKD"));
        assert!(msg.contains("p-bits"));
    }
}

//! Tipos de error semanticos de pqc-vault-tfm.
//!
//! El consumidor de la libreria puede distinguir con precision la naturaleza de
//! cada fallo: canal QKD comprometido, error de cifrado/descifrado, o error de
//! firma/verificacion. Esta granularidad evita errores genericos opacos
//! (requisito de diseno del Capitulo 3 del TFM).

use core::fmt;

/// Error unificado de la libreria.
#[derive(Debug, Clone, PartialEq)]
pub enum PqcError {
    /// El protocolo BB84 detecto espionaje: el QBER observado supero el umbral
    /// de seguridad. El protocolo se aborta (RF6).
    QkdCompromised { qber: f64, threshold: f64 },
    /// No quedan suficientes bits tras el sifting/estimacion para destilar clave.
    QkdInsufficientBits { available: usize, needed: usize },
    /// Fallo durante el cifrado AES-256-GCM.
    Encryption(String),
    /// Fallo durante el descifrado o la verificacion de integridad (tag invalido).
    Decryption(String),
    /// Fallo durante la generacion de la firma ML-DSA.
    Signing(String),
    /// Fallo durante la verificacion de la firma ML-DSA.
    Verification(String),
    /// Material de clave con tamano o formato invalido.
    InvalidKey(String),
    /// Fallo de serializacion/deserializacion (JSON / base64).
    Serialization(String),
}

impl fmt::Display for PqcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PqcError::QkdCompromised { qber, threshold } => write!(
                f,
                "canal QKD comprometido: QBER={:.4} supera el umbral {:.4}",
                qber, threshold
            ),
            PqcError::QkdInsufficientBits { available, needed } => write!(
                f,
                "bits insuficientes tras BB84: disponibles={}, necesarios={}",
                available, needed
            ),
            PqcError::Encryption(m) => write!(f, "error de cifrado: {m}"),
            PqcError::Decryption(m) => write!(f, "error de descifrado: {m}"),
            PqcError::Signing(m) => write!(f, "error de firma: {m}"),
            PqcError::Verification(m) => write!(f, "error de verificacion: {m}"),
            PqcError::InvalidKey(m) => write!(f, "clave invalida: {m}"),
            PqcError::Serialization(m) => write!(f, "error de serializacion: {m}"),
        }
    }
}

impl std::error::Error for PqcError {}

/// Alias de resultado de la libreria.
pub type Result<T> = core::result::Result<T, PqcError>;

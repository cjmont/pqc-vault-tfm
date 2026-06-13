//! # pqc-vault-tfm
//!
//! Libreria de cifrado hibrido post-cuantico y firma digital que integra:
//!
//! - **BB84** (distribucion cuantica de claves, simulada en Rust puro),
//! - **ML-KEM-768** (FIPS 203) para encapsulamiento de claves,
//! - **ML-DSA-65** (FIPS 204) para firma digital,
//! - **AES-256-GCM** para cifrado simetrico autenticado.
//!
//! Desarrollada como Trabajo Fin de Master (Master Universitario en Computacion
//! Cuantica, UNIR) por Carlos Julio Montano Rivera.
//!
//! ## Dos rutas de cifrado
//!
//! - [`pke`] — **cifrado de clave publica orientado a produccion** (HPKE/ECIES
//!   post-cuantico): cifra hacia la clave publica del destinatario, con claves
//!   persistibles y sin secretos en el blob. Recomendado para despliegues
//!   software que protejan datos reales.
//! - [`vault`] — **implementacion de referencia** del pipeline QKD + PQC del TFM:
//!   simulacion fiel de BB84 (deteccion de espionaje por QBER) combinada con
//!   ML-KEM-768 + AES-256-GCM, preparada para incorporar hardware QKD real. Su
//!   etapa BB84 es simulada en software; para datos reales en software, usa
//!   [`pke`].
//!
//! Todas las APIs aceptan `&str`, `String`, `&[u8]` o `Vec<u8>` como mensaje.
//! Las identidades (semillas) son portables entre esta libreria y el paquete
//! npm `pqc-vault-tfm`: la misma semilla reconstruye el mismo par de claves en
//! ambos lenguajes (FIPS 203/204 deterministas).
//!
//! ## Cifrado de clave publica (pke, produccion)
//!
//! ```
//! use pqc_vault_tfm::pke::{KeyPair, seal_b64};
//!
//! let bob = KeyPair::generate();
//! let bob_pk = bob.public_key_b64();          // Bob publica su clave publica
//!
//! let sealed = seal_b64(&bob_pk, "datos").unwrap();
//! assert_eq!(bob.open_string(&sealed).unwrap(), "datos");
//! ```
//!
//! ## Cifrado hibrido con QKD (vault, demostrador)
//!
//! ```
//! use pqc_vault_tfm::Vault;
//!
//! let vault = Vault::new();
//! let enc = vault.encrypt("transaccion confidencial").unwrap();
//! assert_eq!(vault.decrypt_string(&enc).unwrap(), "transaccion confidencial");
//! ```
//!
//! ## Firma digital (Signer)
//!
//! ```
//! use pqc_vault_tfm::Signer;
//!
//! let signer = Signer::new();
//! let signed = signer.sign_raw("bloque #42");
//! // Cualquier nodo verifica conociendo solo la clave publica:
//! let ok = Signer::verify_signed("bloque #42", &signed).unwrap();
//! assert!(ok);
//! ```

// RNF2 del TFM: seguridad de memoria sin bloques unsafe, aplicada por el compilador.
#![forbid(unsafe_code)]

pub mod error;
pub mod pke;
pub mod qkd;
pub mod signer;
pub mod vault;

// Re-exports de la API publica.
pub use error::{PqcError, Result};
pub use pke::{decode_pk, seal, seal_b64, seal_with_aad, KeyPair, Sealed};
pub use qkd::{Bb84, Bb84Result, NoiseModel, DEFAULT_QUBITS, DEFAULT_THRESHOLD};
pub use signer::{Signed, Signer, SignerConfig};
pub use vault::{Encrypted, Vault, VaultConfig};

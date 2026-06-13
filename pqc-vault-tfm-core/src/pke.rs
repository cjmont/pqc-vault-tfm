//! Modulo `pke`: cifrado hibrido de clave publica **orientado a produccion**.
//!
//! A diferencia de [`crate::vault`] (demostrador academico acoplado a la
//! simulacion BB84), este modulo implementa cifrado de clave publica real al
//! estilo HPKE/ECIES post-cuantico:
//!
//! - El emisor cifra **hacia la clave publica del destinatario** (`seal`), sin
//!   necesitar ninguna clave secreta.
//! - El destinatario descifra con su clave privada (`KeyPair::open`).
//! - Las claves son **persistibles** (semilla de 64 bytes, FIPS 203), de modo
//!   que un destinatario de larga vida puede guardarlas y recuperarlas.
//! - El blob `Sealed` **no contiene** ninguna clave: su confidencialidad
//!   descansa exclusivamente en ML-KEM-768 + AES-256-GCM.
//!
//! Pipeline: `ML-KEM-768 (FIPS 203) -> SHA-256 KDF -> AES-256-GCM`.
//!
//! ```
//! use pqc_vault_tfm::pke::{KeyPair, seal_b64};
//!
//! // Bob genera y publica su clave publica.
//! let bob = KeyPair::generate();
//! let bob_pk = bob.public_key_b64();
//!
//! // Alice cifra hacia la clave publica de Bob (no necesita secretos).
//! let sealed = seal_b64(&bob_pk, "hola Bob").unwrap();
//!
//! // Solo Bob puede abrirlo.
//! assert_eq!(bob.open_string(&sealed).unwrap(), "hola Bob");
//! ```

use crate::error::{PqcError, Result};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const DOMAIN_TAG: &[u8] = b"pqc-vault-pke-v1";
const ALGORITHM: &str = "ML-KEM-768+AES-256-GCM";
const VERSION: &str = "1";
const SEED_LEN: usize = 64;
const PUBLIC_KEY_LEN: usize = 1184;

/// Par de claves ML-KEM-768 de larga vida, persistible mediante su semilla.
pub struct KeyPair {
    dk: DecapsulationKey<MlKem768>,
    seed: [u8; SEED_LEN],
}

/// Formato JSON persistente del par de claves. **`secret_seed` es material
/// sensible**: protegelo igual que cualquier clave privada.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyPairJson {
    /// Semilla secreta de 64 bytes (FIPS 203), base64. SECRETO.
    pub secret_seed: String,
    /// Clave publica de 1.184 bytes, base64 (derivable de la semilla).
    pub public_key: String,
    pub algorithm: String,
    pub version: String,
}

impl KeyPair {
    /// Genera un par de claves nuevo a partir de una semilla aleatoria segura.
    pub fn generate() -> Self {
        let mut seed = [0u8; SEED_LEN];
        getrandom::fill(&mut seed).expect("CSPRNG del sistema operativo no disponible");
        Self::from_secret_seed(&seed)
    }

    /// Reconstruye un par de claves a partir de su semilla de 64 bytes.
    pub fn from_secret_seed(seed: &[u8; SEED_LEN]) -> Self {
        let dk = DecapsulationKey::<MlKem768>::from_seed(Array(*seed));
        Self { dk, seed: *seed }
    }

    /// Semilla secreta (64 bytes) para persistencia. Tratar como clave privada.
    pub fn secret_seed(&self) -> [u8; SEED_LEN] {
        self.seed
    }

    /// Clave publica (1.184 bytes) para distribuir a los emisores.
    pub fn public_key(&self) -> Vec<u8> {
        self.dk.encapsulation_key().to_bytes().as_slice().to_vec()
    }

    /// Clave publica en base64.
    pub fn public_key_b64(&self) -> String {
        B64.encode(self.public_key())
    }

    /// Serializa el par de claves a JSON (incluye la semilla secreta).
    pub fn to_json(&self) -> Result<String> {
        let j = KeyPairJson {
            secret_seed: B64.encode(self.seed),
            public_key: self.public_key_b64(),
            algorithm: ALGORITHM.to_string(),
            version: VERSION.to_string(),
        };
        serde_json::to_string(&j).map_err(|e| PqcError::Serialization(e.to_string()))
    }

    /// Carga un par de claves desde su JSON.
    pub fn from_json(s: &str) -> Result<Self> {
        let j: KeyPairJson =
            serde_json::from_str(s).map_err(|e| PqcError::Serialization(e.to_string()))?;
        let seed_bytes = B64
            .decode(&j.secret_seed)
            .map_err(|e| PqcError::Serialization(e.to_string()))?;
        let seed: [u8; SEED_LEN] = seed_bytes
            .try_into()
            .map_err(|_| PqcError::InvalidKey("semilla con tamano invalido".into()))?;
        Ok(Self::from_secret_seed(&seed))
    }

    /// Descifra un `Sealed` dirigido a esta clave.
    pub fn open(&self, sealed: &Sealed) -> Result<Vec<u8>> {
        self.open_with_aad(sealed, &[])
    }

    /// Descifra y devuelve el resultado como `String` UTF-8 (atajo para el caso
    /// comun de cifrar texto).
    pub fn open_string(&self, sealed: &Sealed) -> Result<String> {
        String::from_utf8(self.open(sealed)?)
            .map_err(|e| PqcError::Decryption(format!("el plaintext no es UTF-8 valido: {e}")))
    }

    /// Descifra con datos asociados autenticados (deben coincidir con los del
    /// cifrado).
    pub fn open_with_aad(&self, sealed: &Sealed, aad: &[u8]) -> Result<Vec<u8>> {
        let kem_ct_bytes = B64
            .decode(&sealed.kem_ciphertext)
            .map_err(|e| PqcError::Serialization(e.to_string()))?;
        let nonce_bytes = B64
            .decode(&sealed.nonce)
            .map_err(|e| PqcError::Serialization(e.to_string()))?;
        let ciphertext = B64
            .decode(&sealed.ciphertext)
            .map_err(|e| PqcError::Serialization(e.to_string()))?;

        let kem_ct: Ciphertext<MlKem768> = Array::try_from(kem_ct_bytes.as_slice())
            .map_err(|_| PqcError::InvalidKey("kem_ciphertext con tamano invalido".into()))?;
        let kem_ss = self.dk.decapsulate(&kem_ct);

        let key = derive_key(kem_ss.as_slice());
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload { msg: &ciphertext, aad },
            )
            .map_err(|e| PqcError::Decryption(e.to_string()))
    }
}

/// Blob cifrado de clave publica. **No contiene ninguna clave**: solo el texto
/// cifrado de ML-KEM, el nonce y el texto cifrado de AES-GCM. Serializable a JSON.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sealed {
    /// Texto cifrado de encapsulamiento ML-KEM-768 (1.088 bytes), base64.
    pub kem_ciphertext: String,
    /// Nonce de 12 bytes de AES-256-GCM, base64.
    pub nonce: String,
    /// Texto cifrado AES-256-GCM (incluye tag de 128 bits), base64.
    pub ciphertext: String,
    pub algorithm: String,
    pub version: String,
}

impl Sealed {
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|e| PqcError::Serialization(e.to_string()))
    }
    pub fn from_json(s: &str) -> Result<Self> {
        serde_json::from_str(s).map_err(|e| PqcError::Serialization(e.to_string()))
    }
}

/// Decodifica una clave publica en base64 a bytes, validando su tamano.
pub fn decode_pk(public_key_b64: &str) -> Result<Vec<u8>> {
    let pk = B64
        .decode(public_key_b64)
        .map_err(|e| PqcError::Serialization(e.to_string()))?;
    if pk.len() != PUBLIC_KEY_LEN {
        return Err(PqcError::InvalidKey(format!(
            "clave publica debe tener {PUBLIC_KEY_LEN} bytes, tiene {}",
            pk.len()
        )));
    }
    Ok(pk)
}

/// Cifra `plaintext` (acepta `&str`, `String`, `&[u8]` o `Vec<u8>`) hacia la
/// clave publica del destinatario. El emisor no necesita ninguna clave secreta.
pub fn seal(recipient_public_key: &[u8], plaintext: impl AsRef<[u8]>) -> Result<Sealed> {
    seal_with_aad(recipient_public_key, plaintext, &[])
}

/// Igual que [`seal`] pero recibiendo la clave publica directamente en base64
/// (el formato en que [`KeyPair::public_key_b64`] la publica), evitando el paso
/// intermedio por [`decode_pk`].
pub fn seal_b64(recipient_public_key_b64: &str, plaintext: impl AsRef<[u8]>) -> Result<Sealed> {
    seal(&decode_pk(recipient_public_key_b64)?, plaintext)
}

/// Igual que [`seal`] con datos asociados autenticados (AAD). El AAD se
/// autentica pero no se cifra; debe aportarse identico en `open_with_aad`.
pub fn seal_with_aad(
    recipient_public_key: &[u8],
    plaintext: impl AsRef<[u8]>,
    aad: &[u8],
) -> Result<Sealed> {
    let arr = Array::try_from(recipient_public_key)
        .map_err(|_| PqcError::InvalidKey("clave publica con tamano invalido".into()))?;
    let ek = EncapsulationKey::<MlKem768>::new(&arr)
        .map_err(|_| PqcError::InvalidKey("clave publica ML-KEM invalida".into()))?;

    let (kem_ct, kem_ss) = ek.encapsulate();
    let key = derive_key(kem_ss.as_slice());

    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes).map_err(|e| PqcError::Encryption(format!("RNG nonce: {e}")))?;

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload { msg: plaintext.as_ref(), aad },
        )
        .map_err(|e| PqcError::Encryption(e.to_string()))?;

    Ok(Sealed {
        kem_ciphertext: B64.encode(kem_ct.as_slice()),
        nonce: B64.encode(nonce_bytes),
        ciphertext: B64.encode(ciphertext),
        algorithm: ALGORITHM.to_string(),
        version: VERSION.to_string(),
    })
}

/// Deriva la clave AES-256 = SHA-256(kem_shared_secret || DOMAIN_TAG).
fn derive_key(kem_ss: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(kem_ss);
    hasher.update(DOMAIN_TAG);
    let out = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    key
}

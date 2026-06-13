//! Modulo `vault`: cifrado hibrido de tres capas (implementacion de referencia
//! del pipeline QKD + PQC del TFM).
//!
//! Orquesta el pipeline `BB84 -> ML-KEM-768 -> AES-256-GCM` en una operacion
//! atomica. La clave AES-256 se deriva combinando la clave QKD y el secreto
//! compartido de ML-KEM (combinacion robusta de claves), de modo que el
//! compromiso de una sola fuente es insuficiente para reconstruirla.
//!
//! El par de claves ML-KEM del Vault es persistible mediante su semilla de
//! 64 bytes ([`Vault::secret_seed`] / [`Vault::from_secret_seed`]), de modo que
//! los datos cifrados siguen siendo recuperables tras reiniciar la aplicacion.

use crate::error::{PqcError, Result};
use crate::qkd::{Bb84, NoiseModel, DEFAULT_QUBITS, DEFAULT_THRESHOLD};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, DecapsulationKey, MlKem768};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Etiqueta de separacion de dominio para la derivacion de clave. Garantiza que
/// el material derivado en este contexto no pueda confundirse ni reutilizarse en
/// otro esquema o version del protocolo.
const DOMAIN_TAG: &[u8] = b"pqc-vault-hybrid-v1";
const ALGORITHM: &str = "BB84+ML-KEM-768+AES-256-GCM";
const VERSION: &str = "1";
const SEED_LEN: usize = 64;

/// Parametros de configuracion del cifrado hibrido.
#[derive(Clone, Copy, Debug)]
pub struct VaultConfig {
    /// Numero de qubits del protocolo BB84.
    pub num_qubits: usize,
    /// Modelo de ruido del canal cuantico.
    pub noise: NoiseModel,
    /// Umbral de QBER para abortar.
    pub threshold: f64,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            num_qubits: DEFAULT_QUBITS,
            noise: NoiseModel::perfect(),
            threshold: DEFAULT_THRESHOLD,
        }
    }
}

/// Resultado cifrado, serializable a JSON. Los campos binarios se codifican en
/// base64 para interoperabilidad (p. ej. con el paquete npm equivalente).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Encrypted {
    /// Texto cifrado por AES-256-GCM (incluye el tag de 128 bits), base64.
    pub ciphertext: String,
    /// Nonce de 12 bytes de AES-256-GCM, base64.
    pub nonce: String,
    /// Texto cifrado de encapsulamiento ML-KEM-768 (1.088 bytes), base64.
    pub kem_ciphertext: String,
    /// Clave QKD usada (se almacena porque la simulacion no es reproducible),
    /// base64.
    pub qkd_key: String,
    /// Identificador del conjunto de algoritmos empleados.
    pub algorithm: String,
    /// QBER observado en la ejecucion de BB84 asociada.
    pub qber: f64,
    /// Version del formato/pipeline.
    pub version: String,
}

impl Encrypted {
    /// Serializa a una cadena JSON.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|e| PqcError::Serialization(e.to_string()))
    }

    /// Deserializa desde una cadena JSON.
    pub fn from_json(s: &str) -> Result<Self> {
        serde_json::from_str(s).map_err(|e| PqcError::Serialization(e.to_string()))
    }
}

/// Motor de cifrado hibrido. Cada instancia mantiene su par de claves ML-KEM-768
/// derivado de una semilla de 64 bytes; `encrypt` encapsula hacia su clave
/// publica y `decrypt` desencapsula con su clave privada.
pub struct Vault {
    config: VaultConfig,
    dk: DecapsulationKey<MlKem768>,
    seed: [u8; SEED_LEN],
}

impl Vault {
    /// Crea un Vault con un par de claves ML-KEM-768 nuevo y configuracion por
    /// defecto (canal ideal).
    pub fn new() -> Self {
        Self::with_config(VaultConfig::default())
    }

    /// Crea un Vault con configuracion personalizada.
    pub fn with_config(config: VaultConfig) -> Self {
        let mut seed = [0u8; SEED_LEN];
        getrandom::fill(&mut seed).expect("CSPRNG del sistema operativo no disponible");
        Self::from_secret_seed_with_config(&seed, config)
    }

    /// Reconstruye un Vault a partir de su semilla secreta de 64 bytes,
    /// recuperando el mismo par de claves. Permite descifrar datos cifrados en
    /// sesiones anteriores.
    pub fn from_secret_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self::from_secret_seed_with_config(seed, VaultConfig::default())
    }

    /// Igual que [`Vault::from_secret_seed`] con configuracion personalizada.
    pub fn from_secret_seed_with_config(seed: &[u8; SEED_LEN], config: VaultConfig) -> Self {
        let dk = DecapsulationKey::<MlKem768>::from_seed(Array(*seed));
        Self { config, dk, seed: *seed }
    }

    /// Carga un Vault desde su semilla secreta en base64.
    pub fn from_secret_seed_b64(seed_b64: &str) -> Result<Self> {
        let bytes = B64
            .decode(seed_b64)
            .map_err(|e| PqcError::Serialization(e.to_string()))?;
        let seed: [u8; SEED_LEN] = bytes
            .try_into()
            .map_err(|_| PqcError::InvalidKey("semilla debe tener 64 bytes".into()))?;
        Ok(Self::from_secret_seed(&seed))
    }

    /// Semilla secreta de 64 bytes para persistencia. **Tratar como clave
    /// privada.**
    pub fn secret_seed(&self) -> [u8; SEED_LEN] {
        self.seed
    }

    /// Semilla secreta en base64.
    pub fn secret_seed_b64(&self) -> String {
        B64.encode(self.seed)
    }

    /// Devuelve la configuracion actual.
    pub fn config(&self) -> &VaultConfig {
        &self.config
    }

    /// Cifra `plaintext` (acepta `&str`, `String`, `&[u8]` o `Vec<u8>`)
    /// ejecutando el pipeline hibrido completo. Aborta si BB84 detecta espionaje.
    pub fn encrypt(&self, plaintext: impl AsRef<[u8]>) -> Result<Encrypted> {
        // --- Capa 1: BB84 ---------------------------------------------------
        let qkd = Bb84::new(self.config.num_qubits)
            .noise(self.config.noise)
            .threshold(self.config.threshold)
            .run()?; // propaga QkdCompromised

        // --- Capa 2: encapsulamiento ML-KEM-768 -----------------------------
        let (kem_ct, kem_ss) = self.dk.encapsulation_key().encapsulate();

        // --- Capa 3: derivacion de clave + AES-256-GCM ----------------------
        let aes_key = derive_key(&qkd.shared_key, kem_ss.as_slice());
        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|e| PqcError::Encryption(format!("RNG nonce: {e}")))?;

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&aes_key));
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
            .map_err(|e| PqcError::Encryption(e.to_string()))?;

        Ok(Encrypted {
            ciphertext: B64.encode(ciphertext),
            nonce: B64.encode(nonce_bytes),
            kem_ciphertext: B64.encode(kem_ct.as_slice()),
            qkd_key: B64.encode(&qkd.shared_key),
            algorithm: ALGORITHM.to_string(),
            qber: qkd.qber,
            version: VERSION.to_string(),
        })
    }

    /// Descifra un `Encrypted` invirtiendo el pipeline. Verifica el tag GCM.
    pub fn decrypt(&self, enc: &Encrypted) -> Result<Vec<u8>> {
        let qkd_key = B64
            .decode(&enc.qkd_key)
            .map_err(|e| PqcError::Serialization(e.to_string()))?;
        let nonce_bytes = B64
            .decode(&enc.nonce)
            .map_err(|e| PqcError::Serialization(e.to_string()))?;
        let kem_ct_bytes = B64
            .decode(&enc.kem_ciphertext)
            .map_err(|e| PqcError::Serialization(e.to_string()))?;
        let ciphertext = B64
            .decode(&enc.ciphertext)
            .map_err(|e| PqcError::Serialization(e.to_string()))?;

        // Desencapsular ML-KEM con la clave privada para recuperar el secreto.
        let kem_ct: Ciphertext<MlKem768> = Array::try_from(kem_ct_bytes.as_slice())
            .map_err(|_| PqcError::InvalidKey("kem_ciphertext con tamano invalido".into()))?;
        let kem_ss = self.dk.decapsulate(&kem_ct);

        // Re-derivar la clave AES y descifrar/autenticar.
        let aes_key = derive_key(&qkd_key, kem_ss.as_slice());
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&aes_key));
        cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
            .map_err(|e| PqcError::Decryption(e.to_string()))
    }

    /// Descifra y devuelve el resultado como `String` UTF-8 (atajo para el caso
    /// comun de cifrar texto).
    pub fn decrypt_string(&self, enc: &Encrypted) -> Result<String> {
        String::from_utf8(self.decrypt(enc)?)
            .map_err(|e| PqcError::Decryption(format!("el plaintext no es UTF-8 valido: {e}")))
    }
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

/// Deriva la clave AES-256 = SHA-256(qkd_key || kem_shared_secret || DOMAIN_TAG).
fn derive_key(qkd_key: &[u8], kem_ss: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(qkd_key);
    hasher.update(kem_ss);
    hasher.update(DOMAIN_TAG);
    let out = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    key
}

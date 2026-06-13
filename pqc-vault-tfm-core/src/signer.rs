//! Modulo `signer`: firma digital post-cuantica con ML-DSA-65 (FIPS 204).
//!
//! Combina la firma ML-DSA-65 con una verificacion previa opcional de la
//! integridad del canal mediante BB84. Reproduce el modelo de verificacion de
//! blockchain: cualquier nodo valida firmas conociendo solo la clave publica.

use crate::error::{PqcError, Result};
use crate::qkd::{Bb84, NoiseModel, DEFAULT_QUBITS, DEFAULT_THRESHOLD};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ml_dsa::signature::{Keypair, Signer as _, Verifier as _};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Generate, KeyExport, KeyInit, MlDsa65, Signature,
    SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};

const ALGORITHM: &str = "ML-DSA-65";
const VERSION: &str = "1";

/// Parametros de configuracion del firmante.
#[derive(Clone, Copy, Debug)]
pub struct SignerConfig {
    /// Numero de qubits del protocolo BB84 (modalidad `sign`).
    pub num_qubits: usize,
    /// Modelo de ruido del canal.
    pub noise: NoiseModel,
    /// Umbral de QBER para abortar.
    pub threshold: f64,
}

impl Default for SignerConfig {
    fn default() -> Self {
        Self {
            num_qubits: DEFAULT_QUBITS,
            noise: NoiseModel::perfect(),
            threshold: DEFAULT_THRESHOLD,
        }
    }
}

/// Firma producida, serializable a JSON. Incluye la clave publica para permitir
/// la verificacion independiente (modelo blockchain).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Signed {
    /// Firma ML-DSA-65 (3.309 bytes), base64.
    pub signature: String,
    /// Clave publica ML-DSA-65 (1.952 bytes), base64.
    pub public_key: String,
    /// QBER de la verificacion de canal previa (None en modalidad `sign_raw`).
    pub qber: Option<f64>,
    /// Algoritmo de firma.
    pub algorithm: String,
    /// Version del formato.
    pub version: String,
}

impl Signed {
    /// Serializa a JSON.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|e| PqcError::Serialization(e.to_string()))
    }

    /// Deserializa desde JSON.
    pub fn from_json(s: &str) -> Result<Self> {
        serde_json::from_str(s).map_err(|e| PqcError::Serialization(e.to_string()))
    }
}

/// Motor de firma digital. Cada instancia mantiene un par de claves ML-DSA-65.
pub struct Signer {
    config: SignerConfig,
    sk: SigningKey<MlDsa65>,
    vk: VerifyingKey<MlDsa65>,
}

impl Signer {
    /// Crea un firmante con un par de claves ML-DSA-65 nuevo.
    pub fn new() -> Self {
        Self::with_config(SignerConfig::default())
    }

    /// Crea un firmante con configuracion personalizada.
    pub fn with_config(config: SignerConfig) -> Self {
        let sk = SigningKey::<MlDsa65>::generate();
        let vk = sk.verifying_key();
        Self { config, sk, vk }
    }

    /// Reconstruye un firmante a partir de su semilla secreta de 32 bytes
    /// (FIPS 204), recuperando el mismo par de claves. Permite firmantes de
    /// larga vida con identidad estable.
    pub fn from_secret_seed(seed: &[u8; 32]) -> Self {
        Self::from_secret_seed_with_config(seed, SignerConfig::default())
    }

    /// Igual que [`Signer::from_secret_seed`] con configuracion personalizada.
    pub fn from_secret_seed_with_config(seed: &[u8; 32], config: SignerConfig) -> Self {
        let sk = SigningKey::<MlDsa65>::new(&ml_dsa::B32::from(*seed));
        let vk = sk.verifying_key();
        Self { config, sk, vk }
    }

    /// Semilla secreta de 32 bytes para persistencia. **Tratar como clave
    /// privada.**
    pub fn secret_seed(&self) -> [u8; 32] {
        let bytes = self.sk.to_bytes();
        let mut seed = [0u8; 32];
        seed.copy_from_slice(bytes.as_slice());
        seed
    }

    /// Semilla secreta en base64.
    pub fn secret_seed_b64(&self) -> String {
        B64.encode(self.secret_seed())
    }

    /// Carga un firmante desde su semilla secreta en base64.
    pub fn from_secret_seed_b64(seed_b64: &str) -> Result<Self> {
        let bytes = B64
            .decode(seed_b64)
            .map_err(|e| PqcError::Serialization(e.to_string()))?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| PqcError::InvalidKey("semilla debe tener 32 bytes".into()))?;
        Ok(Self::from_secret_seed(&seed))
    }

    /// Clave publica (VerifyingKey) en bytes, para distribuir a verificadores.
    pub fn public_key(&self) -> Vec<u8> {
        self.vk.encode().as_slice().to_vec()
    }

    /// Clave publica en base64.
    pub fn public_key_b64(&self) -> String {
        B64.encode(self.public_key())
    }

    /// Firma de alta garantia: ejecuta BB84 antes de firmar. Si el QBER supera el
    /// umbral, la firma se rechaza (QkdCompromised). Acepta `&str`, `String`,
    /// `&[u8]` o `Vec<u8>`.
    pub fn sign(&self, message: impl AsRef<[u8]>) -> Result<Signed> {
        let qkd = Bb84::new(self.config.num_qubits)
            .noise(self.config.noise)
            .threshold(self.config.threshold)
            .run()?;
        let sig = self.sk.sign(message.as_ref());
        Ok(self.build_signed(sig, Some(qkd.qber)))
    }

    /// Firma directa sin verificacion de canal QKD, para operaciones en lote y
    /// alto rendimiento.
    pub fn sign_raw(&self, message: impl AsRef<[u8]>) -> Signed {
        let sig = self.sk.sign(message.as_ref());
        self.build_signed(sig, None)
    }

    /// Verifica una firma con la clave publica de esta instancia.
    pub fn verify(&self, message: impl AsRef<[u8]>, signed: &Signed) -> Result<bool> {
        let sig = decode_signature(&signed.signature)?;
        Ok(self.vk.verify(message.as_ref(), &sig).is_ok())
    }

    /// Verifica una firma usando solo la clave publica y la firma (en base64),
    /// sin conocer el secreto: reproduce el modelo de validacion de blockchain.
    pub fn verify_standalone(
        message: impl AsRef<[u8]>,
        public_key_b64: &str,
        signature_b64: &str,
    ) -> Result<bool> {
        let vk_bytes = B64
            .decode(public_key_b64)
            .map_err(|e| PqcError::Serialization(e.to_string()))?;
        let vk_arr = EncodedVerifyingKey::<MlDsa65>::try_from(vk_bytes.as_slice())
            .map_err(|_| PqcError::InvalidKey("clave publica con tamano invalido".into()))?;
        let vk = VerifyingKey::<MlDsa65>::decode(&vk_arr);
        let sig = decode_signature(signature_b64)?;
        Ok(vk.verify(message.as_ref(), &sig).is_ok())
    }

    /// Verifica directamente un objeto `Signed` usando la clave publica embebida
    /// en el (util cuando el verificador solo recibe el JSON).
    pub fn verify_signed(message: impl AsRef<[u8]>, signed: &Signed) -> Result<bool> {
        Self::verify_standalone(message, &signed.public_key, &signed.signature)
    }

    fn build_signed(&self, sig: Signature<MlDsa65>, qber: Option<f64>) -> Signed {
        Signed {
            signature: B64.encode(sig.encode().as_slice()),
            public_key: self.public_key_b64(),
            qber,
            algorithm: ALGORITHM.to_string(),
            version: VERSION.to_string(),
        }
    }
}

impl Default for Signer {
    fn default() -> Self {
        Self::new()
    }
}

fn decode_signature(sig_b64: &str) -> Result<Signature<MlDsa65>> {
    let bytes = B64
        .decode(sig_b64)
        .map_err(|e| PqcError::Serialization(e.to_string()))?;
    let arr = EncodedSignature::<MlDsa65>::try_from(bytes.as_slice())
        .map_err(|_| PqcError::InvalidKey("firma con tamano invalido".into()))?;
    Signature::<MlDsa65>::decode(&arr)
        .ok_or_else(|| PqcError::Verification("firma mal formada".into()))
}

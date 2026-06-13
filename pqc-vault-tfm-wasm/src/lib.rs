//! Bindings WebAssembly de pqc-vault-tfm (wasm-bindgen).
//!
//! Expone el nucleo Rust verificado —cifrado de clave publica ML-KEM-768 +
//! AES-256-GCM, firma ML-DSA-65 y la simulacion BB84— hacia JavaScript en
//! navegador, Node, Deno y bundlers, desde una unica base de codigo.
//!
//! Los objetos viajan como JSON (los mismos formatos snake_case + base64 del
//! crate Rust y del paquete npm puro), de modo que todo blob producido aqui se
//! abre/verifica en cualquiera de las otras implementaciones y viceversa.

use pqc_vault_tfm::pke;
use pqc_vault_tfm::{Bb84, NoiseModel, Sealed, Signed, Signer};
use wasm_bindgen::prelude::*;

fn err_to_js(e: pqc_vault_tfm::PqcError) -> JsError {
    JsError::new(&e.to_string())
}

// ---------------------------------------------------------------------------
// KeyPair (pke): cifrado de clave publica orientado a produccion
// ---------------------------------------------------------------------------

/// Par de claves ML-KEM-768 persistible (semilla de 64 bytes, FIPS 203).
#[wasm_bindgen(js_name = KeyPair)]
pub struct WasmKeyPair {
    inner: pke::KeyPair,
}

#[wasm_bindgen(js_class = KeyPair)]
impl WasmKeyPair {
    /// Genera un par de claves nuevo.
    #[wasm_bindgen(constructor)]
    pub fn new() -> WasmKeyPair {
        WasmKeyPair { inner: pke::KeyPair::generate() }
    }

    /// Carga un par de claves desde su JSON (formato interoperable Rust/npm).
    #[wasm_bindgen(js_name = fromJson)]
    pub fn from_json(json: &str) -> Result<WasmKeyPair, JsError> {
        Ok(WasmKeyPair { inner: pke::KeyPair::from_json(json).map_err(err_to_js)? })
    }

    /// Serializa el par de claves a JSON. Contiene la semilla secreta.
    #[wasm_bindgen(js_name = toJson)]
    pub fn to_json(&self) -> Result<String, JsError> {
        self.inner.to_json().map_err(err_to_js)
    }

    /// Clave publica en base64 (1184 bytes decodificada).
    #[wasm_bindgen(js_name = publicKeyB64)]
    pub fn public_key_b64(&self) -> String {
        self.inner.public_key_b64()
    }

    /// Semilla secreta en base64. Tratar como clave privada.
    #[wasm_bindgen(js_name = secretSeedB64)]
    pub fn secret_seed_b64(&self) -> String {
        use base64::{engine::general_purpose::STANDARD, Engine};
        STANDARD.encode(self.inner.secret_seed())
    }

    /// Descifra un Sealed (JSON) y devuelve los bytes.
    pub fn open(&self, sealed_json: &str) -> Result<Vec<u8>, JsError> {
        let sealed = Sealed::from_json(sealed_json).map_err(err_to_js)?;
        self.inner.open(&sealed).map_err(err_to_js)
    }

    /// Descifra un Sealed (JSON) y devuelve texto UTF-8.
    #[wasm_bindgen(js_name = openText)]
    pub fn open_text(&self, sealed_json: &str) -> Result<String, JsError> {
        let sealed = Sealed::from_json(sealed_json).map_err(err_to_js)?;
        self.inner.open_string(&sealed).map_err(err_to_js)
    }
}

impl Default for WasmKeyPair {
    fn default() -> Self {
        Self::new()
    }
}

/// Cifra texto hacia una clave publica (base64). Devuelve el Sealed como JSON.
#[wasm_bindgen(js_name = seal)]
pub fn seal(recipient_public_key_b64: &str, plaintext: &str) -> Result<String, JsError> {
    let sealed = pke::seal_b64(recipient_public_key_b64, plaintext).map_err(err_to_js)?;
    sealed.to_json().map_err(err_to_js)
}

/// Cifra bytes arbitrarios hacia una clave publica (base64).
#[wasm_bindgen(js_name = sealBytes)]
pub fn seal_bytes(recipient_public_key_b64: &str, plaintext: &[u8]) -> Result<String, JsError> {
    let sealed = pke::seal_b64(recipient_public_key_b64, plaintext).map_err(err_to_js)?;
    sealed.to_json().map_err(err_to_js)
}

// ---------------------------------------------------------------------------
// Signer: firma digital ML-DSA-65
// ---------------------------------------------------------------------------

/// Motor de firma ML-DSA-65 persistible (semilla de 32 bytes, FIPS 204).
#[wasm_bindgen(js_name = Signer)]
pub struct WasmSigner {
    inner: Signer,
}

#[wasm_bindgen(js_class = Signer)]
impl WasmSigner {
    /// Crea un firmante con un par de claves nuevo.
    #[wasm_bindgen(constructor)]
    pub fn new() -> WasmSigner {
        WasmSigner { inner: Signer::new() }
    }

    /// Reconstruye un firmante desde su semilla en base64.
    #[wasm_bindgen(js_name = fromSecretSeedB64)]
    pub fn from_secret_seed_b64(seed_b64: &str) -> Result<WasmSigner, JsError> {
        Ok(WasmSigner { inner: Signer::from_secret_seed_b64(seed_b64).map_err(err_to_js)? })
    }

    /// Semilla secreta en base64. Tratar como clave privada.
    #[wasm_bindgen(js_name = secretSeedB64)]
    pub fn secret_seed_b64(&self) -> String {
        self.inner.secret_seed_b64()
    }

    /// Clave publica en base64 (1952 bytes decodificada).
    #[wasm_bindgen(js_name = publicKeyB64)]
    pub fn public_key_b64(&self) -> String {
        self.inner.public_key_b64()
    }

    /// Firma directa (sin verificacion de canal QKD). Devuelve Signed como JSON.
    #[wasm_bindgen(js_name = signRaw)]
    pub fn sign_raw(&self, message: &str) -> Result<String, JsError> {
        self.inner.sign_raw(message).to_json().map_err(err_to_js)
    }
}

impl Default for WasmSigner {
    fn default() -> Self {
        Self::new()
    }
}

/// Verifica un Signed (JSON) con su clave publica embebida (modelo blockchain).
#[wasm_bindgen(js_name = verifySigned)]
pub fn verify_signed(message: &str, signed_json: &str) -> Result<bool, JsError> {
    let signed = Signed::from_json(signed_json).map_err(err_to_js)?;
    Signer::verify_signed(message, &signed).map_err(err_to_js)
}

// ---------------------------------------------------------------------------
// BB84: simulacion QKD
// ---------------------------------------------------------------------------

/// Ejecuta el protocolo BB84. Devuelve un JSON con qber, sifted_bits y
/// shared_key_b64; lanza error si el QBER supera el umbral (espionaje).
#[wasm_bindgen(js_name = runBb84)]
pub fn run_bb84(
    num_qubits: u32,
    bit_flip_probability: f64,
    eavesdrop_probability: f64,
    threshold: f64,
) -> Result<String, JsError> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let r = Bb84::new(num_qubits as usize)
        .noise(NoiseModel::new(bit_flip_probability, eavesdrop_probability))
        .threshold(threshold)
        .run()
        .map_err(err_to_js)?;
    Ok(format!(
        "{{\"qber\":{},\"sifted_bits\":{},\"sample_bits\":{},\"shared_key_b64\":\"{}\"}}",
        r.qber,
        r.sifted_bits,
        r.sample_bits,
        STANDARD.encode(&r.shared_key)
    ))
}

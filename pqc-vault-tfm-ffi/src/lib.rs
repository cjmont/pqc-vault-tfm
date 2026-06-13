//! C ABI de pqc-vault-tfm para consumo desde Python, Java, C#, Go, C/C++ y
//! cualquier lenguaje con FFI.
//!
//! Convenciones del ABI (disenadas para que el binding en cada lenguaje sea
//! trivial):
//!
//! - Toda funcion devuelve un `char*` con un **sobre JSON** UTF-8:
//!   `{"ok": <resultado>}` en exito o `{"err": "<mensaje>"}` en fallo.
//! - Todos los parametros son `const char*` UTF-8 (JSON, base64 o texto plano)
//!   o numeros primitivos.
//! - Cada cadena devuelta debe liberarse con `pqc_free` exactamente una vez.
//! - Los panics se capturan en la frontera FFI y se devuelven como `{"err":…}`,
//!   nunca cruzan hacia el llamador.
//!
//! El nucleo criptografico (crate `pqc-vault-tfm`) permanece `forbid(unsafe)`;
//! este crate contiene unicamente el adaptador FFI.

use pqc_vault_tfm::pke;
use pqc_vault_tfm::{Bb84, NoiseModel, Sealed, Signed, Signer};

use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};

// ---------------------------------------------------------------------------
// Infraestructura: sobres JSON y utilidades de frontera
// ---------------------------------------------------------------------------

fn envelope_ok(value: serde_json::Value) -> String {
    serde_json::json!({ "ok": value }).to_string()
}

fn envelope_err(msg: &str) -> String {
    serde_json::json!({ "err": msg }).to_string()
}

/// Convierte un String de Rust en un char* propiedad del llamador.
fn into_c(s: String) -> *mut c_char {
    // Un JSON nunca contiene NUL; si lo contuviera, devolvemos un error plano.
    CString::new(s)
        .unwrap_or_else(|_| CString::new(envelope_err("NUL interno")).unwrap())
        .into_raw()
}

/// Lee un const char* UTF-8 del llamador. Devuelve Err si es NULL o no-UTF-8.
unsafe fn from_c<'a>(ptr: *const c_char) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err("puntero NULL".into());
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| "cadena no UTF-8".into())
}

/// Ejecuta el cuerpo capturando panics y serializando el sobre.
fn guard(body: impl FnOnce() -> Result<serde_json::Value, String>) -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(body));
    let json = match result {
        Ok(Ok(value)) => envelope_ok(value),
        Ok(Err(msg)) => envelope_err(&msg),
        Err(_) => envelope_err("panic interno en la libreria"),
    };
    into_c(json)
}

// ---------------------------------------------------------------------------
// Memoria
// ---------------------------------------------------------------------------

/// Libera una cadena devuelta por cualquier funcion de esta libreria.
/// Llamar exactamente una vez por cadena; ignorar NULL es seguro.
#[no_mangle]
pub extern "C" fn pqc_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(unsafe { CString::from_raw(ptr) });
    }
}

// ---------------------------------------------------------------------------
// Version
// ---------------------------------------------------------------------------

/// `{"ok": "<version del nucleo>"}`
#[no_mangle]
pub extern "C" fn pqc_version() -> *mut c_char {
    guard(|| Ok(serde_json::json!(env!("CARGO_PKG_VERSION"))))
}

// ---------------------------------------------------------------------------
// pke: cifrado de clave publica (ML-KEM-768 + AES-256-GCM)
// ---------------------------------------------------------------------------

/// Genera un par de claves. `{"ok": {KeyPair JSON}}` — el objeto contiene
/// `secret_seed` (material sensible) y `public_key`.
#[no_mangle]
pub extern "C" fn pqc_keypair_generate() -> *mut c_char {
    guard(|| {
        let kp = pke::KeyPair::generate();
        let json = kp.to_json().map_err(|e| e.to_string())?;
        serde_json::from_str(&json).map_err(|e| e.to_string())
    })
}

/// Extrae la clave publica (base64) de un KeyPair JSON. `{"ok": "pk_b64"}`
#[no_mangle]
pub extern "C" fn pqc_keypair_public_key(keypair_json: *const c_char) -> *mut c_char {
    guard(|| {
        let json = unsafe { from_c(keypair_json) }?;
        let kp = pke::KeyPair::from_json(json).map_err(|e| e.to_string())?;
        Ok(serde_json::json!(kp.public_key_b64()))
    })
}

/// Cifra `plaintext` (UTF-8) hacia una clave publica en base64.
/// `{"ok": {Sealed JSON}}` — el blob no contiene ninguna clave.
#[no_mangle]
pub extern "C" fn pqc_seal(
    recipient_public_key_b64: *const c_char,
    plaintext: *const c_char,
) -> *mut c_char {
    guard(|| {
        let pk = unsafe { from_c(recipient_public_key_b64) }?;
        let msg = unsafe { from_c(plaintext) }?;
        let sealed = pke::seal_b64(pk, msg).map_err(|e| e.to_string())?;
        let json = sealed.to_json().map_err(|e| e.to_string())?;
        serde_json::from_str(&json).map_err(|e| e.to_string())
    })
}

/// Descifra un Sealed JSON con un KeyPair JSON. `{"ok": "plaintext"}`
#[no_mangle]
pub extern "C" fn pqc_open(
    keypair_json: *const c_char,
    sealed_json: *const c_char,
) -> *mut c_char {
    guard(|| {
        let kp = pke::KeyPair::from_json(unsafe { from_c(keypair_json) }?)
            .map_err(|e| e.to_string())?;
        let sealed = Sealed::from_json(unsafe { from_c(sealed_json) }?)
            .map_err(|e| e.to_string())?;
        let plaintext = kp.open_string(&sealed).map_err(|e| e.to_string())?;
        Ok(serde_json::json!(plaintext))
    })
}

// ---------------------------------------------------------------------------
// Signer: firma digital ML-DSA-65
// ---------------------------------------------------------------------------

/// Genera una identidad de firma. `{"ok": "seed_b64"}` (32 bytes, sensible).
#[no_mangle]
pub extern "C" fn pqc_signer_generate() -> *mut c_char {
    guard(|| Ok(serde_json::json!(Signer::new().secret_seed_b64())))
}

/// Clave publica (base64) de una identidad de firma. `{"ok": "pk_b64"}`
#[no_mangle]
pub extern "C" fn pqc_signer_public_key(seed_b64: *const c_char) -> *mut c_char {
    guard(|| {
        let signer = Signer::from_secret_seed_b64(unsafe { from_c(seed_b64) }?)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!(signer.public_key_b64()))
    })
}

/// Firma `message` (UTF-8) con la identidad `seed_b64`. `{"ok": {Signed JSON}}`
#[no_mangle]
pub extern "C" fn pqc_sign(
    seed_b64: *const c_char,
    message: *const c_char,
) -> *mut c_char {
    guard(|| {
        let signer = Signer::from_secret_seed_b64(unsafe { from_c(seed_b64) }?)
            .map_err(|e| e.to_string())?;
        let signed = signer.sign_raw(unsafe { from_c(message) }?);
        let json = signed.to_json().map_err(|e| e.to_string())?;
        serde_json::from_str(&json).map_err(|e| e.to_string())
    })
}

/// Verifica un Signed JSON contra `message` con su clave publica embebida.
/// `{"ok": true|false}`
#[no_mangle]
pub extern "C" fn pqc_verify(
    message: *const c_char,
    signed_json: *const c_char,
) -> *mut c_char {
    guard(|| {
        let signed = Signed::from_json(unsafe { from_c(signed_json) }?)
            .map_err(|e| e.to_string())?;
        let ok = Signer::verify_signed(unsafe { from_c(message) }?, &signed)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!(ok))
    })
}

// ---------------------------------------------------------------------------
// BB84: simulacion QKD
// ---------------------------------------------------------------------------

/// Ejecuta BB84. `{"ok": {"qber":…, "sifted_bits":…, "shared_key_b64":…}}`,
/// o `{"err": "canal QKD comprometido…"}` si el QBER supera el umbral.
#[no_mangle]
pub extern "C" fn pqc_bb84(
    num_qubits: u32,
    bit_flip_probability: f64,
    eavesdrop_probability: f64,
    threshold: f64,
) -> *mut c_char {
    guard(|| {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let r = Bb84::new(num_qubits as usize)
            .noise(NoiseModel::new(bit_flip_probability, eavesdrop_probability))
            .threshold(threshold)
            .run()
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "qber": r.qber,
            "sifted_bits": r.sifted_bits,
            "sample_bits": r.sample_bits,
            "shared_key_b64": STANDARD.encode(&r.shared_key),
        }))
    })
}

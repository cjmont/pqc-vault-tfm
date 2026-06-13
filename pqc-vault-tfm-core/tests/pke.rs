//! Tests del modulo `pke` (cifrado de clave publica orientado a produccion).

use base64::{engine::general_purpose::STANDARD, Engine};
use pqc_vault_tfm::pke::{decode_pk, seal, seal_with_aad, KeyPair, Sealed};
use pqc_vault_tfm::PqcError;

#[test]
fn alice_cifra_hacia_bob_y_solo_bob_abre() {
    let bob = KeyPair::generate();
    let bob_pk = decode_pk(&bob.public_key_b64()).unwrap();

    // Alice cifra sin ninguna clave secreta.
    let sealed = seal(&bob_pk, b"mensaje para Bob").unwrap();
    assert_eq!(bob.open(&sealed).unwrap(), b"mensaje para Bob");
}

#[test]
fn un_tercero_no_puede_abrir() {
    let bob = KeyPair::generate();
    let carol = KeyPair::generate();
    let sealed = seal(&bob.public_key(), b"secreto").unwrap();
    // Carol intenta abrir con su propia clave: debe fallar (tag GCM invalido).
    assert!(carol.open(&sealed).is_err());
}

#[test]
fn persistencia_roundtrip_mantiene_la_identidad() {
    let bob = KeyPair::generate();
    let pk_antes = bob.public_key_b64();
    let sealed = seal(&bob.public_key(), b"persistente").unwrap();

    // Guardar y recuperar desde JSON (semilla de 64 bytes).
    let json = bob.to_json().unwrap();
    let bob2 = KeyPair::from_json(&json).unwrap();

    assert_eq!(bob2.public_key_b64(), pk_antes, "misma clave publica");
    assert_eq!(bob2.open(&sealed).unwrap(), b"persistente", "abre lo cifrado antes");
}

#[test]
fn semilla_de_64_bytes_reconstruye_el_par() {
    let kp = KeyPair::generate();
    let seed = kp.secret_seed();
    assert_eq!(seed.len(), 64);
    let kp2 = KeyPair::from_secret_seed(&seed);
    assert_eq!(kp2.public_key(), kp.public_key());
}

#[test]
fn sealed_no_contiene_ninguna_clave() {
    let bob = KeyPair::generate();
    let sealed = seal(&bob.public_key(), b"x").unwrap();
    let json = sealed.to_json().unwrap();
    // El blob no debe exponer claves: ni qkd_key ni clave privada/publica.
    assert!(!json.contains("qkd_key"));
    assert!(!json.contains("secret"));
    assert!(!json.contains("public_key"));
}

#[test]
fn tamanos_fips_del_blob() {
    let bob = KeyPair::generate();
    assert_eq!(bob.public_key().len(), 1184, "ML-KEM-768 pubkey = 1184 bytes");
    let sealed = seal(&bob.public_key(), b"x").unwrap();
    let kem = STANDARD.decode(&sealed.kem_ciphertext).unwrap();
    assert_eq!(kem.len(), 1088, "ML-KEM-768 ciphertext = 1088 bytes");
}

#[test]
fn aad_debe_coincidir() {
    let bob = KeyPair::generate();
    let sealed = seal_with_aad(&bob.public_key(), b"datos", b"contexto-v1").unwrap();
    // Con el AAD correcto abre.
    assert_eq!(bob.open_with_aad(&sealed, b"contexto-v1").unwrap(), b"datos");
    // Con AAD distinto, falla.
    assert!(bob.open_with_aad(&sealed, b"otro").is_err());
}

#[test]
fn clave_publica_de_tamano_invalido_es_rechazada() {
    let res = seal(&[0u8; 10], b"x");
    assert!(matches!(res, Err(PqcError::InvalidKey(_))));
}

#[test]
fn seal_b64_y_open_string_atajo_ergonomico() {
    use pqc_vault_tfm::pke::seal_b64;
    let bob = KeyPair::generate();
    // Alice solo necesita la clave publica en base64, sin decode_pk manual.
    let sealed = seal_b64(&bob.public_key_b64(), "hola Bob").unwrap();
    assert_eq!(bob.open_string(&sealed).unwrap(), "hola Bob");
}

#[test]
fn sealed_json_roundtrip() {
    let bob = KeyPair::generate();
    let sealed = seal(&bob.public_key(), b"json").unwrap();
    let json = sealed.to_json().unwrap();
    let back = Sealed::from_json(&json).unwrap();
    assert_eq!(bob.open(&back).unwrap(), b"json");
}

#[test]
fn signer_persistencia_mantiene_identidad() {
    use pqc_vault_tfm::Signer;
    let signer = pqc_vault_tfm::Signer::new();
    let seed = signer.secret_seed();
    assert_eq!(seed.len(), 32);
    let signed = signer.sign_raw(b"identidad estable");

    // Recuperar el firmante desde la semilla y verificar la firma anterior.
    let signer2 = Signer::from_secret_seed(&seed);
    assert_eq!(signer2.public_key(), signer.public_key());
    assert!(signer2.verify(b"identidad estable", &signed).unwrap());
}

//! Tests de integracion (RNF5). Ejecutar con: `cargo test`.

use pqc_vault_tfm::{Bb84, Encrypted, NoiseModel, PqcError, Signed, Signer, Vault, VaultConfig};

#[test]
fn bb84_canal_ideal_produce_clave_de_256_bits() {
    let r = Bb84::new(2000).run().expect("canal ideal seguro");
    assert_eq!(r.shared_key.len(), 32);
    assert!(!r.eavesdropper_detected);
    assert!(r.qber <= 0.11);
}

#[test]
fn bb84_ruido_benigno_no_dispara_falso_positivo() {
    // El ruido benigno (2%) queda por debajo del umbral 11%: no se aborta.
    let r = Bb84::new(2000)
        .noise(NoiseModel::noisy(0.02))
        .threshold(0.11)
        .run()
        .expect("ruido benigno no debe abortar");
    assert!(!r.eavesdropper_detected);
}

#[test]
fn bb84_espia_activo_es_detectado_y_aborta() {
    let res = Bb84::new(2000)
        .noise(NoiseModel::with_eavesdropper(1.0))
        .threshold(0.11)
        .run();
    match res {
        Err(PqcError::QkdCompromised { qber, threshold }) => {
            assert!(qber > threshold, "QBER={qber} debe superar umbral={threshold}");
        }
        other => panic!("se esperaba QkdCompromised, se obtuvo {other:?}"),
    }
}

#[test]
fn vault_cifra_y_descifra_roundtrip() {
    let vault = Vault::new();
    let msg = b"datos financieros sensibles";
    let enc = vault.encrypt(msg).expect("cifrado");
    let dec = vault.decrypt(&enc).expect("descifrado");
    assert_eq!(dec, msg);
}

#[test]
fn vault_kem_ciphertext_tiene_1088_bytes() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let vault = Vault::new();
    let enc = vault.encrypt(b"x").unwrap();
    let kem = STANDARD.decode(&enc.kem_ciphertext).unwrap();
    assert_eq!(kem.len(), 1088, "ML-KEM-768 ciphertext debe ser 1088 bytes");
}

#[test]
fn vault_json_roundtrip() {
    let vault = Vault::new();
    let enc = vault.encrypt(b"persistible").unwrap();
    let json = enc.to_json().unwrap();
    let enc2 = Encrypted::from_json(&json).unwrap();
    let dec = vault.decrypt(&enc2).unwrap();
    assert_eq!(dec, b"persistible");
}

#[test]
fn vault_descifrado_falla_con_ciphertext_manipulado() {
    let vault = Vault::new();
    let mut enc = vault.encrypt(b"intacto").unwrap();
    // Corromper el ciphertext: el tag GCM debe rechazar.
    enc.ciphertext.push('A');
    assert!(vault.decrypt(&enc).is_err());
}

#[test]
fn vault_aborta_bajo_espionaje() {
    let vault = Vault::with_config(VaultConfig {
        noise: NoiseModel::with_eavesdropper(1.0),
        ..Default::default()
    });
    assert!(matches!(
        vault.encrypt(b"secreto"),
        Err(PqcError::QkdCompromised { .. })
    ));
}

#[test]
fn signer_firma_y_verifica() {
    let signer = Signer::new();
    let msg = b"bloque #1";
    let signed = signer.sign_raw(msg);
    assert!(signer.verify(msg, &signed).unwrap());
}

#[test]
fn signer_verificacion_independiente_modelo_blockchain() {
    let signer = Signer::new();
    let msg = b"transaccion";
    let signed = signer.sign_raw(msg);
    // Verificacion solo con clave publica + firma (sin el Signer original).
    assert!(Signer::verify_signed(msg, &signed).unwrap());
}

#[test]
fn signer_rechaza_mensaje_manipulado() {
    let signer = Signer::new();
    let signed = signer.sign_raw(b"original");
    assert!(!Signer::verify_signed(b"manipulado", &signed).unwrap());
}

#[test]
fn signer_firma_y_pubkey_tienen_tamanos_fips204() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let signer = Signer::new();
    let signed = signer.sign_raw(b"x");
    let sig = STANDARD.decode(&signed.signature).unwrap();
    let pk = STANDARD.decode(&signed.public_key).unwrap();
    assert_eq!(sig.len(), 3309, "firma ML-DSA-65 debe ser 3309 bytes");
    assert_eq!(pk.len(), 1952, "clave publica ML-DSA-65 debe ser 1952 bytes");
}

#[test]
fn vault_persistencia_por_semilla_descifra_datos_antiguos() {
    let vault = Vault::new();
    let enc = vault.encrypt("dato de la sesion anterior").unwrap();
    let seed_b64 = vault.secret_seed_b64();
    drop(vault); // la instancia original desaparece (p. ej. reinicio de la app)

    let vault2 = Vault::from_secret_seed_b64(&seed_b64).unwrap();
    assert_eq!(
        vault2.decrypt_string(&enc).unwrap(),
        "dato de la sesion anterior"
    );
}

#[test]
fn vault_acepta_str_y_decrypt_string() {
    let vault = Vault::new();
    let enc = vault.encrypt("texto directo sin as_bytes").unwrap();
    assert_eq!(
        vault.decrypt_string(&enc).unwrap(),
        "texto directo sin as_bytes"
    );
}

#[test]
fn signer_acepta_str() {
    let signer = Signer::new();
    let signed = signer.sign_raw("mensaje como &str");
    assert!(Signer::verify_signed("mensaje como &str", &signed).unwrap());
}

#[test]
fn signed_json_roundtrip() {
    let signer = Signer::new();
    let signed = signer.sign_raw(b"json");
    let json = signed.to_json().unwrap();
    let back = Signed::from_json(&json).unwrap();
    assert!(Signer::verify_signed(b"json", &back).unwrap());
}

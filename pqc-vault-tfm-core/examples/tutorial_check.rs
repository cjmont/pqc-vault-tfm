// Verificacion de que todos los fragmentos del tutorial del README compilan
// y se ejecutan correctamente. No forma parte del paquete publicado.
use pqc_vault_tfm::pke::{seal_b64, KeyPair};
use pqc_vault_tfm::{Bb84, NoiseModel, PqcError, Sealed, Signed, Signer, Vault, VaultConfig};

fn step1() -> pqc_vault_tfm::Result<()> {
    let me = KeyPair::generate();
    let sealed = seal_b64(&me.public_key_b64(), "my first post-quantum secret")?;
    assert_eq!(me.open_string(&sealed)?, "my first post-quantum secret");
    Ok(())
}

fn step2() -> pqc_vault_tfm::Result<()> {
    let bob = KeyPair::generate();
    let bob_public = bob.public_key_b64();
    let sealed = seal_b64(&bob_public, "wire 1000 EUR to account ES00…")?;
    let wire_format = sealed.to_json()?;
    let received = Sealed::from_json(&wire_format)?;
    assert_eq!(bob.open_string(&received)?, "wire 1000 EUR to account ES00…");
    Ok(())
}

fn step3() -> pqc_vault_tfm::Result<()> {
    let bob = KeyPair::generate();
    let sealed = seal_b64(&bob.public_key_b64(), "decrypt me next week")?;
    let identity_json = bob.to_json()?;
    std::fs::write("bob.identity.json", &identity_json).unwrap();
    drop(bob);
    let saved = std::fs::read_to_string("bob.identity.json").unwrap();
    let bob = KeyPair::from_json(&saved)?;
    assert_eq!(bob.open_string(&sealed)?, "decrypt me next week");
    std::fs::remove_file("bob.identity.json").ok();
    Ok(())
}

fn step4() -> pqc_vault_tfm::Result<()> {
    let signer = Signer::new();
    let signed = signer.sign_raw("transaction: A pays B 50 tokens");
    let on_the_wire = signed.to_json()?;
    let received = Signed::from_json(&on_the_wire)?;
    assert!(Signer::verify_signed("transaction: A pays B 50 tokens", &received)?);
    assert!(!Signer::verify_signed("transaction: A pays B 9999 tokens", &received)?);

    let seed_b64 = signer.secret_seed_b64();
    let same_signer = Signer::from_secret_seed_b64(&seed_b64).unwrap();
    assert_eq!(same_signer.public_key(), signer.public_key());
    Ok(())
}

fn step5() {
    let r = Bb84::new(2000).run().unwrap();
    assert_eq!(r.shared_key.len(), 32);
    let r = Bb84::new(2000).noise(NoiseModel::noisy(0.03)).run().unwrap();
    assert!(r.qber < 0.11);
    match Bb84::new(2000).noise(NoiseModel::with_eavesdropper(1.0)).run() {
        Err(PqcError::QkdCompromised { qber, threshold }) => {
            assert!(qber > threshold);
        }
        other => panic!("expected detection, got {other:?}"),
    }
}

fn step6() -> pqc_vault_tfm::Result<()> {
    let vault = Vault::with_config(VaultConfig {
        noise: NoiseModel::noisy(0.02),
        ..Default::default()
    });
    let enc = vault.encrypt("ledger entry #4521")?;
    assert!(enc.qber < 0.11);
    assert_eq!(vault.decrypt_string(&enc)?, "ledger entry #4521");

    let seed = vault.secret_seed_b64();
    let restored = Vault::from_secret_seed_b64(&seed)?;
    assert_eq!(restored.decrypt_string(&enc)?, "ledger entry #4521");

    let attacked = Vault::with_config(VaultConfig {
        noise: NoiseModel::with_eavesdropper(1.0),
        ..Default::default()
    });
    assert!(matches!(attacked.encrypt("x"), Err(PqcError::QkdCompromised { .. })));
    Ok(())
}

fn step8() {
    let attacked = Vault::with_config(VaultConfig {
        noise: NoiseModel::with_eavesdropper(1.0),
        ..Default::default()
    });
    match attacked.encrypt("secret") {
        Err(PqcError::QkdCompromised { qber, threshold }) => {
            assert!(qber > threshold);
        }
        Err(PqcError::Decryption(_)) => {}
        Err(_) => {}
        Ok(_) => unreachable!("a 100% eavesdropper is always detected"),
    }
}

fn main() {
    step1().unwrap();
    step2().unwrap();
    step3().unwrap();
    step4().unwrap();
    step5();
    step6().unwrap();
    step8();
    println!("todos los pasos del tutorial OK");
}

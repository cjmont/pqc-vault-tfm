//! Demostracion end-to-end de pqc-vault-tfm.
//! Ejecutar con: `cargo run --example demo`

use pqc_vault_tfm::{Bb84, NoiseModel, Signer, Vault, VaultConfig};

fn main() {
    println!("== pqc-vault-tfm : demostracion ==\n");

    // 1) Protocolo BB84 sobre canal con ruido benigno.
    println!("[1] BB84 sobre canal con ruido (3%)");
    let qkd = Bb84::new(2000)
        .noise(NoiseModel::noisy(0.03))
        .threshold(0.11)
        .run()
        .expect("canal seguro");
    println!("    QBER = {:.4}", qkd.qber);
    println!("    bits tamizados = {}", qkd.sifted_bits);
    println!("    clave compartida = {} bytes\n", qkd.shared_key.len());

    // 2) BB84 bajo espionaje activo -> debe abortar.
    println!("[2] BB84 con espia activo (intercepta 100%)");
    match Bb84::new(2000)
        .noise(NoiseModel::with_eavesdropper(1.0))
        .threshold(0.11)
        .run()
    {
        Ok(_) => println!("    (inesperado) no se detecto el espia"),
        Err(e) => println!("    espia detectado y abortado: {e}\n"),
    }

    // 3) Cifrado hibrido de tres capas.
    println!("[3] Cifrado hibrido Vault (BB84 + ML-KEM-768 + AES-256-GCM)");
    let vault = Vault::with_config(VaultConfig {
        noise: NoiseModel::noisy(0.02),
        ..Default::default()
    });
    let mensaje = b"Transferencia: 1000 EUR a IBAN ES00...";
    let enc = vault.encrypt(mensaje).expect("cifrado");
    println!("    algoritmo   = {}", enc.algorithm);
    println!("    kem_ct      = {} (b64)", enc.kem_ciphertext.len());
    println!("    ciphertext  = {} (b64)", enc.ciphertext.len());
    let dec = vault.decrypt(&enc).expect("descifrado");
    println!("    descifrado OK = {}\n", dec == mensaje);

    // 4) JSON serializable.
    println!("[4] Serializacion JSON del objeto Encrypted");
    let json = enc.to_json().unwrap();
    println!("    longitud JSON = {} bytes\n", json.len());

    // 5) Firma digital post-cuantica.
    println!("[5] Firma digital ML-DSA-65 (Signer)");
    let signer = Signer::new();
    let bloque = b"bloque #128: hash=0xabcd...";
    let firma = signer.sign_raw(bloque);
    println!("    firma     = {} bytes (b64)", firma.signature.len());
    println!("    pubkey    = {} bytes (b64)", firma.public_key.len());
    let ok = Signer::verify_signed(bloque, &firma).unwrap();
    println!("    verificacion independiente (modelo blockchain) = {}", ok);
    let manipulado = Signer::verify_signed(b"bloque #128: hash=0xMALO", &firma).unwrap();
    println!("    verificacion de mensaje manipulado = {} (debe ser false)\n", manipulado);

    // 6) Cifrado de clave publica orientado a produccion (modulo pke).
    println!("[6] PKE produccion: Alice cifra hacia la clave publica de Bob");
    use pqc_vault_tfm::pke::{seal, KeyPair};
    let bob = KeyPair::generate();
    let sealed = seal(&bob.public_key(), b"datos para Bob").unwrap();
    println!("    Sealed sin claves embebidas; kem_ct = 1088 bytes");
    let abierto = bob.open(&sealed).unwrap();
    println!("    Bob descifra OK = {}", abierto == b"datos para Bob");
    let persistido = KeyPair::from_json(&bob.to_json().unwrap()).unwrap();
    println!("    Bob recargado desde semilla abre OK = {}\n", persistido.open(&sealed).unwrap() == b"datos para Bob");

    println!("== demostracion completada ==");
}

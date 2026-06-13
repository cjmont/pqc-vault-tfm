# pqc-vault-tfm (Rust)

[![Crates.io](https://img.shields.io/crates/v/pqc-vault-tfm.svg)](https://crates.io/crates/pqc-vault-tfm)
[![Docs.rs](https://docs.rs/pqc-vault-tfm/badge.svg)](https://docs.rs/pqc-vault-tfm)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](#licencia)

**[English](README.md) · Español**

Librería de **cifrado híbrido post-cuántico** y **firma digital** que integra
la distribución cuántica de claves **BB84** (simulada en Rust puro) con
criptografía post-cuántica estandarizada por el NIST.

Desarrollada como Trabajo Fin de Máster (Máster Universitario en Computación
Cuántica, UNIR) — *Implementación de Protocolos de Distribución Cuántica de
Claves (QKD) para la Seguridad de Transacciones en Infraestructuras Blockchain*.

## Componentes criptográficos

| Capa | Algoritmo | Estándar |
|------|-----------|----------|
| Distribución de clave cuántica | BB84 (simulado) | Bennett & Brassard, 1984 |
| Encapsulamiento de claves | ML-KEM-768 | FIPS 203 |
| Firma digital | ML-DSA-65 | FIPS 204 |
| Cifrado simétrico | AES-256-GCM | NIST SP 800-38D |
| Derivación / amplificación | SHA-256 | FIPS 180-4 |

El crate se compila con `#![forbid(unsafe_code)]`: la seguridad de memoria la
garantiza el compilador en toda la librería.

## ¿Qué API debo usar?

| Quieres… | Usa | Por qué |
|---|---|---|
| Proteger datos reales en un despliegue solo-software | [`pke`](#paso-1--cifra-tu-primer-mensaje) (`KeyPair` + `seal`) | Cifrado de clave pública real, claves persistibles, sin secretos en el blob |
| Firmar y verificar mensajes/transacciones | [`Signer`](#paso-4--firma-y-verifica) | ML-DSA-65, verificación pública estilo blockchain |
| Estudiar o demostrar el pipeline QKD + PQC del TFM | [`Vault`](#paso-6--el-pipeline-qkd--pqc-completo-vault) | Implementación de referencia, con simulación BB84 |
| Experimentar con el protocolo BB84 | [`Bb84`](#paso-5--experimenta-con-bb84) | QBER, modelos de ruido, detección de espías |

---

# Tutorial

Un recorrido completo, desde cero hasta la interoperabilidad entre lenguajes.
Cada fragmento es autocontenido y compila tal como se muestra.

## Paso 0 — Instalación

```bash
cargo add pqc-vault-tfm
```

Eso es todo: sin dependencias del sistema, sin simulador cuántico, sin toolchain C.

## Paso 1 — Cifra tu primer mensaje

El flujo más simple posible: crear un par de claves, cifrar para ti mismo,
descifrar.

```rust
use pqc_vault_tfm::pke::{KeyPair, seal_b64};

fn main() -> pqc_vault_tfm::Result<()> {
    // 1. Crea un par de claves (ML-KEM-768, FIPS 203).
    let yo = KeyPair::generate();

    // 2. Cifra hacia tu propia clave pública. Las cadenas funcionan directo.
    let sealed = seal_b64(&yo.public_key_b64(), "mi primer secreto post-cuántico")?;

    // 3. Descifra. `open_string` devuelve String para contenido UTF-8;
    //    usa `open` si necesitas bytes crudos (Vec<u8>).
    println!("{}", yo.open_string(&sealed)?); // "mi primer secreto post-cuántico"
    Ok(())
}
```

Qué acaba de pasar: `seal_b64` encapsuló un secreto compartido nuevo con
ML-KEM-768 contra tu clave pública, derivó de él una clave AES-256
(SHA-256 + separación de dominio) y cifró tu mensaje con AES-256-GCM.
El blob `Sealed` **no contiene ninguna clave** — solo el ciphertext del KEM,
el nonce y el ciphertext de AES.

## Paso 2 — Envía un mensaje cifrado a otra persona

El flujo realista entre dos partes. Fíjate en que el emisor nunca necesita
ningún secreto.

```rust
use pqc_vault_tfm::pke::{KeyPair, seal_b64};

fn main() -> pqc_vault_tfm::Result<()> {
    // ----- Lado de Bob (el destinatario) -----
    let bob = KeyPair::generate();
    let bob_publica = bob.public_key_b64();  // Bob comparte esta cadena
                                             // libremente: email, QR, BD…

    // ----- Lado de Alice (la emisora) -----
    // Alice solo tiene la cadena pública de Bob. Sin par de claves, sin secretos.
    let sealed = seal_b64(&bob_publica, "transferir 1000 EUR a la cuenta ES00…")?;
    let mensaje = sealed.to_json()?;         // envíalo por cualquier canal

    // ----- De vuelta en el lado de Bob -----
    let recibido = pqc_vault_tfm::Sealed::from_json(&mensaje)?;
    println!("{}", bob.open_string(&recibido)?);
    Ok(())
}
```

Un atacante que capture `mensaje` (e incluso la clave pública de Bob) no puede
descifrar: necesitaría romper ML-KEM-768, que resiste ataques clásicos y
cuánticos.

## Paso 3 — Persiste tus claves

Un `KeyPair` se deriva determinísticamente de una semilla de 64 bytes
(FIPS 203). Guarda la semilla; recrea la identidad cuando la necesites.

```rust
use pqc_vault_tfm::pke::{KeyPair, seal_b64};

fn main() -> pqc_vault_tfm::Result<()> {
    let bob = KeyPair::generate();
    let sealed = seal_b64(&bob.public_key_b64(), "descíframe la semana que viene")?;

    // Persistir. El JSON contiene la semilla secreta: guárdala como una clave
    // privada (fichero con permisos restringidos, gestor de secretos, HSM…).
    let identidad_json = bob.to_json()?;
    std::fs::write("bob.identidad.json", &identidad_json).unwrap();
    drop(bob); // la aplicación se apaga…

    // …la aplicación arranca de nuevo: recarga la MISMA identidad.
    let guardado = std::fs::read_to_string("bob.identidad.json").unwrap();
    let bob = KeyPair::from_json(&guardado)?;
    println!("{}", bob.open_string(&sealed)?); // sigue descifrando
    Ok(())
}
```

Alternativa sin JSON: `bob.secret_seed()` devuelve el `[u8; 64]` crudo y
`KeyPair::from_secret_seed(&semilla)` reconstruye el par. La misma semilla
funciona también en el paquete npm (ver
[Paso 7](#paso-7--interopera-con-javascript)).

## Paso 4 — Firma y verifica

Firmas ML-DSA-65 (FIPS 204), con el modelo de verificación de blockchain:
cualquiera puede verificar con solo la clave pública.

```rust
use pqc_vault_tfm::Signer;

fn main() -> pqc_vault_tfm::Result<()> {
    // El firmante posee la clave privada.
    let firmante = Signer::new();
    let firmado = firmante.sign_raw("transacción: A paga 50 tokens a B");

    // `firmado` es autocontenido (firma + clave pública) y serializable a JSON.
    let por_el_cable = firmado.to_json()?;

    // ----- Cualquier otra máquina, sin saber nada más que el JSON -----
    let recibido = pqc_vault_tfm::Signed::from_json(&por_el_cable)?;
    assert!(Signer::verify_signed("transacción: A paga 50 tokens a B", &recibido)?);

    // La manipulación se detecta:
    assert!(!Signer::verify_signed("transacción: A paga 9999 tokens a B", &recibido)?);
    Ok(())
}
```

**Identidad estable.** Igual que `KeyPair`, un `Signer` persiste mediante una
semilla (32 bytes):

```rust
use pqc_vault_tfm::Signer;

let firmante = Signer::new();
let semilla_b64 = firmante.secret_seed_b64();   // guárdala de forma segura

let mismo_firmante = Signer::from_secret_seed_b64(&semilla_b64).unwrap();
assert_eq!(mismo_firmante.public_key(), firmante.public_key());
```

**Modo de alta garantía.** `firmante.sign(msg)` (en lugar de `sign_raw`)
ejecuta una verificación de canal BB84 antes de firmar y se niega a firmar si
detecta espionaje — útil para condicionar operaciones de alto valor a la salud
del canal.

## Paso 5 — Experimenta con BB84

La simulación QKD es una API de primera clase. Reproduce los resultados de
libro de texto:

```rust
use pqc_vault_tfm::{Bb84, NoiseModel, PqcError};

fn main() {
    // Canal limpio: QBER ≈ 0, se destila una clave de 256 bits.
    let r = Bb84::new(2000).run().unwrap();
    println!("canal limpio: QBER = {:.4}, clave = {} bytes", r.qber, r.shared_key.len());

    // Ruido benigno (3 %): el QBER queda bajo el umbral del 11 % — sin falsa alarma.
    let r = Bb84::new(2000).noise(NoiseModel::noisy(0.03)).run().unwrap();
    println!("canal con ruido: QBER = {:.4}", r.qber);

    // Ataque de intercepción-reenvío total: el QBER converge a ≈ 25 % y el
    // protocolo aborta — esta es la detección de espionaje en acción.
    match Bb84::new(2000).noise(NoiseModel::with_eavesdropper(1.0)).run() {
        Err(PqcError::QkdCompromised { qber, threshold }) => {
            println!("¡Eve detectada! QBER {qber:.4} > umbral {threshold}");
        }
        other => panic!("se esperaba detección, se obtuvo {other:?}"),
    }
}
```

Todo es configurable: número de qubits (`Bb84::new(n)`), modelo de ruido
(`NoiseModel::new(bit_flip, eavesdrop)`) y umbral de aborto (`.threshold(t)`).

## Paso 6 — El pipeline QKD + PQC completo (Vault)

`Vault` es la implementación de referencia del pipeline del TFM: cada `encrypt`
ejecuta BB84, encapsula con ML-KEM-768 y combina **ambos** secretos en la clave
AES-256 (combinación robusta de claves, defensa en profundidad estilo ETSI).

```rust
use pqc_vault_tfm::{Vault, VaultConfig, NoiseModel, PqcError};

fn main() -> pqc_vault_tfm::Result<()> {
    // Un Vault sobre un canal con ruido benigno.
    let vault = Vault::with_config(VaultConfig {
        noise: NoiseModel::noisy(0.02),
        ..Default::default()
    });

    let enc = vault.encrypt("asiento contable #4521")?;
    println!("QBER de este cifrado: {:.4}", enc.qber);
    println!("{}", vault.decrypt_string(&enc)?);

    // El par de claves del Vault persiste por semilla, como KeyPair:
    let semilla = vault.secret_seed_b64();
    let restaurado = Vault::from_secret_seed_b64(&semilla)?;
    assert_eq!(restaurado.decrypt_string(&enc)?, "asiento contable #4521");

    // Bajo ataque, el cifrado SE NIEGA a continuar:
    let atacado = Vault::with_config(VaultConfig {
        noise: NoiseModel::with_eavesdropper(1.0),
        ..Default::default()
    });
    assert!(matches!(atacado.encrypt("x"), Err(PqcError::QkdCompromised { .. })));
    Ok(())
}
```

> La etapa BB84 es una **simulación** software fiel, preparada para sustituirse
> por hardware QKD real. Para datos de producción solo-software, prefiere `pke`
> (Pasos 1–3).

## Paso 7 — Interopera con JavaScript

El paquete npm [`pqc-vault-tfm`](https://www.npmjs.com/package/pqc-vault-tfm)
implementa los mismos formatos. Todo es de ida y vuelta:

- Un JSON `Sealed`/`Encrypted`/`Signed` producido en Rust se abre/verifica en
  Node, y viceversa.
- El JSON de identidad de un `KeyPair` es **portable**: la misma semilla
  reconstruye el mismo par de claves en ambos lenguajes (la generación de
  claves FIPS 203/204 es determinista).

```rust
// Lado Rust: crea una identidad y guárdala.
use pqc_vault_tfm::pke::KeyPair;
let kp = KeyPair::generate();
std::fs::write("identidad.compartida.json", kp.to_json().unwrap()).unwrap();
```

```js
// Lado Node: carga la MISMA identidad y úsala.
import { KeyPair } from 'pqc-vault-tfm';
import { readFileSync } from 'node:fs';
const kp = KeyPair.fromJSON(readFileSync('identidad.compartida.json', 'utf8'));
// kp.publicKeyB64() es idéntica a la de Rust.
```

Más allá de JavaScript: el mismo núcleo es accesible desde **Python, Java,
C#/.NET, Go y C/C++** a través del C ABI
([pqc-vault-tfm-ffi](../pqc-vault-tfm-ffi/README.es.md), con ejemplos funcionales por
lenguaje) y desde el **navegador** vía WebAssembly
([pqc-vault-tfm-wasm](../pqc-vault-tfm-wasm/README.es.md)).

## Paso 8 — Maneja los errores con precisión

Cada fallo es una variante tipada de `PqcError` — nada de cadenas opacas:

```rust
use pqc_vault_tfm::{Vault, VaultConfig, NoiseModel, PqcError};

let atacado = Vault::with_config(VaultConfig {
    noise: NoiseModel::with_eavesdropper(1.0),
    ..Default::default()
});

match atacado.encrypt("secreto") {
    Err(PqcError::QkdCompromised { qber, threshold }) => {
        eprintln!("canal comprometido: QBER {qber:.3} > {threshold}");
        // reintentar luego, alertar, recurrir a pke…
    }
    Err(PqcError::Decryption(msg)) => eprintln!("manipulado o clave errónea: {msg}"),
    Err(e) => eprintln!("otro fallo: {e}"),
    Ok(_) => unreachable!("un espía al 100% siempre se detecta"),
}
```

| Variante | Significado |
|---|---|
| `QkdCompromised { qber, threshold }` | BB84 detectó espionaje; operación abortada |
| `QkdInsufficientBits { available, needed }` | Pocos qubits configurados para destilar clave |
| `Encryption(_)` / `Decryption(_)` | Fallo AES-GCM (descifrado ⇒ manipulación o clave errónea) |
| `Signing(_)` / `Verification(_)` | Fallo ML-DSA |
| `InvalidKey(_)` | Material de clave con tamaño/formato inválido |
| `Serialization(_)` | JSON o base64 mal formados |

---

## Referencia de la API

| Tipo / fn | Métodos clave |
|---|---|
| `pke::KeyPair` | `generate`, `from_secret_seed`, `from_json`/`to_json`, `secret_seed[_b64]`, `public_key[_b64]`, `open`, `open_string`, `open_with_aad` |
| `pke::seal*` | `seal(pk_bytes, msg)`, `seal_b64(pk_b64, msg)`, `seal_with_aad(pk, msg, aad)` |
| `Vault` | `new`, `with_config`, `from_secret_seed[_b64]`, `secret_seed[_b64]`, `encrypt`, `decrypt`, `decrypt_string` |
| `Signer` | `new`, `from_secret_seed[_b64]`, `secret_seed[_b64]`, `public_key[_b64]`, `sign`, `sign_raw`, `verify`, `Signer::verify_standalone`, `Signer::verify_signed` |
| `Bb84` | `new(n)`, `.noise(m)`, `.threshold(t)`, `.run()` |
| `NoiseModel` | `perfect()`, `noisy(p)`, `with_eavesdropper(p)`, `new(flip, eve)` |

Todos los parámetros de mensaje aceptan `&str`, `String`, `&[u8]` o `Vec<u8>`.

## Tamaños (FIPS)

| Parámetro | Tamaño |
|-----------|--------|
| ML-KEM-768 clave pública / ciphertext / secreto compartido | 1.184 / 1.088 / 32 bytes |
| ML-DSA-65 clave pública / firma | 1.952 / 3.309 bytes |
| Semilla de KeyPair / de Signer | 64 / 32 bytes |
| Clave QKD / AES | 32 bytes (256 bits) |

## Pruebas y benchmarks

```bash
cargo test                 # 32 tests (integración + pke + doctests)
cargo run --example demo   # demostración end-to-end
cargo bench                # benchmarks con Criterion
```

## Aviso de seguridad

Implementación de **investigación/referencia**. Los primitivos PQC (ML-KEM-768,
ML-DSA-65, AES-256-GCM) son estándares del NIST procedentes de crates auditados;
la capa BB84 es una **simulación** software del protocolo, no QKD con hardware
real. Realiza una auditoría independiente antes de proteger datos en producción.

## Licencia

Licenciado bajo **MIT**.

Autor: Carlos Julio Montaño Rivera.

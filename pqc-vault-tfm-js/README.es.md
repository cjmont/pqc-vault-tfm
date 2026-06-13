# pqc-vault-tfm (Node / JavaScript)

[![npm](https://img.shields.io/npm/v/pqc-vault-tfm.svg)](https://www.npmjs.com/package/pqc-vault-tfm)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](#licencia)

**[English](README.md) · Español**

Librería de **cifrado híbrido post-cuántico** y **firma digital** que integra la
distribución cuántica de claves **BB84** (simulada en JavaScript puro) con
criptografía post-cuántica estandarizada por el NIST. Incluye **definiciones
TypeScript** completas.

Implementación JavaScript del paquete dual descrito en el Trabajo Fin de Máster
*Implementación de Protocolos de Distribución Cuántica de Claves (QKD) para la
Seguridad de Transacciones en Infraestructuras Blockchain* (UNIR). Construida
sobre las librerías auditadas
[`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum),
`@noble/ciphers` y `@noble/hashes`.

## Componentes criptográficos

| Capa | Algoritmo | Estándar |
|------|-----------|----------|
| Distribución de clave cuántica | BB84 (simulado) | Bennett & Brassard, 1984 |
| Encapsulamiento de claves | ML-KEM-768 | FIPS 203 |
| Firma digital | ML-DSA-65 | FIPS 204 |
| Cifrado simétrico | AES-256-GCM | NIST SP 800-38D |
| Derivación / amplificación | SHA-256 | FIPS 180-4 |

## ¿Qué API debo usar?

| Quieres… | Usa | Por qué |
|---|---|---|
| Proteger datos reales en un despliegue solo-software | [`KeyPair` + `seal`](#paso-1--cifra-tu-primer-mensaje) | Cifrado de clave pública real, claves persistibles, sin secretos en el blob |
| Firmar y verificar mensajes/transacciones | [`Signer`](#paso-4--firma-y-verifica) | ML-DSA-65, verificación pública estilo blockchain |
| Estudiar o demostrar el pipeline QKD + PQC del TFM | [`Vault`](#paso-6--el-pipeline-qkd--pqc-completo-vault) | Implementación de referencia, con simulación BB84 |
| Experimentar con el protocolo BB84 | [`Bb84`](#paso-5--experimenta-con-bb84) | QBER, modelos de ruido, detección de espías |

---

# Tutorial

Un recorrido completo, desde cero hasta la interoperabilidad entre lenguajes.
Cada fragmento se ejecuta tal como se muestra (Node ≥ 18, ESM).

## Paso 0 — Instalación

```bash
npm install pqc-vault-tfm
```

ESM puro, cero configuración, tipos TypeScript incluidos de serie.

## Paso 1 — Cifra tu primer mensaje

El flujo más simple posible: crear un par de claves, cifrar para ti mismo,
descifrar.

```js
import { KeyPair, seal } from 'pqc-vault-tfm';

// 1. Crea un par de claves (ML-KEM-768, FIPS 203).
const yo = KeyPair.generate();

// 2. Cifra hacia tu propia clave pública. Las cadenas funcionan directo.
const sealed = seal(yo.publicKeyB64(), 'mi primer secreto post-cuántico');

// 3. Descifra. `openText` devuelve string para contenido UTF-8;
//    usa `open` si necesitas bytes crudos (Uint8Array).
console.log(yo.openText(sealed)); // "mi primer secreto post-cuántico"
```

Qué acaba de pasar: `seal` encapsuló un secreto compartido nuevo con ML-KEM-768
contra tu clave pública, derivó de él una clave AES-256 (SHA-256 + separación de
dominio) y cifró tu mensaje con AES-256-GCM. El blob sellado **no contiene
ninguna clave** — solo el ciphertext del KEM, el nonce y el ciphertext de AES.

## Paso 2 — Envía un mensaje cifrado a otra persona

El flujo realista entre dos partes. Fíjate en que el emisor nunca necesita
ningún secreto.

```js
import { KeyPair, seal } from 'pqc-vault-tfm';

// ----- Lado de Bob (el destinatario) -----
const bob = KeyPair.generate();
const bobPublica = bob.publicKeyB64();   // Bob comparte esta cadena
                                         // libremente: email, QR, BD…

// ----- Lado de Alice (la emisora) -----
// Alice solo tiene la cadena pública de Bob. Sin par de claves, sin secretos.
const sealed = seal(bobPublica, 'transferir 1000 EUR a la cuenta ES00…');
const mensaje = JSON.stringify(sealed);  // envíalo por cualquier canal

// ----- De vuelta en el lado de Bob -----
const recibido = JSON.parse(mensaje);
console.log(bob.openText(recibido));
```

Un atacante que capture `mensaje` (e incluso la clave pública de Bob) no puede
descifrar: necesitaría romper ML-KEM-768, que resiste ataques clásicos y
cuánticos.

## Paso 3 — Persiste tus claves

Un `KeyPair` se deriva determinísticamente de una semilla de 64 bytes
(FIPS 203). Guarda la semilla; recrea la identidad cuando la necesites.

```js
import { KeyPair, seal } from 'pqc-vault-tfm';
import { readFileSync, writeFileSync } from 'node:fs';

const bob = KeyPair.generate();
const sealed = seal(bob.publicKeyB64(), 'descíframe la semana que viene');

// Persistir. El JSON contiene la semilla secreta: guárdala como una clave
// privada (fichero con permisos restringidos, gestor de secretos, HSM…).
writeFileSync('bob.identidad.json', JSON.stringify(bob.toJSON()));
// …la aplicación se apaga y arranca de nuevo: recarga la MISMA identidad.
const restaurado = KeyPair.fromJSON(readFileSync('bob.identidad.json', 'utf8'));
console.log(restaurado.openText(sealed)); // sigue descifrando
```

Alternativa sin JSON: `bob.secretSeed()` devuelve el `Uint8Array` crudo de
64 bytes y `KeyPair.fromSecretSeed(semilla)` reconstruye el par. La misma
semilla funciona también en el crate de Rust (ver
[Paso 7](#paso-7--interopera-con-rust)).

## Paso 4 — Firma y verifica

Firmas ML-DSA-65 (FIPS 204), con el modelo de verificación de blockchain:
cualquiera puede verificar con solo la clave pública.

```js
import { Signer } from 'pqc-vault-tfm';

// El firmante posee la clave privada.
const firmante = new Signer();
const firmado = firmante.signRaw('transacción: A paga 50 tokens a B');

// `firmado` es autocontenido (firma + clave pública) y serializable a JSON.
const porElCable = JSON.stringify(firmado);

// ----- Cualquier otra máquina, sin saber nada más que el JSON -----
const recibido = JSON.parse(porElCable);
console.log(Signer.verifySigned('transacción: A paga 50 tokens a B', recibido)); // true

// La manipulación se detecta:
console.log(Signer.verifySigned('transacción: A paga 9999 tokens a B', recibido)); // false
```

**Identidad estable.** Igual que `KeyPair`, un `Signer` persiste mediante una
semilla (32 bytes):

```js
import { Signer } from 'pqc-vault-tfm';

const firmante = new Signer();
const semillaB64 = firmante.secretSeedB64();     // guárdala de forma segura

const mismoFirmante = Signer.fromSecretSeedB64(semillaB64);
// mismoFirmante.publicKeyB64() === firmante.publicKeyB64()
```

**Modo de alta garantía.** `firmante.sign(msg)` (en lugar de `signRaw`) ejecuta
una verificación de canal BB84 antes de firmar y se niega a firmar si detecta
espionaje — útil para condicionar operaciones de alto valor a la salud del canal.

## Paso 5 — Experimenta con BB84

La simulación QKD es una API de primera clase. Reproduce los resultados de
libro de texto:

```js
import { Bb84, NoiseModel, PqcError, ErrorCode } from 'pqc-vault-tfm';

// Canal limpio: QBER ≈ 0, se destila una clave de 256 bits.
let r = new Bb84(2000).run();
console.log(`canal limpio: QBER = ${r.qber.toFixed(4)}, clave = ${r.sharedKey.length} bytes`);

// Ruido benigno (3 %): el QBER queda bajo el umbral del 11 % — sin falsa alarma.
r = new Bb84(2000).noise(NoiseModel.noisy(0.03)).run();
console.log(`canal con ruido: QBER = ${r.qber.toFixed(4)}`);

// Ataque de intercepción-reenvío total: el QBER converge a ≈ 25 % y el
// protocolo aborta — esta es la detección de espionaje en acción.
try {
  new Bb84(2000).noise(NoiseModel.withEavesdropper(1.0)).run();
} catch (e) {
  if (e instanceof PqcError && e.code === ErrorCode.QKD_COMPROMISED) {
    console.log(`¡Eve detectada! QBER ${e.details.qber.toFixed(4)} > umbral ${e.details.threshold}`);
  }
}
```

Todo es configurable: número de qubits (`new Bb84(n)`), modelo de ruido
(`new NoiseModel(bitFlip, eavesdrop)`) y umbral de aborto (`.threshold(t)`).

## Paso 6 — El pipeline QKD + PQC completo (Vault)

`Vault` es la implementación de referencia del pipeline del TFM: cada `encrypt`
ejecuta BB84, encapsula con ML-KEM-768 y combina **ambos** secretos en la clave
AES-256 (combinación robusta de claves, defensa en profundidad estilo ETSI).

```js
import { Vault, NoiseModel, PqcError, ErrorCode } from 'pqc-vault-tfm';

// Un Vault sobre un canal con ruido benigno.
const vault = new Vault({ noise: NoiseModel.noisy(0.02) });

const enc = vault.encrypt('asiento contable #4521');
console.log(`QBER de este cifrado: ${enc.qber.toFixed(4)}`);
console.log(vault.decryptText(enc));

// El par de claves del Vault persiste por semilla, como KeyPair:
const semilla = vault.secretSeedB64();
const restaurado = Vault.fromSecretSeedB64(semilla);
console.log(restaurado.decryptText(enc)); // "asiento contable #4521"

// Bajo ataque, el cifrado SE NIEGA a continuar:
const atacado = new Vault({ noise: NoiseModel.withEavesdropper(1.0) });
try {
  atacado.encrypt('x');
} catch (e) {
  console.log(e.code === ErrorCode.QKD_COMPROMISED); // true
}
```

> La etapa BB84 es una **simulación** software fiel, preparada para sustituirse
> por hardware QKD real. Para datos de producción solo-software, prefiere
> `KeyPair`/`seal` (Pasos 1–3).

## Paso 7 — Interopera con Rust

El crate [`pqc-vault-tfm`](https://crates.io/crates/pqc-vault-tfm) implementa
los mismos formatos. Todo es de ida y vuelta:

- Un JSON `Sealed`/`Encrypted`/`Signed` producido en Node se abre/verifica en
  Rust, y viceversa.
- El JSON de identidad de un `KeyPair` es **portable**: la misma semilla
  reconstruye el mismo par de claves en ambos lenguajes (la generación de
  claves FIPS 203/204 es determinista).

```js
// Lado Node: crea una identidad y guárdala.
import { KeyPair } from 'pqc-vault-tfm';
import { writeFileSync } from 'node:fs';
const kp = KeyPair.generate();
writeFileSync('identidad.compartida.json', JSON.stringify(kp.toJSON()));
```

```rust
// Lado Rust: carga la MISMA identidad y úsala.
use pqc_vault_tfm::pke::KeyPair;
let json = std::fs::read_to_string("identidad.compartida.json").unwrap();
let kp = KeyPair::from_json(&json).unwrap();
// kp.public_key_b64() es idéntica a la de Node.
```

Más allá de Rust: el mismo núcleo es accesible desde **Python, Java, C#/.NET,
Go y C/C++** a través del C ABI
([pqc-vault-tfm-ffi](../pqc-vault-tfm-ffi/README.es.md), con ejemplos funcionales por
lenguaje) y desde el **navegador** vía WebAssembly
([pqc-vault-tfm-wasm](../pqc-vault-tfm-wasm/README.es.md)).

## Paso 8 — Maneja los errores con precisión

Cada fallo es un `PqcError` con un `code` legible por máquina — nada de cadenas
opacas:

```js
import { Vault, NoiseModel, PqcError, ErrorCode } from 'pqc-vault-tfm';

const atacado = new Vault({ noise: NoiseModel.withEavesdropper(1.0) });
try {
  atacado.encrypt('secreto');
} catch (e) {
  if (!(e instanceof PqcError)) throw e;
  switch (e.code) {
    case ErrorCode.QKD_COMPROMISED:
      console.error(`canal comprometido: QBER ${e.details.qber.toFixed(3)} > ${e.details.threshold}`);
      break; // reintentar luego, alertar, recurrir a seal()…
    case ErrorCode.DECRYPTION:
      console.error('manipulado o clave errónea:', e.message);
      break;
    default:
      console.error('otro fallo:', e.message);
  }
}
```

| Código | Significado |
|---|---|
| `QKD_COMPROMISED` | BB84 detectó espionaje; operación abortada (`details.qber`, `details.threshold`) |
| `QKD_INSUFFICIENT_BITS` | Pocos qubits configurados para destilar clave |
| `ENCRYPTION` / `DECRYPTION` | Fallo AES-GCM (descifrado ⇒ manipulación o clave errónea) |
| `SIGNING` / `VERIFICATION` | Fallo ML-DSA |
| `INVALID_KEY` | Material de clave con tamaño/formato inválido |
| `SERIALIZATION` | JSON o base64 mal formados |

## TypeScript

Los tipos vienen incluidos — no hace falta ningún paquete `@types/`:

```ts
import { KeyPair, seal, Sealed, Signer, Signed, Vault, Encrypted } from 'pqc-vault-tfm';

const kp: KeyPair = KeyPair.generate();
const sealed: Sealed = seal(kp.publicKeyB64(), '¡con tipos!');
const texto: string = kp.openText(sealed);
```

---

## Referencia de la API

| Símbolo | Miembros clave |
|---|---|
| `KeyPair` | `generate()`, `fromSecretSeed(seed)`, `fromJSON(json)`, `secretSeed[B64]()`, `publicKey[B64]()`, `toJSON()`, `open(sealed, aad?)`, `openText(sealed, aad?)` |
| `seal` | `seal(clavePublica \| clavePublicaB64, plaintext, aad?)` → `Sealed` |
| `Vault` | `new Vault(config?, seed?)`, `fromSecretSeed[B64]`, `secretSeed[B64]()`, `encrypt`, `decrypt`, `decryptText` |
| `Signer` | `new Signer(config?, seed?)`, `fromSecretSeed[B64]`, `secretSeed[B64]()`, `publicKey[B64]()`, `sign`, `signRaw`, `verify`; estáticos `verifyStandalone`, `verifySigned` |
| `Bb84` | `new Bb84(n)`, `.noise(m)`, `.threshold(t)`, `.run()` |
| `NoiseModel` | `perfect()`, `noisy(p)`, `withEavesdropper(p)` |
| `PqcError`, `ErrorCode` | errores semánticos con códigos legibles por máquina |

Todos los parámetros de mensaje aceptan `string` o `Uint8Array`.

## Tamaños (FIPS)

| Parámetro | Tamaño |
|-----------|--------|
| ML-KEM-768 clave pública / ciphertext / secreto compartido | 1.184 / 1.088 / 32 bytes |
| ML-DSA-65 clave pública / firma | 1.952 / 3.309 bytes |
| Semilla de KeyPair / de Signer | 64 / 32 bytes |
| Clave QKD / AES | 32 bytes (256 bits) |

## Pruebas

```bash
npm test              # node --test (26 tests)
npm run demo          # demostración end-to-end
```

## Aviso de seguridad

Implementación de **investigación/referencia**. Los primitivos PQC (ML-KEM-768,
ML-DSA-65, AES-256-GCM) son estándares del NIST procedentes de librerías
auditadas; la capa BB84 es una **simulación** software del protocolo, no QKD con
hardware real.

## Licencia

MIT — Carlos Julio Montaño Rivera.

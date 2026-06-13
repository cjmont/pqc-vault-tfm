# pqc-vault-tfm-ffi — usa pqc-vault-tfm desde Python, Java, C#, Go y C/C++

**[English](README.md) · Español**

Este crate compila el núcleo [`pqc-vault-tfm`](../pqc-vault-tfm-core/) en una
**librería nativa con C ABI** (`.dll` en Windows, `.so` en Linux, `.dylib` en
macOS), poniendo el cifrado post-cuántico (ML-KEM-768 + AES-256-GCM) y las
firmas ML-DSA-65 al alcance de **cualquier lenguaje con FFI** — incluidos los
más importantes en finanzas y fintech.

| Lenguaje | Mecanismo | Ejemplo | Estado |
|---|---|---|---|
| **Python** | `ctypes` (stdlib, sin deps) | [`examples/python/`](examples/python/) | ✅ probado |
| **C# / .NET** | `P/Invoke` (sin deps) | [`examples/csharp/`](examples/csharp/) | ✅ probado |
| **Java** | FFM API (`java.lang.foreign`, JDK 22+) | [`examples/java/`](examples/java/) | ✅ mismo ABI verificado |
| **Go** | `cgo` | [`examples/go/`](examples/go/) | ✅ mismo ABI verificado |
| **C / C++** | header [`include/pqc_vault.h`](include/pqc_vault.h) | — | ✅ ABI canónico |
| JS / TS | mejor el [paquete npm](../pqc-vault-tfm-js/) o [WASM](../pqc-vault-tfm-wasm/) | — | ✅ |

Todos los artefactos producidos en cualquier sitio (blobs cifrados, firmas,
JSONs de pares de claves) son **interoperables** entre todos los lenguajes: un
blob sellado desde Python se abre en Rust, una firma hecha en C# se verifica en
Node, el mismo JSON de identidad se carga en todas partes.

## El ABI en 30 segundos

Toda función devuelve una cadena UTF-8 (malloc) con un sobre JSON:

```json
{"ok": <resultado>}       ← éxito
{"err": "mensaje"}        ← fallo (espionaje detectado, clave inválida, manipulación…)
```

Las entradas son cadenas UTF-8 (JSON / base64 / texto plano) o números. Toda
cadena devuelta debe liberarse con `pqc_free()` exactamente una vez. Sin estado
global; las llamadas son thread-safe. Los panics nunca cruzan la frontera.

| Función | Propósito |
|---|---|
| `pqc_keypair_generate()` | Nuevo par ML-KEM-768 → KeyPair JSON (contiene `secret_seed`) |
| `pqc_keypair_public_key(kp)` | Extrae la clave pública compartible (base64) |
| `pqc_seal(pk_b64, texto)` | Cifra hacia una clave pública → Sealed JSON (sin claves dentro) |
| `pqc_open(kp, sealed)` | Descifra con el par de claves del destinatario |
| `pqc_signer_generate()` | Nueva identidad ML-DSA-65 → semilla de 32 bytes (base64) |
| `pqc_signer_public_key(seed)` | Clave pública de una identidad de firma |
| `pqc_sign(seed, msg)` | Firma → Signed JSON (autocontenido, incluye clave pública) |
| `pqc_verify(msg, signed)` | Verifica con la clave pública embebida → true/false |
| `pqc_bb84(n, flip, eve, thr)` | Ejecuta la simulación QKD BB84 |
| `pqc_free(ptr)` / `pqc_version()` | Liberación de memoria / versión |

## Paso 0 — Compila la librería nativa (una vez)

```bash
cd pqc-vault-tfm-ffi
cargo build --release
```

Salida (según plataforma):

| SO | Fichero |
|---|---|
| Windows | `target/release/pqc_vault_ffi.dll` |
| Linux | `target/release/libpqc_vault_ffi.so` |
| macOS | `target/release/libpqc_vault_ffi.dylib` |

Compilación cruzada con `cargo build --release --target <triple>` (el núcleo es
Rust puro — no hay dependencias C con las que pelear).

---

## Python

Sin dependencias externas — `ctypes` está en la biblioteca estándar. El binding
listo para usar es [`examples/python/pqc_vault.py`](examples/python/pqc_vault.py);
ponlo junto a tu código (o junto a la DLL) y:

```python
import pqc_vault as pqc

# Cifrado: Alice cifra hacia Bob, solo Bob puede abrir.
bob = pqc.keypair_generate()                  # Bob guarda esto (semilla secreta dentro)
bob_pk = pqc.keypair_public_key(bob)          # Bob publica esta cadena
sealed = pqc.seal(bob_pk, "transferir 1000 EUR")  # Alice no necesita secretos
print(pqc.open_sealed(bob, sealed))           # -> "transferir 1000 EUR"

# Firmas: autocontenidas, verificables en cualquier parte.
identidad = pqc.signer_generate()             # guárdala como una clave privada
firmado = pqc.sign(identidad, "tx: A paga 50 a B")
print(pqc.verify("tx: A paga 50 a B", firmado))   # True
print(pqc.verify("tx: A paga 9999 a B", firmado)) # False

# BB84: se lanza PqcError cuando se detecta espionaje.
r = pqc.bb84(2000, bit_flip=0.02)
print(f"QBER = {r['qber']:.4f}")
```

Ejecuta la demo completa:

```bash
cd examples/python && python demo.py
```

Para un paquete Python de producción, la evolución natural es una wheel
[PyO3](https://pyo3.rs) + [maturin](https://maturin.rs) en PyPI — el binding
ctypes de arriba no requiere ningún paso de build, por eso empezamos ahí.

## C# / .NET

`P/Invoke` con `System.Text.Json` — sin paquetes NuGet. El binding es
[`examples/csharp/PqcVault.cs`](examples/csharp/PqcVault.cs):

```csharp
using PqcVaultTfm;

// Cifrado
var bob = PqcVault.KeypairGenerate();
var bobPk = PqcVault.KeypairPublicKey(bob);
var sealedBlob = PqcVault.Seal(bobPk, "transferir 1000 EUR");
Console.WriteLine(PqcVault.Open(bob, sealedBlob));     // transferir 1000 EUR

// Firmas
var identidad = PqcVault.SignerGenerate();
var firmado = PqcVault.Sign(identidad, "tx: A paga 50 a B");
Console.WriteLine(PqcVault.Verify("tx: A paga 50 a B", firmado));   // True

// BB84 — PqcException si hay espionaje
var r = PqcVault.Bb84(2000, bitFlip: 0.02);
```

Ejecuta la demo completa (el `.csproj` copia la DLL automáticamente):

```bash
cd examples/csharp && dotnet run
```

## Java (JDK 22+)

La Foreign Function & Memory API (`java.lang.foreign`, final desde JDK 22) —
sin boilerplate JNI, sin jars externos. Binding + demo en un único fichero,
[`examples/java/PqcVault.java`](examples/java/PqcVault.java):

```java
String bob = PqcVault.keypairGenerate();
String bobPk = PqcVault.keypairPublicKey(bob);
String sealed = PqcVault.seal(bobPk, "transferir 1000 EUR");
System.out.println(PqcVault.open(bob, sealed));        // transferir 1000 EUR

String identidad = PqcVault.signerGenerate();
String firmado = PqcVault.sign(identidad, "tx: A paga 50 a B");
System.out.println(PqcVault.verify("tx: A paga 50 a B", firmado)); // true
```

```bash
cd examples/java
java --enable-native-access=ALL-UNNAMED -Dpqc.lib=../../target/release/pqc_vault_ffi.dll PqcVault.java
```

En JDK 17–21, usa [JNA](https://github.com/java-native-access/jna) con la misma
tabla de funciones — el ABI es idéntico.

## Go

`cgo` contra el header. Binding + demo en
[`examples/go/main.go`](examples/go/main.go):

```go
bob, _ := KeypairGenerate()
bobPk, _ := KeypairPublicKey(bob)
sealed, _ := Seal(bobPk, "transferir 1000 EUR")
plaintext, _ := Open(bob, sealed)            // "transferir 1000 EUR"

identidad, _ := SignerGenerate()
firmado, _ := Sign(identidad, "tx: A paga 50 a B")
ok, _ := Verify("tx: A paga 50 a B", firmado) // true
```

```bash
cd examples/go
go run .          # Windows: ten pqc_vault_ffi.dll en el PATH o junto al exe
```

## C / C++

Incluye [`include/pqc_vault.h`](include/pqc_vault.h) y enlaza la librería.
Esquema mínimo:

```c
#include "pqc_vault.h"
#include <stdio.h>

int main(void) {
    char *kp = pqc_keypair_generate();        /* {"ok":{...}} */
    char *pk = pqc_keypair_public_key(kp);
    /* parsea el sobre {"ok": "..."} con tu librería JSON preferida,
       y usa pqc_seal / pqc_open / pqc_sign / pqc_verify según necesites. */
    printf("%s\n", pk);
    pqc_free(pk);
    pqc_free(kp);
    return 0;
}
```

## Notas de seguridad

- Los campos `secret_seed` y las semillas de firma son **material de clave
  privada**: guárdalos en un gestor de secretos / HSM, nunca en logs ni en el
  control de versiones.
- El blob `Sealed` y el blob `Signed` son seguros de transmitir y almacenar —
  no contienen secretos.
- Los primitivos PQC son estándares del NIST de crates Rust auditados; la capa
  BB84 es una simulación software. Audita de forma independiente antes de uso
  en producción.

## Licencia

MIT — Carlos Julio Montaño Rivera.

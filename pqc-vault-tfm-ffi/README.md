# pqc-vault-tfm-ffi — use pqc-vault-tfm from Python, Java, C#, Go and C/C++

**English · [Español](README.es.md)**

This crate compiles the [`pqc-vault-tfm`](../pqc-vault-tfm-core/) core into a
**native shared library with a C ABI** (`.dll` on Windows, `.so` on Linux,
`.dylib` on macOS), making post-quantum encryption (ML-KEM-768 + AES-256-GCM)
and ML-DSA-65 signatures available from **any language with FFI** — including
the ones that matter most in finance and fintech.

| Language | Mechanism | Example | Status |
|---|---|---|---|
| **Python** | `ctypes` (stdlib, no deps) | [`examples/python/`](examples/python/) | ✅ tested |
| **C# / .NET** | `P/Invoke` (no deps) | [`examples/csharp/`](examples/csharp/) | ✅ tested |
| **Java** | FFM API (`java.lang.foreign`, JDK 22+) | [`examples/java/`](examples/java/) | ✅ same verified ABI |
| **Go** | `cgo` | [`examples/go/`](examples/go/) | ✅ same verified ABI |
| **C / C++** | header [`include/pqc_vault.h`](include/pqc_vault.h) | — | ✅ canonical ABI |
| JS / TS | prefer [npm package](../pqc-vault-tfm-js/) or [WASM](../pqc-vault-tfm-wasm/) | — | ✅ |

All artifacts produced anywhere (encrypted blobs, signatures, key-pair JSONs)
are **interoperable** across every language: a blob sealed from Python opens in
Rust, a signature made in C# verifies in Node, the same identity JSON loads
everywhere.

## The ABI in 30 seconds

Every function returns a malloc'd UTF-8 string containing a JSON envelope:

```json
{"ok": <result>}          ← success
{"err": "message"}        ← failure (eavesdropping detected, bad key, tampering…)
```

Inputs are UTF-8 strings (JSON / base64 / plain text) or numbers. Every
returned string must be released with `pqc_free()` exactly once. No global
state; calls are thread-safe. Panics never cross the boundary.

| Function | Purpose |
|---|---|
| `pqc_keypair_generate()` | New ML-KEM-768 key pair → KeyPair JSON (holds `secret_seed`) |
| `pqc_keypair_public_key(kp)` | Extract the shareable public key (base64) |
| `pqc_seal(pk_b64, text)` | Encrypt toward a public key → Sealed JSON (contains no keys) |
| `pqc_open(kp, sealed)` | Decrypt with the recipient's key pair |
| `pqc_signer_generate()` | New ML-DSA-65 identity → 32-byte seed (base64) |
| `pqc_signer_public_key(seed)` | Public key of a signing identity |
| `pqc_sign(seed, msg)` | Sign → Signed JSON (self-contained, includes public key) |
| `pqc_verify(msg, signed)` | Verify with the embedded public key → true/false |
| `pqc_bb84(n, flip, eve, thr)` | Run the BB84 QKD simulation |
| `pqc_free(ptr)` / `pqc_version()` | Memory release / version |

## Step 0 — Build the native library (once)

```bash
cd pqc-vault-tfm-ffi
cargo build --release
```

Outputs (per platform):

| OS | File |
|---|---|
| Windows | `target/release/pqc_vault_ffi.dll` |
| Linux | `target/release/libpqc_vault_ffi.so` |
| macOS | `target/release/libpqc_vault_ffi.dylib` |

Cross-compile with `cargo build --release --target <triple>` (the core is pure
Rust — no C dependencies to fight with).

---

## Python

No external dependencies — `ctypes` is in the standard library. The ready-made
binding is [`examples/python/pqc_vault.py`](examples/python/pqc_vault.py);
drop it next to your code (or next to the DLL) and:

```python
import pqc_vault as pqc

# Encryption: Alice encrypts toward Bob, only Bob can open.
bob = pqc.keypair_generate()                  # Bob keeps this (secret seed inside)
bob_pk = pqc.keypair_public_key(bob)          # Bob publishes this string
sealed = pqc.seal(bob_pk, "wire 1000 EUR")    # Alice needs no secrets
print(pqc.open_sealed(bob, sealed))           # -> "wire 1000 EUR"

# Signatures: self-contained, verifiable anywhere.
identity = pqc.signer_generate()              # store like a private key
signed = pqc.sign(identity, "tx: A pays B 50")
print(pqc.verify("tx: A pays B 50", signed))  # True
print(pqc.verify("tx: A pays B 9999", signed))# False

# BB84: a PqcError is raised when eavesdropping is detected.
r = pqc.bb84(2000, bit_flip=0.02)
print(f"QBER = {r['qber']:.4f}")
```

Run the full demo:

```bash
cd examples/python && python demo.py
```

For a production Python package, the natural evolution is a
[PyO3](https://pyo3.rs) + [maturin](https://maturin.rs) wheel on PyPI — the
ctypes binding above needs zero build steps, which is why we start there.

## C# / .NET

`P/Invoke` with `System.Text.Json` — no NuGet packages. The binding is
[`examples/csharp/PqcVault.cs`](examples/csharp/PqcVault.cs):

```csharp
using PqcVaultTfm;

// Encryption
var bob = PqcVault.KeypairGenerate();
var bobPk = PqcVault.KeypairPublicKey(bob);
var sealedBlob = PqcVault.Seal(bobPk, "wire 1000 EUR");
Console.WriteLine(PqcVault.Open(bob, sealedBlob));     // wire 1000 EUR

// Signatures
var identity = PqcVault.SignerGenerate();
var signed = PqcVault.Sign(identity, "tx: A pays B 50");
Console.WriteLine(PqcVault.Verify("tx: A pays B 50", signed));   // True

// BB84 — PqcException on eavesdropping
var r = PqcVault.Bb84(2000, bitFlip: 0.02);
```

Run the full demo (the `.csproj` copies the DLL automatically):

```bash
cd examples/csharp && dotnet run
```

## Java (JDK 22+)

The Foreign Function & Memory API (`java.lang.foreign`, final since JDK 22) —
no JNI boilerplate, no external jars. The binding + demo is a single file,
[`examples/java/PqcVault.java`](examples/java/PqcVault.java):

```java
String bob = PqcVault.keypairGenerate();
String bobPk = PqcVault.keypairPublicKey(bob);
String sealed = PqcVault.seal(bobPk, "wire 1000 EUR");
System.out.println(PqcVault.open(bob, sealed));        // wire 1000 EUR

String identity = PqcVault.signerGenerate();
String signed = PqcVault.sign(identity, "tx: A pays B 50");
System.out.println(PqcVault.verify("tx: A pays B 50", signed)); // true
```

```bash
cd examples/java
java --enable-native-access=ALL-UNNAMED -Dpqc.lib=../../target/release/pqc_vault_ffi.dll PqcVault.java
```

On JDK 17–21, use [JNA](https://github.com/java-native-access/jna) with the
same function table — the ABI is identical.

## Go

`cgo` against the header. The binding + demo is
[`examples/go/main.go`](examples/go/main.go):

```go
bob, _ := KeypairGenerate()
bobPk, _ := KeypairPublicKey(bob)
sealed, _ := Seal(bobPk, "wire 1000 EUR")
plaintext, _ := Open(bob, sealed)            // "wire 1000 EUR"

identity, _ := SignerGenerate()
signed, _ := Sign(identity, "tx: A pays B 50")
ok, _ := Verify("tx: A pays B 50", signed)   // true
```

```bash
cd examples/go
go run .          # Windows: have pqc_vault_ffi.dll on PATH or next to the exe
```

## C / C++

Include [`include/pqc_vault.h`](include/pqc_vault.h) and link against the
library. Minimal sketch:

```c
#include "pqc_vault.h"
#include <stdio.h>

int main(void) {
    char *kp = pqc_keypair_generate();        /* {"ok":{...}} */
    char *pk = pqc_keypair_public_key(kp);
    /* parse the {"ok": "..."} envelope with your JSON library of choice,
       then pqc_seal / pqc_open / pqc_sign / pqc_verify as needed. */
    printf("%s\n", pk);
    pqc_free(pk);
    pqc_free(kp);
    return 0;
}
```

## Security notes

- `secret_seed` fields and signer seeds are **private key material**: store
  them in a secret manager / HSM, never in logs or source control.
- The `Sealed` blob and the `Signed` blob are safe to transmit and store —
  they contain no secrets.
- The PQC primitives are NIST standards from audited Rust crates; the BB84
  layer is a software simulation. Audit independently before production use.

## License

MIT — Carlos Julio Montaño Rivera.

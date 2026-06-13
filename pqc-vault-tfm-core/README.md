# pqc-vault-tfm (Rust)

[![Crates.io](https://img.shields.io/crates/v/pqc-vault-tfm.svg)](https://crates.io/crates/pqc-vault-tfm)
[![Docs.rs](https://docs.rs/pqc-vault-tfm/badge.svg)](https://docs.rs/pqc-vault-tfm)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](#license)

**English · [Español](README.es.md)**

A **hybrid post-quantum encryption** and **digital signature** library that
integrates the **BB84** quantum key distribution protocol (simulated in pure
Rust) with NIST-standardized post-quantum cryptography.

Developed as a Master's Thesis (Master's Degree in Quantum Computing, UNIR) —
*Implementation of Quantum Key Distribution (QKD) Protocols for Securing
Transactions in Blockchain Infrastructures*.

## Cryptographic components

| Layer | Algorithm | Standard |
|-------|-----------|----------|
| Quantum key distribution | BB84 (simulated) | Bennett & Brassard, 1984 |
| Key encapsulation | ML-KEM-768 | FIPS 203 |
| Digital signature | ML-DSA-65 | FIPS 204 |
| Symmetric encryption | AES-256-GCM | NIST SP 800-38D |
| Derivation / amplification | SHA-256 | FIPS 180-4 |

The crate is compiled with `#![forbid(unsafe_code)]`: memory safety is enforced
by the compiler across the entire library.

## Which API should I use?

| You want to… | Use | Why |
|---|---|---|
| Protect real data in a software-only deployment | [`pke`](#step-1--encrypt-your-first-message) (`KeyPair` + `seal`) | Real public-key encryption, persistable keys, no secrets in the blob |
| Sign and verify messages/transactions | [`Signer`](#step-4--sign-and-verify) | ML-DSA-65, blockchain-style public verification |
| Study or demo the thesis QKD + PQC pipeline | [`Vault`](#step-6--the-full-qkd--pqc-pipeline-vault) | Reference implementation, BB84 simulation included |
| Experiment with the BB84 protocol itself | [`Bb84`](#step-5--experiment-with-bb84) | QBER, noise models, eavesdropper detection |

---

# Tutorial

A complete walkthrough, from zero to cross-language interoperability. Every
snippet is self-contained and compiles as shown.

## Step 0 — Installation

```bash
cargo add pqc-vault-tfm
```

That's it — no system dependencies, no quantum simulator, no C toolchain.

## Step 1 — Encrypt your first message

The simplest possible flow: create a key pair, encrypt to yourself, decrypt.

```rust
use pqc_vault_tfm::pke::{KeyPair, seal_b64};

fn main() -> pqc_vault_tfm::Result<()> {
    // 1. Create a key pair (ML-KEM-768, FIPS 203).
    let me = KeyPair::generate();

    // 2. Encrypt toward your own public key. Strings work directly.
    let sealed = seal_b64(&me.public_key_b64(), "my first post-quantum secret")?;

    // 3. Decrypt. `open_string` returns a String for UTF-8 content;
    //    use `open` if you need raw bytes (Vec<u8>).
    println!("{}", me.open_string(&sealed)?); // "my first post-quantum secret"
    Ok(())
}
```

What just happened: `seal_b64` encapsulated a fresh shared secret with
ML-KEM-768 against your public key, derived an AES-256 key from it
(SHA-256 + domain separation), and encrypted your message with AES-256-GCM.
The `Sealed` blob contains **no keys** — only the KEM ciphertext, nonce and
AES ciphertext.

## Step 2 — Send an encrypted message to someone else

The realistic two-party flow. Note the sender never needs any secret.

```rust
use pqc_vault_tfm::pke::{KeyPair, seal_b64};

fn main() -> pqc_vault_tfm::Result<()> {
    // ----- Bob's side (the recipient) -----
    let bob = KeyPair::generate();
    let bob_public = bob.public_key_b64();   // Bob shares this string freely:
                                             // email, QR, database, blockchain…

    // ----- Alice's side (the sender) -----
    // Alice only has Bob's public string. No key pair, no secrets.
    let sealed = seal_b64(&bob_public, "wire 1000 EUR to account ES00…")?;
    let wire_format = sealed.to_json()?;     // send this over any channel

    // ----- Back on Bob's side -----
    let received = pqc_vault_tfm::Sealed::from_json(&wire_format)?;
    println!("{}", bob.open_string(&received)?);
    Ok(())
}
```

An attacker who captures `wire_format` (and even Bob's public key) cannot
decrypt: that would require breaking ML-KEM-768, which resists both classical
and quantum attacks.

## Step 3 — Persist your keys

A `KeyPair` is derived deterministically from a 64-byte seed (FIPS 203). Save
the seed; recreate the identity whenever you need it.

```rust
use pqc_vault_tfm::pke::{KeyPair, seal_b64};

fn main() -> pqc_vault_tfm::Result<()> {
    let bob = KeyPair::generate();
    let sealed = seal_b64(&bob.public_key_b64(), "decrypt me next week")?;

    // Persist. The JSON contains the secret seed — store it like a private
    // key (file with restricted permissions, secret manager, HSM…).
    let identity_json = bob.to_json()?;
    std::fs::write("bob.identity.json", &identity_json).unwrap();
    drop(bob); // app shuts down…

    // …app restarts: reload the SAME identity.
    let saved = std::fs::read_to_string("bob.identity.json").unwrap();
    let bob = KeyPair::from_json(&saved)?;
    println!("{}", bob.open_string(&sealed)?); // still decrypts
    Ok(())
}
```

Alternative without JSON: `bob.secret_seed()` returns the raw `[u8; 64]` and
`KeyPair::from_secret_seed(&seed)` rebuilds the pair. The same seed also works
in the npm package (see [Step 7](#step-7--interoperate-with-javascript)).

## Step 4 — Sign and verify

ML-DSA-65 (FIPS 204) signatures, with the blockchain verification model: anyone
can verify with only the public key.

```rust
use pqc_vault_tfm::Signer;

fn main() -> pqc_vault_tfm::Result<()> {
    // The signer holds the private key.
    let signer = Signer::new();
    let signed = signer.sign_raw("transaction: A pays B 50 tokens");

    // `signed` is self-contained (signature + public key) and JSON-serializable.
    let on_the_wire = signed.to_json()?;

    // ----- Any other machine, knowing nothing but the JSON -----
    let received = pqc_vault_tfm::Signed::from_json(&on_the_wire)?;
    assert!(Signer::verify_signed("transaction: A pays B 50 tokens", &received)?);

    // Tampering is detected:
    assert!(!Signer::verify_signed("transaction: A pays B 9999 tokens", &received)?);
    Ok(())
}
```

**Stable identity.** Like `KeyPair`, a `Signer` persists via a seed (32 bytes):

```rust
use pqc_vault_tfm::Signer;

let signer = Signer::new();
let seed_b64 = signer.secret_seed_b64();        // store securely

let same_signer = Signer::from_secret_seed_b64(&seed_b64).unwrap();
assert_eq!(same_signer.public_key(), signer.public_key());
```

**High-assurance mode.** `signer.sign(msg)` (instead of `sign_raw`) runs a BB84
channel check before signing and refuses to sign if eavesdropping is detected —
useful to gate high-value operations on channel health.

## Step 5 — Experiment with BB84

The QKD simulation is a first-class API. Reproduce the textbook results:

```rust
use pqc_vault_tfm::{Bb84, NoiseModel, PqcError};

fn main() {
    // Clean channel: QBER ≈ 0, a 256-bit key is distilled.
    let r = Bb84::new(2000).run().unwrap();
    println!("clean channel: QBER = {:.4}, key = {} bytes", r.qber, r.shared_key.len());

    // Benign noise (3 %): QBER stays below the 11 % threshold — no false alarm.
    let r = Bb84::new(2000).noise(NoiseModel::noisy(0.03)).run().unwrap();
    println!("noisy channel: QBER = {:.4}", r.qber);

    // Full intercept-resend attack: QBER converges to ≈ 25 % and the
    // protocol aborts — this is the eavesdropping detection in action.
    match Bb84::new(2000).noise(NoiseModel::with_eavesdropper(1.0)).run() {
        Err(PqcError::QkdCompromised { qber, threshold }) => {
            println!("Eve detected! QBER {qber:.4} > threshold {threshold}");
        }
        other => panic!("expected detection, got {other:?}"),
    }
}
```

Everything is configurable: number of qubits (`Bb84::new(n)`), noise model
(`NoiseModel::new(bit_flip, eavesdrop)`) and abort threshold (`.threshold(t)`).

## Step 6 — The full QKD + PQC pipeline (Vault)

`Vault` is the reference implementation of the thesis pipeline: each `encrypt`
runs BB84, encapsulates with ML-KEM-768, and combines **both** secrets into the
AES-256 key (robust key combination, ETSI-style defense in depth).

```rust
use pqc_vault_tfm::{Vault, VaultConfig, NoiseModel, PqcError};

fn main() -> pqc_vault_tfm::Result<()> {
    // A Vault over a channel with benign noise.
    let vault = Vault::with_config(VaultConfig {
        noise: NoiseModel::noisy(0.02),
        ..Default::default()
    });

    let enc = vault.encrypt("ledger entry #4521")?;
    println!("QBER of this encryption: {:.4}", enc.qber);
    println!("{}", vault.decrypt_string(&enc)?);

    // The Vault key pair persists via its seed, like KeyPair:
    let seed = vault.secret_seed_b64();
    let restored = Vault::from_secret_seed_b64(&seed)?;
    assert_eq!(restored.decrypt_string(&enc)?, "ledger entry #4521");

    // Under attack, encryption REFUSES to proceed:
    let attacked = Vault::with_config(VaultConfig {
        noise: NoiseModel::with_eavesdropper(1.0),
        ..Default::default()
    });
    assert!(matches!(attacked.encrypt("x"), Err(PqcError::QkdCompromised { .. })));
    Ok(())
}
```

> The BB84 stage is a faithful software **simulation**, ready to be replaced by
> real QKD hardware. For software-only production data, prefer `pke` (Step 1–3).

## Step 7 — Interoperate with JavaScript

The npm package [`pqc-vault-tfm`](https://www.npmjs.com/package/pqc-vault-tfm)
implements the same formats. Everything round-trips:

- A `Sealed`/`Encrypted`/`Signed` JSON produced in Rust opens/verifies in Node,
  and vice versa.
- A `KeyPair` identity JSON is **portable**: the same seed rebuilds the same
  key pair in both languages (FIPS 203/204 key generation is deterministic).

```rust
// Rust side: create an identity and save it.
use pqc_vault_tfm::pke::KeyPair;
let kp = KeyPair::generate();
std::fs::write("shared.identity.json", kp.to_json().unwrap()).unwrap();
```

```js
// Node side: load the SAME identity and use it.
import { KeyPair } from 'pqc-vault-tfm';
import { readFileSync } from 'node:fs';
const kp = KeyPair.fromJSON(readFileSync('shared.identity.json', 'utf8'));
// kp.publicKeyB64() is identical to the Rust one.
```

Beyond JavaScript: the same core is reachable from **Python, Java, C#/.NET, Go
and C/C++** through the C ABI ([pqc-vault-tfm-ffi](../pqc-vault-tfm-ffi/README.md), with
working examples per language) and from the **browser** via WebAssembly
([pqc-vault-tfm-wasm](../pqc-vault-tfm-wasm/README.md)).

## Step 8 — Handle errors precisely

Every failure is a typed `PqcError` variant — no opaque strings:

```rust
use pqc_vault_tfm::{Vault, VaultConfig, NoiseModel, PqcError};

let attacked = Vault::with_config(VaultConfig {
    noise: NoiseModel::with_eavesdropper(1.0),
    ..Default::default()
});

match attacked.encrypt("secret") {
    Err(PqcError::QkdCompromised { qber, threshold }) => {
        eprintln!("channel compromised: QBER {qber:.3} > {threshold}");
        // retry later, alert, fall back to pke…
    }
    Err(PqcError::Decryption(msg)) => eprintln!("tampered or wrong key: {msg}"),
    Err(e) => eprintln!("other failure: {e}"),
    Ok(_) => unreachable!("a 100% eavesdropper is always detected"),
}
```

| Variant | Meaning |
|---|---|
| `QkdCompromised { qber, threshold }` | BB84 detected eavesdropping; operation aborted |
| `QkdInsufficientBits { available, needed }` | Too few qubits configured to distill a key |
| `Encryption(_)` / `Decryption(_)` | AES-GCM failure (decryption ⇒ tampering or wrong key) |
| `Signing(_)` / `Verification(_)` | ML-DSA failure |
| `InvalidKey(_)` | Wrong size/format key material |
| `Serialization(_)` | Bad JSON or base64 |

---

## API reference

| Type / fn | Key methods |
|---|---|
| `pke::KeyPair` | `generate`, `from_secret_seed`, `from_json`/`to_json`, `secret_seed[_b64]`, `public_key[_b64]`, `open`, `open_string`, `open_with_aad` |
| `pke::seal*` | `seal(pk_bytes, msg)`, `seal_b64(pk_b64, msg)`, `seal_with_aad(pk, msg, aad)` |
| `Vault` | `new`, `with_config`, `from_secret_seed[_b64]`, `secret_seed[_b64]`, `encrypt`, `decrypt`, `decrypt_string` |
| `Signer` | `new`, `from_secret_seed[_b64]`, `secret_seed[_b64]`, `public_key[_b64]`, `sign`, `sign_raw`, `verify`, `Signer::verify_standalone`, `Signer::verify_signed` |
| `Bb84` | `new(n)`, `.noise(m)`, `.threshold(t)`, `.run()` |
| `NoiseModel` | `perfect()`, `noisy(p)`, `with_eavesdropper(p)`, `new(flip, eve)` |

All message parameters accept `&str`, `String`, `&[u8]` or `Vec<u8>`.

## Sizes (FIPS)

| Parameter | Size |
|-----------|------|
| ML-KEM-768 public key / ciphertext / shared secret | 1,184 / 1,088 / 32 bytes |
| ML-DSA-65 public key / signature | 1,952 / 3,309 bytes |
| KeyPair seed / Signer seed | 64 / 32 bytes |
| QKD / AES key | 32 bytes (256 bits) |

## Tests and benchmarks

```bash
cargo test                 # 32 tests (integration + pke + doctests)
cargo run --example demo   # end-to-end demonstration
cargo bench                # Criterion benchmarks
```

## Security disclaimer

**Research / reference** implementation. The PQC primitives (ML-KEM-768,
ML-DSA-65, AES-256-GCM) are NIST standards from audited crates; the BB84 layer is
a software **simulation** of the protocol, not real-hardware QKD. Have the
integration independently audited before protecting production data.

## License

Licensed under **MIT**.

Author: Carlos Julio Montaño Rivera.

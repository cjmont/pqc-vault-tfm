# pqc-vault-tfm (Node / JavaScript)

[![npm](https://img.shields.io/npm/v/pqc-vault-tfm.svg)](https://www.npmjs.com/package/pqc-vault-tfm)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](#license)

**English · [Español](README.es.md)**

A **hybrid post-quantum encryption** and **digital signature** library that
integrates the **BB84** quantum key distribution protocol (simulated in pure
JavaScript) with NIST-standardized post-quantum cryptography. Ships with full
**TypeScript definitions**.

JavaScript implementation of the dual package described in the Master's Thesis
*Implementation of Quantum Key Distribution (QKD) Protocols for Securing
Transactions in Blockchain Infrastructures* (UNIR). Built on the audited
[`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum),
`@noble/ciphers` and `@noble/hashes` libraries.

## Cryptographic components

| Layer | Algorithm | Standard |
|-------|-----------|----------|
| Quantum key distribution | BB84 (simulated) | Bennett & Brassard, 1984 |
| Key encapsulation | ML-KEM-768 | FIPS 203 |
| Digital signature | ML-DSA-65 | FIPS 204 |
| Symmetric encryption | AES-256-GCM | NIST SP 800-38D |
| Derivation / amplification | SHA-256 | FIPS 180-4 |

## Which API should I use?

| You want to… | Use | Why |
|---|---|---|
| Protect real data in a software-only deployment | [`KeyPair` + `seal`](#step-1--encrypt-your-first-message) | Real public-key encryption, persistable keys, no secrets in the blob |
| Sign and verify messages/transactions | [`Signer`](#step-4--sign-and-verify) | ML-DSA-65, blockchain-style public verification |
| Study or demo the thesis QKD + PQC pipeline | [`Vault`](#step-6--the-full-qkd--pqc-pipeline-vault) | Reference implementation, BB84 simulation included |
| Experiment with the BB84 protocol itself | [`Bb84`](#step-5--experiment-with-bb84) | QBER, noise models, eavesdropper detection |

---

# Tutorial

A complete walkthrough, from zero to cross-language interoperability. Every
snippet runs as shown (Node ≥ 18, ESM).

## Step 0 — Installation

```bash
npm install pqc-vault-tfm
```

Pure ESM, zero configuration, TypeScript types included out of the box.

## Step 1 — Encrypt your first message

The simplest possible flow: create a key pair, encrypt to yourself, decrypt.

```js
import { KeyPair, seal } from 'pqc-vault-tfm';

// 1. Create a key pair (ML-KEM-768, FIPS 203).
const me = KeyPair.generate();

// 2. Encrypt toward your own public key. Strings work directly.
const sealed = seal(me.publicKeyB64(), 'my first post-quantum secret');

// 3. Decrypt. `openText` returns a string for UTF-8 content;
//    use `open` if you need raw bytes (Uint8Array).
console.log(me.openText(sealed)); // "my first post-quantum secret"
```

What just happened: `seal` encapsulated a fresh shared secret with ML-KEM-768
against your public key, derived an AES-256 key from it (SHA-256 + domain
separation), and encrypted your message with AES-256-GCM. The sealed blob
contains **no keys** — only the KEM ciphertext, nonce and AES ciphertext.

## Step 2 — Send an encrypted message to someone else

The realistic two-party flow. Note the sender never needs any secret.

```js
import { KeyPair, seal } from 'pqc-vault-tfm';

// ----- Bob's side (the recipient) -----
const bob = KeyPair.generate();
const bobPublic = bob.publicKeyB64();   // Bob shares this string freely:
                                        // email, QR, database, blockchain…

// ----- Alice's side (the sender) -----
// Alice only has Bob's public string. No key pair, no secrets.
const sealed = seal(bobPublic, 'wire 1000 EUR to account ES00…');
const wireFormat = JSON.stringify(sealed);   // send over any channel

// ----- Back on Bob's side -----
const received = JSON.parse(wireFormat);
console.log(bob.openText(received));
```

An attacker who captures `wireFormat` (and even Bob's public key) cannot
decrypt: that would require breaking ML-KEM-768, which resists both classical
and quantum attacks.

## Step 3 — Persist your keys

A `KeyPair` is derived deterministically from a 64-byte seed (FIPS 203). Save
the seed; recreate the identity whenever you need it.

```js
import { KeyPair, seal } from 'pqc-vault-tfm';
import { readFileSync, writeFileSync } from 'node:fs';

const bob = KeyPair.generate();
const sealed = seal(bob.publicKeyB64(), 'decrypt me next week');

// Persist. The JSON contains the secret seed — store it like a private key
// (file with restricted permissions, secret manager, HSM…).
writeFileSync('bob.identity.json', JSON.stringify(bob.toJSON()));
// …app shuts down and restarts: reload the SAME identity.
const restored = KeyPair.fromJSON(readFileSync('bob.identity.json', 'utf8'));
console.log(restored.openText(sealed)); // still decrypts
```

Alternative without JSON: `bob.secretSeed()` returns the raw 64-byte
`Uint8Array` and `KeyPair.fromSecretSeed(seed)` rebuilds the pair. The same
seed also works in the Rust crate (see
[Step 7](#step-7--interoperate-with-rust)).

## Step 4 — Sign and verify

ML-DSA-65 (FIPS 204) signatures, with the blockchain verification model: anyone
can verify with only the public key.

```js
import { Signer } from 'pqc-vault-tfm';

// The signer holds the private key.
const signer = new Signer();
const signed = signer.signRaw('transaction: A pays B 50 tokens');

// `signed` is self-contained (signature + public key) and JSON-serializable.
const onTheWire = JSON.stringify(signed);

// ----- Any other machine, knowing nothing but the JSON -----
const received = JSON.parse(onTheWire);
console.log(Signer.verifySigned('transaction: A pays B 50 tokens', received)); // true

// Tampering is detected:
console.log(Signer.verifySigned('transaction: A pays B 9999 tokens', received)); // false
```

**Stable identity.** Like `KeyPair`, a `Signer` persists via a seed (32 bytes):

```js
import { Signer } from 'pqc-vault-tfm';

const signer = new Signer();
const seedB64 = signer.secretSeedB64();          // store securely

const sameSigner = Signer.fromSecretSeedB64(seedB64);
// sameSigner.publicKeyB64() === signer.publicKeyB64()
```

**High-assurance mode.** `signer.sign(msg)` (instead of `signRaw`) runs a BB84
channel check before signing and refuses to sign if eavesdropping is detected —
useful to gate high-value operations on channel health.

## Step 5 — Experiment with BB84

The QKD simulation is a first-class API. Reproduce the textbook results:

```js
import { Bb84, NoiseModel, PqcError, ErrorCode } from 'pqc-vault-tfm';

// Clean channel: QBER ≈ 0, a 256-bit key is distilled.
let r = new Bb84(2000).run();
console.log(`clean channel: QBER = ${r.qber.toFixed(4)}, key = ${r.sharedKey.length} bytes`);

// Benign noise (3 %): QBER stays below the 11 % threshold — no false alarm.
r = new Bb84(2000).noise(NoiseModel.noisy(0.03)).run();
console.log(`noisy channel: QBER = ${r.qber.toFixed(4)}`);

// Full intercept-resend attack: QBER converges to ≈ 25 % and the protocol
// aborts — this is the eavesdropping detection in action.
try {
  new Bb84(2000).noise(NoiseModel.withEavesdropper(1.0)).run();
} catch (e) {
  if (e instanceof PqcError && e.code === ErrorCode.QKD_COMPROMISED) {
    console.log(`Eve detected! QBER ${e.details.qber.toFixed(4)} > threshold ${e.details.threshold}`);
  }
}
```

Everything is configurable: number of qubits (`new Bb84(n)`), noise model
(`new NoiseModel(bitFlip, eavesdrop)`) and abort threshold (`.threshold(t)`).

## Step 6 — The full QKD + PQC pipeline (Vault)

`Vault` is the reference implementation of the thesis pipeline: each `encrypt`
runs BB84, encapsulates with ML-KEM-768, and combines **both** secrets into the
AES-256 key (robust key combination, ETSI-style defense in depth).

```js
import { Vault, NoiseModel, PqcError, ErrorCode } from 'pqc-vault-tfm';

// A Vault over a channel with benign noise.
const vault = new Vault({ noise: NoiseModel.noisy(0.02) });

const enc = vault.encrypt('ledger entry #4521');
console.log(`QBER of this encryption: ${enc.qber.toFixed(4)}`);
console.log(vault.decryptText(enc));

// The Vault key pair persists via its seed, like KeyPair:
const seed = vault.secretSeedB64();
const restored = Vault.fromSecretSeedB64(seed);
console.log(restored.decryptText(enc)); // "ledger entry #4521"

// Under attack, encryption REFUSES to proceed:
const attacked = new Vault({ noise: NoiseModel.withEavesdropper(1.0) });
try {
  attacked.encrypt('x');
} catch (e) {
  console.log(e.code === ErrorCode.QKD_COMPROMISED); // true
}
```

> The BB84 stage is a faithful software **simulation**, ready to be replaced by
> real QKD hardware. For software-only production data, prefer `KeyPair`/`seal`
> (Steps 1–3).

## Step 7 — Interoperate with Rust

The crate [`pqc-vault-tfm`](https://crates.io/crates/pqc-vault-tfm) implements
the same formats. Everything round-trips:

- A `Sealed`/`Encrypted`/`Signed` JSON produced in Node opens/verifies in Rust,
  and vice versa.
- A `KeyPair` identity JSON is **portable**: the same seed rebuilds the same
  key pair in both languages (FIPS 203/204 key generation is deterministic).

```js
// Node side: create an identity and save it.
import { KeyPair } from 'pqc-vault-tfm';
import { writeFileSync } from 'node:fs';
const kp = KeyPair.generate();
writeFileSync('shared.identity.json', JSON.stringify(kp.toJSON()));
```

```rust
// Rust side: load the SAME identity and use it.
use pqc_vault_tfm::pke::KeyPair;
let json = std::fs::read_to_string("shared.identity.json").unwrap();
let kp = KeyPair::from_json(&json).unwrap();
// kp.public_key_b64() is identical to the Node one.
```

Beyond Rust: the same core is reachable from **Python, Java, C#/.NET, Go and
C/C++** through the C ABI ([pqc-vault-tfm-ffi](../pqc-vault-tfm-ffi/README.md), with
working examples per language) and from the **browser** via WebAssembly
([pqc-vault-tfm-wasm](../pqc-vault-tfm-wasm/README.md)).

## Step 8 — Handle errors precisely

Every failure is a `PqcError` with a machine-readable `code` — no opaque strings:

```js
import { Vault, NoiseModel, PqcError, ErrorCode } from 'pqc-vault-tfm';

const attacked = new Vault({ noise: NoiseModel.withEavesdropper(1.0) });
try {
  attacked.encrypt('secret');
} catch (e) {
  if (!(e instanceof PqcError)) throw e;
  switch (e.code) {
    case ErrorCode.QKD_COMPROMISED:
      console.error(`channel compromised: QBER ${e.details.qber.toFixed(3)} > ${e.details.threshold}`);
      break; // retry later, alert, fall back to seal()…
    case ErrorCode.DECRYPTION:
      console.error('tampered or wrong key:', e.message);
      break;
    default:
      console.error('other failure:', e.message);
  }
}
```

| Code | Meaning |
|---|---|
| `QKD_COMPROMISED` | BB84 detected eavesdropping; operation aborted (`details.qber`, `details.threshold`) |
| `QKD_INSUFFICIENT_BITS` | Too few qubits configured to distill a key |
| `ENCRYPTION` / `DECRYPTION` | AES-GCM failure (decryption ⇒ tampering or wrong key) |
| `SIGNING` / `VERIFICATION` | ML-DSA failure |
| `INVALID_KEY` | Wrong size/format key material |
| `SERIALIZATION` | Bad JSON or base64 |

## TypeScript

Types are bundled — no `@types/` package needed:

```ts
import { KeyPair, seal, Sealed, Signer, Signed, Vault, Encrypted } from 'pqc-vault-tfm';

const kp: KeyPair = KeyPair.generate();
const sealed: Sealed = seal(kp.publicKeyB64(), 'typed!');
const text: string = kp.openText(sealed);
```

---

## API reference

| Symbol | Key members |
|---|---|
| `KeyPair` | `generate()`, `fromSecretSeed(seed)`, `fromJSON(json)`, `secretSeed[B64]()`, `publicKey[B64]()`, `toJSON()`, `open(sealed, aad?)`, `openText(sealed, aad?)` |
| `seal` | `seal(publicKey \| publicKeyB64, plaintext, aad?)` → `Sealed` |
| `Vault` | `new Vault(config?, seed?)`, `fromSecretSeed[B64]`, `secretSeed[B64]()`, `encrypt`, `decrypt`, `decryptText` |
| `Signer` | `new Signer(config?, seed?)`, `fromSecretSeed[B64]`, `secretSeed[B64]()`, `publicKey[B64]()`, `sign`, `signRaw`, `verify`; static `verifyStandalone`, `verifySigned` |
| `Bb84` | `new Bb84(n)`, `.noise(m)`, `.threshold(t)`, `.run()` |
| `NoiseModel` | `perfect()`, `noisy(p)`, `withEavesdropper(p)` |
| `PqcError`, `ErrorCode` | semantic errors with machine-readable codes |

All message parameters accept `string` or `Uint8Array`.

## Sizes (FIPS)

| Parameter | Size |
|-----------|------|
| ML-KEM-768 public key / ciphertext / shared secret | 1,184 / 1,088 / 32 bytes |
| ML-DSA-65 public key / signature | 1,952 / 3,309 bytes |
| KeyPair seed / Signer seed | 64 / 32 bytes |
| QKD / AES key | 32 bytes (256 bits) |

## Tests

```bash
npm test              # node --test (26 tests)
npm run demo          # end-to-end demonstration
```

## Security disclaimer

**Research / reference** implementation. The PQC primitives (ML-KEM-768,
ML-DSA-65, AES-256-GCM) are NIST standards from audited libraries; the BB84 layer
is a software **simulation** of the protocol, not real-hardware QKD.

## License

MIT — Carlos Julio Montaño Rivera.

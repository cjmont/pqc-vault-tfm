# pqc-vault-tfm

**English · [Español](README.es.md)**

[![npm](https://img.shields.io/npm/v/pqc-vault-tfm?logo=npm&label=npm)](https://www.npmjs.com/package/pqc-vault-tfm)
[![crates.io](https://img.shields.io/crates/v/pqc-vault-tfm?logo=rust&label=crates.io)](https://crates.io/crates/pqc-vault-tfm)
[![CI](https://github.com/cjmont/pqc-vault-tfm/actions/workflows/ci.yml/badge.svg)](https://github.com/cjmont/pqc-vault-tfm/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.21202153.svg)](https://doi.org/10.5281/zenodo.21202153)

> 🔴 **[Live browser demo →](https://cjmont.github.io/pqc-vault-tfm/)** — watch BB84 detect an eavesdropper in real time, encrypt and sign, all running as WebAssembly in your browser.

A **hybrid post-quantum encryption** and **digital signature** library that
integrates the **BB84** quantum key distribution protocol (simulated) with
NIST post-quantum cryptography: **ML-KEM-768** (FIPS 203), **ML-DSA-65**
(FIPS 204) and **AES-256-GCM**.

Master's Thesis — *Implementation of Quantum Key Distribution (QKD) Protocols for
Securing Transactions in Blockchain Infrastructures* (Master's Degree in Quantum
Computing, UNIR) — Carlos Julio Montaño Rivera.

## One core, every platform and language

The Rust crate is the single source of truth; three distribution layers carry
it everywhere:

| Layer | Folder | Reaches | How |
|-------|--------|---------|-----|
| **Rust crate** (core) | [`pqc-vault-tfm-core/`](pqc-vault-tfm-core/) | Rust apps — Windows/macOS/Linux, x86_64 & ARM | `cargo add pqc-vault-tfm` |
| **Pure-JS package** | [`pqc-vault-tfm-js/`](pqc-vault-tfm-js/) | Node ≥ 18, TypeScript (types bundled) | `npm install pqc-vault-tfm` |
| **WebAssembly** | [`pqc-vault-tfm-wasm/`](pqc-vault-tfm-wasm/) | Browser, Node, Deno, bundlers — the same Rust core compiled to WASM (thesis §3.6) | `wasm-pack build` (3 targets) |
| **C ABI (FFI)** | [`pqc-vault-tfm-ffi/`](pqc-vault-tfm-ffi/) | **Python, Java, C#/.NET, Go, C/C++** — the key fintech languages | `cargo build --release` → `.dll`/`.so`/`.dylib` |

Every artifact is **interoperable across all of them**: a blob sealed from
Python opens in Rust, a signature made in C# verifies in Node, and the same
key-pair identity JSON loads in every language (FIPS 203/204 key generation is
deterministic from the seed).

## Cryptographic pipeline

```
                ┌─────────── Vault (encryption) ────────┐
  plaintext ──► BB84 ──► ML-KEM-768 ──► SHA-256(kdf) ──► AES-256-GCM ──► Encrypted(JSON)
                 │            │              │
              qkd_key   kem_shared_secret  domain-tag "pqc-vault-hybrid-v1"

                ┌─────────── Signer (signing) ──────────┐
  message ───► BB84 (channel check) ──► ML-DSA-65 ──► Signed(JSON)
```

- **Eavesdropping detection:** if the QBER exceeds the threshold (0.11) the
  protocol aborts with an error. An intercept-resend eavesdropper yields
  QBER ≈ 0.25.
- **Robust key combination:** the AES key depends on the QKD key *and* the ML-KEM
  shared secret; compromising a single source is not enough to reconstruct it.

## Two encryption paths

Each package exposes two APIs:

- **`pke` — production-oriented** post-quantum public-key encryption
  (`KeyPair` + `seal`/`open`, HPKE/ECIES-style): encrypt toward a recipient's
  public key, persistable keys, **no secrets in the blob**, cross-language
  interoperable. Recommended for software-only deployments that protect real data.
- **`Vault` — reference implementation of the thesis QKD + PQC pipeline.** A
  faithful BB84 simulation (QBER-based eavesdropping detection and abort) layered
  with ML-KEM-768 + AES-256-GCM, designed to plug in real QKD hardware when
  available. As a software artifact its BB84 stage is simulated; for real data on
  software alone, prefer `pke` (or deploy `Vault` with real QKD hardware).

## Getting started

- 📖 **Step-by-step tutorial** (8 steps, EN/ES) in each package README:
  [Rust](pqc-vault-tfm-core/README.md) · [Node](pqc-vault-tfm-js/README.md).
- 🌍 **Fintech languages tutorial** (Python, Java, C#, Go, C/C++):
  [pqc-vault-tfm-ffi/README.md](pqc-vault-tfm-ffi/README.md) — working examples per
  language, Python and C# verified end-to-end.
- 🕸️ **Browser/WASM:** [pqc-vault-tfm-wasm/README.md](pqc-vault-tfm-wasm/README.md).
- 🧪 **Test locally:** each package's tutorial shows it (`cargo test`, `npm test`, and the per-language examples).
- 🔑 **Portable identities:** the same seed rebuilds the same key pair in every
  language — a `KeyPair` JSON saved from Rust loads in Node, Python, C#…
- 🟦 **TypeScript:** full type definitions ship with the npm package.
- ⚙️ **CI:** GitHub Actions matrix builds and tests the core on Linux, Windows
  and macOS, plus the WASM targets and the FFI from Python
  ([.github/workflows/ci.yml](.github/workflows/ci.yml)).

## Status

| | Tests | Demo | Packaging |
|-|-------|------|-----------|
| Rust | ✅ 13 + 3 doctests | `cargo run --example demo` | `cargo publish --dry-run` ✅ |
| Node | ✅ 13 | `npm run demo` | `npm publish --dry-run` ✅ |

## Disclaimer

**Research / reference** implementation. The PQC primitives (ML-KEM-768,
ML-DSA-65, AES-256-GCM) are NIST standards from audited libraries; the BB84 layer
is a software **simulation**, not real-hardware QKD. Have the integration
independently audited before protecting production data.

## License

MIT.

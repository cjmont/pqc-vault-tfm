# pqc-vault-tfm

**[English](README.md) · Español**

[![npm](https://img.shields.io/npm/v/pqc-vault-tfm?logo=npm&label=npm)](https://www.npmjs.com/package/pqc-vault-tfm)
[![crates.io](https://img.shields.io/crates/v/pqc-vault-tfm?logo=rust&label=crates.io)](https://crates.io/crates/pqc-vault-tfm)
[![CI](https://github.com/cjmont/pqc-vault-tfm/actions/workflows/ci.yml/badge.svg)](https://github.com/cjmont/pqc-vault-tfm/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.21202153.svg)](https://doi.org/10.5281/zenodo.21202153)

> 🔴 **[Demo en vivo en el navegador →](https://cjmont.github.io/pqc-vault-tfm/)** — mira a BB84 detectar a un espía en tiempo real, cifra y firma, todo ejecutándose como WebAssembly en tu navegador.

Librería de **cifrado híbrido post-cuántico** y **firma digital** que integra el
protocolo de distribución cuántica de claves **BB84** (simulado) con criptografía
post-cuántica del NIST: **ML-KEM-768** (FIPS 203), **ML-DSA-65** (FIPS 204) y
**AES-256-GCM**.

Trabajo Fin de Máster — *Implementación de Protocolos de Distribución Cuántica de
Claves (QKD) para la Seguridad de Transacciones en Infraestructuras Blockchain*
(Máster Universitario en Computación Cuántica, UNIR) — Carlos Julio Montaño Rivera.

## Un núcleo, todas las plataformas y lenguajes

El crate Rust es la única fuente de verdad; tres capas de distribución lo
llevan a todas partes:

| Capa | Carpeta | Alcanza | Cómo |
|------|---------|---------|------|
| **Crate Rust** (núcleo) | [`pqc-vault-tfm-core/`](pqc-vault-tfm-core/) | Apps Rust — Windows/macOS/Linux, x86_64 y ARM | `cargo add pqc-vault-tfm` |
| **Paquete JS puro** | [`pqc-vault-tfm-js/`](pqc-vault-tfm-js/) | Node ≥ 18, TypeScript (tipos incluidos) | `npm install pqc-vault-tfm` |
| **WebAssembly** | [`pqc-vault-tfm-wasm/`](pqc-vault-tfm-wasm/) | Navegador, Node, Deno, bundlers — el mismo núcleo Rust compilado a WASM (§3.6 del TFM) | `wasm-pack build` (3 targets) |
| **C ABI (FFI)** | [`pqc-vault-tfm-ffi/`](pqc-vault-tfm-ffi/) | **Python, Java, C#/.NET, Go, C/C++** — los lenguajes clave en fintech | `cargo build --release` → `.dll`/`.so`/`.dylib` |

Todo artefacto es **interoperable entre todas las capas**: un blob sellado desde
Python se abre en Rust, una firma hecha en C# se verifica en Node, y el mismo
JSON de identidad se carga en cualquier lenguaje (la generación de claves
FIPS 203/204 es determinista a partir de la semilla).

## Pipeline criptográfico

```
                ┌─────────── Vault (cifrado) ───────────┐
  plaintext ──► BB84 ──► ML-KEM-768 ──► SHA-256(kdf) ──► AES-256-GCM ──► Encrypted(JSON)
                 │            │              │
              qkd_key   kem_shared_secret  domain-tag "pqc-vault-hybrid-v1"

                ┌─────────── Signer (firma) ────────────┐
  message ───► BB84 (verifica canal) ──► ML-DSA-65 ──► Signed(JSON)
```

- **Detección de espionaje:** si el QBER supera el umbral (0,11) el protocolo
  aborta con error. Un espía de intercepción-reenvío produce QBER ≈ 0,25.
- **Combinación robusta de claves:** la clave AES depende de la clave QKD *y* del
  secreto ML-KEM; el compromiso de una sola fuente no basta para reconstruirla.

## Dos rutas de cifrado

Cada paquete expone dos APIs:

- **`pke` — orientada a producción**: cifrado de clave pública post-cuántico
  (`KeyPair` + `seal`/`open`, estilo HPKE/ECIES): cifra hacia la clave pública del
  destinatario, claves persistibles, **sin secretos en el blob** e interoperable
  entre lenguajes. Recomendada para despliegues software que protejan datos reales.
- **`Vault` — implementación de referencia del pipeline QKD + PQC del TFM.**
  Simulación fiel de BB84 (detección de espionaje por QBER y aborto) combinada con
  ML-KEM-768 + AES-256-GCM, diseñada para incorporar hardware QKD real cuando esté
  disponible. Como artefacto software su etapa BB84 es simulada; para datos reales
  solo en software, prefiere `pke` (o despliega `Vault` con hardware QKD real).

## Empezar

- 📖 **Tutorial paso a paso** (8 pasos, EN/ES) en el README de cada paquete:
  [Rust](pqc-vault-tfm-core/README.es.md) · [Node](pqc-vault-tfm-js/README.es.md).
- 🌍 **Tutorial de lenguajes fintech** (Python, Java, C#, Go, C/C++):
  [pqc-vault-tfm-ffi/README.es.md](pqc-vault-tfm-ffi/README.es.md) — ejemplos
  funcionales por lenguaje, Python y C# verificados end-to-end.
- 🕸️ **Navegador/WASM:** [pqc-vault-tfm-wasm/README.es.md](pqc-vault-tfm-wasm/README.es.md).
- 🧪 **Probar localmente:** el tutorial de cada paquete lo muestra (`cargo test`, `npm test` y los ejemplos por lenguaje).
- 🔑 **Identidades portables:** la misma semilla reconstruye el mismo par de
  claves en cualquier lenguaje — un JSON de `KeyPair` guardado desde Rust se
  carga en Node, Python, C#…
- 🟦 **TypeScript:** el paquete npm incluye definiciones de tipos completas.
- ⚙️ **CI:** una matriz de GitHub Actions compila y testea el núcleo en Linux,
  Windows y macOS, además de los targets WASM y el FFI desde Python
  ([.github/workflows/ci.yml](.github/workflows/ci.yml)).

## Estado

| | Tests | Demo | Empaquetado |
|-|-------|------|-------------|
| Rust | ✅ 13 + 3 doctests | `cargo run --example demo` | `cargo publish --dry-run` ✅ |
| Node | ✅ 13 | `npm run demo` | `npm publish --dry-run` ✅ |

## Aviso

Implementación de **investigación/referencia**. Los primitivos PQC (ML-KEM-768,
ML-DSA-65, AES-256-GCM) son estándares del NIST de librerías auditadas; la capa
BB84 es una **simulación** software, no QKD con hardware real. Realiza una
auditoría independiente antes de proteger datos en producción.

## Licencia

MIT.

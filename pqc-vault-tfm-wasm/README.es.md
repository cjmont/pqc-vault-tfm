# pqc-vault-tfm-wasm — el núcleo Rust compilado a WebAssembly

**[English](README.md) · Español**

Bindings WebAssembly de [`pqc-vault-tfm`](../pqc-vault-tfm-core/): el **mismo
núcleo Rust verificado** — cifrado ML-KEM-768 + AES-256-GCM, firmas ML-DSA-65,
simulación BB84 — ejecutándose en navegador, Node, Deno y bundlers. Esto
materializa la arquitectura de distribución dual descrita en la memoria del TFM
(§3.6): una base de código, todos los runtimes de JavaScript.

Todos los formatos JSON son idénticos a los del crate Rust y del paquete npm
JS puro: blobs, firmas e identidades viajan libremente entre los tres.

## Compilación (requiere `wasm-pack`)

```bash
npm i -g wasm-pack          # una vez
cd pqc-vault-tfm-wasm
wasm-pack build --target nodejs  --out-dir pkg-node --release   # Node (CommonJS)
wasm-pack build --target bundler --out-dir pkg      --release   # webpack/vite
wasm-pack build --target web     --out-dir pkg-web  --release   # <script type=module>
```

El resultado es un paquete npm listo para publicar por target (~220 KB de WASM).

## Uso (target nodejs)

```js
const { KeyPair, Signer, seal, verifySigned, runBb84 } =
  require('./pkg-node/pqc_vault_tfm_wasm.js');

// Cifrado de clave pública
const bob = new KeyPair();
const sealed = seal(bob.publicKeyB64(), 'transferir 1000 EUR'); // Sealed JSON
console.log(bob.openText(sealed));                              // "transferir 1000 EUR"

// Persistencia (mismo JSON de identidad que Rust / npm puro)
const restaurado = KeyPair.fromJson(bob.toJson());

// Firmas
const firmante = new Signer();
const firmado = firmante.signRaw('tx: A paga 50 a B');          // Signed JSON
console.log(verifySigned('tx: A paga 50 a B', firmado));        // true

// BB84 (lanza error cuando se detecta espionaje)
const r = JSON.parse(runBb84(2000, 0.02, 0.0, 0.11));
console.log(r.qber);
```

## Uso (navegador, target web)

```html
<script type="module">
  import init, { KeyPair, seal } from './pkg-web/pqc_vault_tfm_wasm.js';
  await init();
  const kp = new KeyPair();
  const sealed = seal(kp.publicKeyB64(), 'secreto en el navegador');
  console.log(kp.openText(sealed));
</script>
```

## WASM frente al paquete npm JS puro

| | `pqc-vault-tfm-wasm` | [`pqc-vault-tfm` (npm)](../pqc-vault-tfm-js/) |
|---|---|---|
| Fuente | núcleo Rust compilado una vez | JS sobre librerías `@noble` auditadas |
| Rendimiento | más rápido (compilado nativo) | suficiente para la mayoría de usos |
| Bundle | binario WASM de ~220 KB | JS pequeño y tree-shakeable |
| Garantía | lógica byte-idéntica al crate | implementación independiente, mismos formatos |

Ambos son válidos; interoperan por completo. Elige WASM cuando quieras
exactamente el mismo código verificado que el servidor, JS puro cuando gane el
tamaño del bundle.

## Licencia

MIT — Carlos Julio Montaño Rivera.

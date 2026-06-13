# pqc-vault-tfm-wasm — the Rust core compiled to WebAssembly

**English · [Español](README.es.md)**

WebAssembly bindings for [`pqc-vault-tfm`](../pqc-vault-tfm-core/): the **same
verified Rust core** — ML-KEM-768 + AES-256-GCM encryption, ML-DSA-65
signatures, BB84 simulation — running in the browser, Node, Deno and bundlers.
This implements the dual-distribution architecture described in the thesis
(§3.6): one codebase, every JavaScript runtime.

All JSON formats are identical to the Rust crate and the pure-JS npm package:
blobs, signatures and key-pair identities round-trip freely between the three.

## Build (requires `wasm-pack`)

```bash
npm i -g wasm-pack          # once
cd pqc-vault-tfm-wasm
wasm-pack build --target nodejs  --out-dir pkg-node --release   # Node (CommonJS)
wasm-pack build --target bundler --out-dir pkg      --release   # webpack/vite
wasm-pack build --target web     --out-dir pkg-web  --release   # <script type=module>
```

The result is a ready-to-publish npm package per target (~220 KB of WASM).

## Usage (Node target)

```js
const { KeyPair, Signer, seal, verifySigned, runBb84 } =
  require('./pkg-node/pqc_vault_tfm_wasm.js');

// Public-key encryption
const bob = new KeyPair();
const sealed = seal(bob.publicKeyB64(), 'wire 1000 EUR');   // Sealed JSON string
console.log(bob.openText(sealed));                          // "wire 1000 EUR"

// Persistence (same identity JSON as Rust / pure-JS npm)
const restored = KeyPair.fromJson(bob.toJson());

// Signatures
const signer = new Signer();
const signed = signer.signRaw('tx: A pays B 50');           // Signed JSON string
console.log(verifySigned('tx: A pays B 50', signed));       // true

// BB84 (throws when eavesdropping is detected)
const r = JSON.parse(runBb84(2000, 0.02, 0.0, 0.11));
console.log(r.qber);
```

## Usage (browser, web target)

```html
<script type="module">
  import init, { KeyPair, seal } from './pkg-web/pqc_vault_tfm_wasm.js';
  await init();
  const kp = new KeyPair();
  const sealed = seal(kp.publicKeyB64(), 'secret in the browser');
  console.log(kp.openText(sealed));
</script>
```

## WASM vs. the pure-JS npm package

| | `pqc-vault-tfm-wasm` | [`pqc-vault-tfm` (npm)](../pqc-vault-tfm-js/) |
|---|---|---|
| Source | Rust core compiled once | JS over audited `@noble` libs |
| Performance | faster (native-compiled) | fast enough for most uses |
| Bundle | ~220 KB WASM binary | small, tree-shakeable JS |
| Guarantee | byte-identical logic with the crate | independent implementation, same formats |

Both are valid; they interoperate completely. Pick WASM when you want the
exact same verified code as the server, pure JS when bundle size wins.

## License

MIT — Carlos Julio Montaño Rivera.

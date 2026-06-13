// Modulo pke: cifrado hibrido de clave publica ORIENTADO A PRODUCCION.
// Paridad funcional e interoperable con pke.rs del crate Rust.
//
// A diferencia de vault.js (demostrador academico acoplado a BB84), aqui se
// cifra hacia la clave publica del destinatario (estilo HPKE/ECIES post-cuantico),
// con claves persistibles y SIN ninguna clave dentro del blob.
//
// Pipeline: ML-KEM-768 (FIPS 203) -> SHA-256 KDF -> AES-256-GCM.

import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { gcm } from '@noble/ciphers/aes.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { PqcError } from './errors.js';
import { toBytes, concatBytes, toB64, fromB64 } from './util.js';

const DOMAIN_TAG = new TextEncoder().encode('pqc-vault-pke-v1');
const ALGORITHM = 'ML-KEM-768+AES-256-GCM';
const VERSION = '1';
const PUBLIC_KEY_LEN = 1184;

/**
 * Par de claves ML-KEM-768 de larga vida, derivado de una semilla de 64 bytes
 * (FIPS 203, determinista). El JSON producido por {@link KeyPair#toJSON} es
 * interoperable con el crate Rust: la misma semilla reconstruye el mismo par de
 * claves en ambos lenguajes.
 */
export class KeyPair {
  /**
   * @param {Uint8Array} seed  semilla secreta de 64 bytes; si se omite, se
   *   genera una aleatoria segura.
   */
  constructor(seed = randomBytes(64)) {
    if (seed.length !== 64) throw PqcError.invalidKey('semilla debe tener 64 bytes');
    this._seed = seed;
    const { publicKey, secretKey } = ml_kem768.keygen(seed);
    this._publicKey = publicKey;
    this._secretKey = secretKey;
  }

  /** Genera un par de claves nuevo. */
  static generate() {
    return new KeyPair();
  }

  /** Reconstruye un par de claves desde su semilla secreta de 64 bytes. */
  static fromSecretSeed(seed) {
    return new KeyPair(seed);
  }

  /** Semilla secreta de 64 bytes. **Tratar como clave privada.** */
  secretSeed() {
    return this._seed;
  }

  /** Semilla secreta en base64. */
  secretSeedB64() {
    return toB64(this._seed);
  }

  /** Clave publica (Uint8Array, 1184 bytes). */
  publicKey() {
    return this._publicKey;
  }

  /** Clave publica en base64. */
  publicKeyB64() {
    return toB64(this._publicKey);
  }

  /**
   * Serializa el par de claves a un objeto JSON (mismo formato que el crate
   * Rust). **`secret_seed` es material sensible**: protegelo como cualquier
   * clave privada.
   */
  toJSON() {
    return {
      secret_seed: toB64(this._seed),
      public_key: toB64(this._publicKey),
      algorithm: ALGORITHM,
      version: VERSION,
    };
  }

  /** Carga un par de claves desde el objeto/JSON producido por {@link toJSON}. */
  static fromJSON(json) {
    const obj = typeof json === 'string' ? JSON.parse(json) : json;
    if (!obj.secret_seed) throw PqcError.invalidKey('falta el campo secret_seed');
    let seed;
    try {
      seed = fromB64(obj.secret_seed);
    } catch (e) {
      throw PqcError.serialization(e.message);
    }
    return new KeyPair(seed);
  }

  /** Descifra un `Sealed` dirigido a esta clave. */
  open(sealed, aad = new Uint8Array(0)) {
    let kemCt, nonce, ciphertext;
    try {
      kemCt = fromB64(sealed.kem_ciphertext);
      nonce = fromB64(sealed.nonce);
      ciphertext = fromB64(sealed.ciphertext);
    } catch (e) {
      throw PqcError.serialization(e.message);
    }
    const kemSs = ml_kem768.decapsulate(kemCt, this._secretKey);
    const key = deriveKey(kemSs);
    try {
      const cipher = aad.length ? gcm(key, nonce, aad) : gcm(key, nonce);
      return cipher.decrypt(ciphertext);
    } catch (e) {
      throw PqcError.decryption(e.message);
    }
  }

  /**
   * Descifra y devuelve el resultado como cadena UTF-8 (atajo para el caso
   * comun de cifrar texto).
   * @param {object} sealed
   * @param {Uint8Array} [aad]
   * @returns {string}
   */
  openText(sealed, aad = new Uint8Array(0)) {
    return new TextDecoder().decode(this.open(sealed, aad));
  }
}

/**
 * Cifra `plaintext` hacia la clave publica del destinatario. El emisor no
 * necesita ninguna clave secreta.
 * @param {Uint8Array|string} recipientPublicKey  bytes (1184) o base64
 * @param {string|Uint8Array} plaintext
 * @param {Uint8Array} [aad]  datos asociados autenticados (no cifrados)
 * @returns {object} Sealed (claves snake_case, interoperable con Rust)
 */
export function seal(recipientPublicKey, plaintext, aad = new Uint8Array(0)) {
  const pk = typeof recipientPublicKey === 'string' ? fromB64(recipientPublicKey) : recipientPublicKey;
  if (pk.length !== PUBLIC_KEY_LEN) {
    throw PqcError.invalidKey(`clave publica debe tener ${PUBLIC_KEY_LEN} bytes, tiene ${pk.length}`);
  }
  const { cipherText: kemCt, sharedSecret: kemSs } = ml_kem768.encapsulate(pk);
  const key = deriveKey(kemSs);
  const nonce = randomBytes(12);
  let ciphertext;
  try {
    const cipher = aad.length ? gcm(key, nonce, aad) : gcm(key, nonce);
    ciphertext = cipher.encrypt(toBytes(plaintext));
  } catch (e) {
    throw PqcError.encryption(e.message);
  }
  return {
    kem_ciphertext: toB64(kemCt),
    nonce: toB64(nonce),
    ciphertext: toB64(ciphertext),
    algorithm: ALGORITHM,
    version: VERSION,
  };
}

/** Deriva AES-256 = SHA-256(kem_shared_secret || DOMAIN_TAG). */
function deriveKey(kemSs) {
  return sha256(concatBytes(kemSs, DOMAIN_TAG));
}

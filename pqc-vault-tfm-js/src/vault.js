// Modulo vault: cifrado hibrido de tres capas (BB84 -> ML-KEM-768 -> AES-256-GCM).
// Paridad funcional con vault.rs.

import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { gcm } from '@noble/ciphers/aes.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { Bb84, NoiseModel, DEFAULT_QUBITS, DEFAULT_THRESHOLD } from './qkd.js';
import { PqcError } from './errors.js';
import { toBytes, concatBytes, toB64, fromB64 } from './util.js';

const DOMAIN_TAG = new TextEncoder().encode('pqc-vault-hybrid-v1');
const ALGORITHM = 'BB84+ML-KEM-768+AES-256-GCM';
const VERSION = '1';

/**
 * Motor de cifrado hibrido. Cada instancia mantiene su par de claves ML-KEM-768.
 *
 * El objeto `Encrypted` devuelto usa claves snake_case (ciphertext, nonce,
 * kem_ciphertext, qkd_key, algorithm, qber, version) para interoperar con el
 * formato JSON del crate Rust.
 */
export class Vault {
  /**
   * @param {{numQubits?: number, noise?: NoiseModel, threshold?: number}} [config]
   * @param {Uint8Array} [seed]  semilla secreta de 64 bytes; si se omite, se
   *   genera una aleatoria segura (exportable luego con secretSeed()).
   */
  constructor(config = {}, seed = randomBytes(64)) {
    this.config = {
      numQubits: config.numQubits ?? DEFAULT_QUBITS,
      noise: config.noise ?? NoiseModel.perfect(),
      threshold: config.threshold ?? DEFAULT_THRESHOLD,
    };
    if (seed.length !== 64) throw PqcError.invalidKey('semilla debe tener 64 bytes');
    this._seed = seed;
    const { publicKey, secretKey } = ml_kem768.keygen(seed);
    this._publicKey = publicKey;
    this._secretKey = secretKey;
  }

  /**
   * Reconstruye un Vault desde su semilla secreta de 64 bytes, recuperando el
   * mismo par de claves: los datos cifrados en sesiones anteriores siguen
   * siendo descifrables.
   */
  static fromSecretSeed(seed, config = {}) {
    return new Vault(config, seed);
  }

  /** Carga un Vault desde su semilla secreta en base64. */
  static fromSecretSeedB64(seedB64, config = {}) {
    return new Vault(config, fromB64(seedB64));
  }

  /** Semilla secreta de 64 bytes. **Tratar como clave privada.** */
  secretSeed() {
    return this._seed;
  }

  /** Semilla secreta en base64. */
  secretSeedB64() {
    return toB64(this._seed);
  }

  /**
   * Cifra datos ejecutando el pipeline hibrido completo.
   * @param {string|Uint8Array} plaintext
   * @returns {object} Encrypted (serializable con JSON.stringify)
   * @throws {PqcError} QKD_COMPROMISED si BB84 detecta espionaje.
   */
  encrypt(plaintext) {
    const data = toBytes(plaintext);

    // Capa 1: BB84.
    const qkd = new Bb84(this.config.numQubits)
      .noise(this.config.noise)
      .threshold(this.config.threshold)
      .run();

    // Capa 2: encapsulamiento ML-KEM-768.
    const { cipherText: kemCt, sharedSecret: kemSs } = ml_kem768.encapsulate(this._publicKey);

    // Capa 3: derivacion de clave + AES-256-GCM.
    const aesKey = deriveKey(qkd.sharedKey, kemSs);
    const nonce = randomBytes(12);
    let ciphertext;
    try {
      ciphertext = gcm(aesKey, nonce).encrypt(data);
    } catch (e) {
      throw PqcError.encryption(e.message);
    }

    return {
      ciphertext: toB64(ciphertext),
      nonce: toB64(nonce),
      kem_ciphertext: toB64(kemCt),
      qkd_key: toB64(qkd.sharedKey),
      algorithm: ALGORITHM,
      qber: qkd.qber,
      version: VERSION,
    };
  }

  /**
   * Descifra un objeto Encrypted invirtiendo el pipeline. Verifica el tag GCM.
   * @param {object} enc
   * @returns {Uint8Array}
   * @throws {PqcError} DECRYPTION si la autenticacion falla.
   */
  decrypt(enc) {
    let qkdKey, nonce, kemCt, ciphertext;
    try {
      qkdKey = fromB64(enc.qkd_key);
      nonce = fromB64(enc.nonce);
      kemCt = fromB64(enc.kem_ciphertext);
      ciphertext = fromB64(enc.ciphertext);
    } catch (e) {
      throw PqcError.serialization(e.message);
    }

    const kemSs = ml_kem768.decapsulate(kemCt, this._secretKey);
    const aesKey = deriveKey(qkdKey, kemSs);
    try {
      return gcm(aesKey, nonce).decrypt(ciphertext);
    } catch (e) {
      throw PqcError.decryption(e.message);
    }
  }

  /**
   * Descifra y devuelve el resultado como cadena UTF-8 (atajo para el caso
   * comun de cifrar texto).
   * @param {object} enc
   * @returns {string}
   */
  decryptText(enc) {
    return new TextDecoder().decode(this.decrypt(enc));
  }
}

/** Deriva AES-256 = SHA-256(qkd_key || kem_shared_secret || DOMAIN_TAG). */
function deriveKey(qkdKey, kemSs) {
  return sha256(concatBytes(qkdKey, kemSs, DOMAIN_TAG));
}

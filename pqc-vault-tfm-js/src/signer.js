// Modulo signer: firma digital ML-DSA-65 (FIPS 204) con verificacion previa
// opcional del canal QKD. Paridad funcional con signer.rs.

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { Bb84, NoiseModel, DEFAULT_QUBITS, DEFAULT_THRESHOLD } from './qkd.js';
import { PqcError } from './errors.js';
import { toBytes, toB64, fromB64 } from './util.js';

const ALGORITHM = 'ML-DSA-65';
const VERSION = '1';

/**
 * Motor de firma digital. Cada instancia mantiene un par de claves ML-DSA-65.
 *
 * El objeto `Signed` usa claves snake_case (signature, public_key, qber,
 * algorithm, version) para interoperar con el formato JSON del crate Rust.
 */
export class Signer {
  /**
   * @param {object} [config]  { numQubits, noise, threshold }
   * @param {Uint8Array} [seed]  semilla secreta de 32 bytes; si se omite, se
   *   genera una aleatoria segura (permite exportarla luego con secretSeed()).
   */
  constructor(config = {}, seed = randomBytes(32)) {
    this.config = {
      numQubits: config.numQubits ?? DEFAULT_QUBITS,
      noise: config.noise ?? NoiseModel.perfect(),
      threshold: config.threshold ?? DEFAULT_THRESHOLD,
    };
    if (seed.length !== 32) throw PqcError.invalidKey('semilla debe tener 32 bytes');
    this._seed = seed;
    const { publicKey, secretKey } = ml_dsa65.keygen(seed);
    this._publicKey = publicKey;
    this._secretKey = secretKey;
  }

  /**
   * Reconstruye un firmante a partir de su semilla secreta de 32 bytes,
   * recuperando el mismo par de claves (identidad estable).
   */
  static fromSecretSeed(seed, config = {}) {
    return new Signer(config, seed);
  }

  /** Carga un firmante desde su semilla secreta en base64. */
  static fromSecretSeedB64(seedB64, config = {}) {
    return new Signer(config, fromB64(seedB64));
  }

  /** Semilla secreta de 32 bytes. **Tratar como clave privada.** */
  secretSeed() {
    return this._seed;
  }

  /** Semilla secreta en base64. */
  secretSeedB64() {
    return toB64(this._seed);
  }

  /** Clave publica (Uint8Array, 1952 bytes). */
  publicKey() {
    return this._publicKey;
  }

  /** Clave publica en base64. */
  publicKeyB64() {
    return toB64(this._publicKey);
  }

  /**
   * Firma de alta garantia: ejecuta BB84 antes de firmar. Si el QBER supera el
   * umbral, se rechaza (QKD_COMPROMISED).
   * @param {string|Uint8Array} message
   * @returns {object} Signed
   */
  sign(message) {
    const msg = toBytes(message);
    const qkd = new Bb84(this.config.numQubits)
      .noise(this.config.noise)
      .threshold(this.config.threshold)
      .run();
    const sig = ml_dsa65.sign(msg, this._secretKey);
    return this._buildSigned(sig, qkd.qber);
  }

  /**
   * Firma directa sin verificacion de canal, para operaciones en lote.
   * @param {string|Uint8Array} message
   * @returns {object} Signed
   */
  signRaw(message) {
    const sig = ml_dsa65.sign(toBytes(message), this._secretKey);
    return this._buildSigned(sig, null);
  }

  /**
   * Verifica una firma con la clave publica de esta instancia.
   * @param {string|Uint8Array} message
   * @param {object} signed
   * @returns {boolean}
   */
  verify(message, signed) {
    const sig = fromB64(signed.signature);
    return ml_dsa65.verify(sig, toBytes(message), this._publicKey);
  }

  /**
   * Verificacion independiente con solo la clave publica y la firma (base64):
   * reproduce el modelo de validacion de blockchain.
   */
  static verifyStandalone(message, publicKeyB64, signatureB64) {
    let pk, sig;
    try {
      pk = fromB64(publicKeyB64);
      sig = fromB64(signatureB64);
    } catch (e) {
      throw PqcError.serialization(e.message);
    }
    if (pk.length !== 1952) throw PqcError.invalidKey('clave publica con tamano invalido');
    return ml_dsa65.verify(sig, toBytes(message), pk);
  }

  /** Verifica un objeto Signed usando su clave publica embebida. */
  static verifySigned(message, signed) {
    return Signer.verifyStandalone(message, signed.public_key, signed.signature);
  }

  _buildSigned(sig, qber) {
    return {
      signature: toB64(sig),
      public_key: this.publicKeyB64(),
      qber,
      algorithm: ALGORITHM,
      version: VERSION,
    };
  }
}

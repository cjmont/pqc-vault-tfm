// Modulo qkd: simulacion del protocolo BB84 en JavaScript puro.
// Paridad funcional con qkd.rs del crate Rust.

import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { PqcError } from './errors.js';

/** Numero de qubits por defecto. */
export const DEFAULT_QUBITS = 2000;
/** Umbral de QBER por defecto (cota de seguridad teorica ~11%). */
export const DEFAULT_THRESHOLD = 0.11;
/** Fraccion de bits tamizados reservada para estimar el QBER. */
const QBER_SAMPLE_FRACTION = 0.25;

// Bases conjugadas: 0 = rectilinea, 1 = diagonal.

/**
 * Modelo de canal cuantico. Separa el ruido benigno del canal de la actividad
 * de un eventual espia (Eve).
 */
export class NoiseModel {
  /**
   * @param {number} bitFlipProbability  ruido intrinseco del canal
   * @param {number} eavesdropProbability  intensidad de interceptacion de Eve
   */
  constructor(bitFlipProbability = 0, eavesdropProbability = 0) {
    this.bitFlipProbability = clamp01(bitFlipProbability);
    this.eavesdropProbability = clamp01(eavesdropProbability);
  }

  /** Canal ideal (sin ruido ni espia). */
  static perfect() {
    return new NoiseModel(0, 0);
  }
  /** Canal con ruido benigno de probabilidad `p`. */
  static noisy(p) {
    return new NoiseModel(p, 0);
  }
  /** Canal con un espia que intercepta una fraccion `p` de los qubits. */
  static withEavesdropper(p) {
    return new NoiseModel(0, p);
  }
}

/**
 * Constructor (builder) del protocolo BB84, espejo de la API de Rust:
 *   new Bb84(2000).noise(NoiseModel.noisy(0.03)).threshold(0.11).run()
 */
export class Bb84 {
  constructor(numQubits = DEFAULT_QUBITS) {
    this.numQubits = numQubits;
    this._noise = NoiseModel.perfect();
    this._threshold = DEFAULT_THRESHOLD;
  }

  noise(noiseModel) {
    this._noise = noiseModel;
    return this;
  }

  threshold(t) {
    this._threshold = clamp01(t);
    return this;
  }

  /**
   * Ejecuta las siete fases del protocolo.
   * @returns {{sharedKey: Uint8Array, qber: number, eavesdropperDetected: boolean, siftedBits: number, sampleBits: number}}
   * @throws {PqcError} QKD_COMPROMISED si el QBER supera el umbral.
   */
  run() {
    return runBb84({
      numQubits: this.numQubits,
      noise: this._noise,
      threshold: this._threshold,
    });
  }
}

/**
 * Ejecucion funcional del protocolo BB84.
 * @param {{numQubits?: number, noise?: NoiseModel, threshold?: number}} [opts]
 */
export function runBb84({
  numQubits = DEFAULT_QUBITS,
  noise = NoiseModel.perfect(),
  threshold = DEFAULT_THRESHOLD,
} = {}) {
  const n = numQubits;

  // Fase 1: preparacion (Alice).
  const aliceBits = randomBits(n);
  const aliceBases = randomBits(n);

  // Fases 2-3: transmision (ruido/Eve) y medicion (Bob).
  const bobBases = randomBits(n);
  const eveBases = randomBits(n);
  const eveBits = randomBits(n);
  const bobRandom = randomBits(n);
  const channelFlip = randomProbabilities(n);
  const eveIntercept = randomProbabilities(n);

  const bobBits = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    let effBit = aliceBits[i];
    let effBasis = aliceBases[i];
    if (eveIntercept[i] < noise.eavesdropProbability) {
      if (eveBases[i] === aliceBases[i]) {
        effBit = aliceBits[i];
        effBasis = aliceBases[i];
      } else {
        effBit = eveBits[i];
        effBasis = eveBases[i];
      }
    }
    let measured = bobBases[i] === effBasis ? effBit : bobRandom[i];
    if (channelFlip[i] < noise.bitFlipProbability) measured ^= 1;
    bobBits[i] = measured;
  }

  // Fase 4: sifting.
  const sifted = [];
  for (let i = 0; i < n; i++) {
    if (aliceBases[i] === bobBases[i]) sifted.push([aliceBits[i], bobBits[i]]);
  }
  const siftedBits = sifted.length;

  // Fase 5: estimacion del QBER.
  const sampleSize = Math.floor(siftedBits * QBER_SAMPLE_FRACTION);
  let qber = 0;
  if (sampleSize > 0) {
    let mismatches = 0;
    for (let i = 0; i < sampleSize; i++) if (sifted[i][0] !== sifted[i][1]) mismatches++;
    qber = mismatches / sampleSize;
  }
  const eavesdropperDetected = qber > threshold;

  // RF6: abortar si el canal esta comprometido.
  if (eavesdropperDetected) throw PqcError.qkdCompromised(qber, threshold);

  // Fases 6-7: amplificacion de privacidad con SHA-256.
  const remaining = new Uint8Array(siftedBits - sampleSize);
  for (let i = sampleSize; i < siftedBits; i++) remaining[i - sampleSize] = sifted[i][0];
  if (remaining.length < 256) throw PqcError.qkdInsufficientBits(remaining.length, 256);

  const sharedKey = sha256(remaining); // 32 bytes

  return { sharedKey, qber, eavesdropperDetected, siftedBits, sampleBits: sampleSize };
}

// --- utilidades de aleatoriedad criptografica (CSPRNG) ----------------------

function randomBits(n) {
  const bytes = randomBytes(n);
  const bits = new Uint8Array(n);
  for (let i = 0; i < n; i++) bits[i] = bytes[i] & 1;
  return bits;
}

function randomProbabilities(n) {
  const bytes = randomBytes(n * 2);
  const out = new Float64Array(n);
  for (let i = 0; i < n; i++) {
    const v = bytes[2 * i] | (bytes[2 * i + 1] << 8);
    out[i] = v / 65535;
  }
  return out;
}

function clamp01(x) {
  return Math.min(1, Math.max(0, x));
}

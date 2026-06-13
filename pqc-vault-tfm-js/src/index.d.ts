// Type definitions for pqc-vault-tfm
// Hybrid post-quantum encryption (BB84 + ML-KEM-768 + AES-256-GCM) and
// ML-DSA-65 digital signatures.

/** Input accepted wherever a message/plaintext is expected. */
export type ByteInput = string | Uint8Array;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export declare const ErrorCode: Readonly<{
  QKD_COMPROMISED: 'QKD_COMPROMISED';
  QKD_INSUFFICIENT_BITS: 'QKD_INSUFFICIENT_BITS';
  ENCRYPTION: 'ENCRYPTION';
  DECRYPTION: 'DECRYPTION';
  SIGNING: 'SIGNING';
  VERIFICATION: 'VERIFICATION';
  INVALID_KEY: 'INVALID_KEY';
  SERIALIZATION: 'SERIALIZATION';
}>;

export type ErrorCodeValue = (typeof ErrorCode)[keyof typeof ErrorCode];

/**
 * Unified library error. Inspect `code` to distinguish QKD channel compromise,
 * encryption/decryption failures, signature failures, etc.
 */
export declare class PqcError extends Error {
  code: ErrorCodeValue;
  details: { qber?: number; threshold?: number; available?: number; needed?: number };
}

// ---------------------------------------------------------------------------
// BB84 (QKD simulation)
// ---------------------------------------------------------------------------

/** Default number of qubits per BB84 run (2000). */
export declare const DEFAULT_QUBITS: number;
/** Default QBER abort threshold (0.11, the BB84 theoretical security bound). */
export declare const DEFAULT_THRESHOLD: number;

/** Quantum-channel model: benign noise vs. active eavesdropper (Eve). */
export declare class NoiseModel {
  bitFlipProbability: number;
  eavesdropProbability: number;
  constructor(bitFlipProbability?: number, eavesdropProbability?: number);
  /** Ideal channel: no noise, no eavesdropper. */
  static perfect(): NoiseModel;
  /** Channel with benign bit-flip noise of probability `p`. */
  static noisy(p: number): NoiseModel;
  /** Channel with an eavesdropper intercepting a fraction `p` of qubits. */
  static withEavesdropper(p: number): NoiseModel;
}

export interface Bb84Result {
  /** 32-byte shared key distilled via SHA-256 privacy amplification. */
  sharedKey: Uint8Array;
  /** Observed quantum bit error rate in the verification sample. */
  qber: number;
  eavesdropperDetected: boolean;
  siftedBits: number;
  sampleBits: number;
}

/**
 * BB84 protocol builder:
 * `new Bb84(2000).noise(NoiseModel.noisy(0.03)).threshold(0.11).run()`.
 * `run()` throws a PqcError with code QKD_COMPROMISED when QBER > threshold.
 */
export declare class Bb84 {
  constructor(numQubits?: number);
  noise(noiseModel: NoiseModel): this;
  threshold(t: number): this;
  run(): Bb84Result;
}

export declare function runBb84(opts?: {
  numQubits?: number;
  noise?: NoiseModel;
  threshold?: number;
}): Bb84Result;

// ---------------------------------------------------------------------------
// pke: production-oriented public-key encryption (ML-KEM-768 + AES-256-GCM)
// ---------------------------------------------------------------------------

/** Encrypted blob produced by seal(). Contains no keys. JSON-serializable. */
export interface Sealed {
  /** ML-KEM-768 encapsulation ciphertext (1088 bytes), base64. */
  kem_ciphertext: string;
  /** 12-byte AES-256-GCM nonce, base64. */
  nonce: string;
  /** AES-256-GCM ciphertext incl. 128-bit tag, base64. */
  ciphertext: string;
  algorithm: string;
  version: string;
}

/** Persistent JSON form of a KeyPair. `secret_seed` is sensitive material. */
export interface KeyPairJson {
  secret_seed: string;
  public_key: string;
  algorithm: string;
  version: string;
}

/**
 * Long-lived ML-KEM-768 key pair, deterministically derived from a 64-byte
 * seed (FIPS 203). The JSON form is interoperable with the Rust crate: the
 * same seed rebuilds the same key pair in both languages.
 */
export declare class KeyPair {
  constructor(seed?: Uint8Array);
  static generate(): KeyPair;
  static fromSecretSeed(seed: Uint8Array): KeyPair;
  static fromJSON(json: string | KeyPairJson): KeyPair;
  /** 64-byte secret seed. Treat as a private key. */
  secretSeed(): Uint8Array;
  secretSeedB64(): string;
  /** 1184-byte ML-KEM-768 public key. */
  publicKey(): Uint8Array;
  publicKeyB64(): string;
  toJSON(): KeyPairJson;
  /** Decrypt a Sealed blob addressed to this key. */
  open(sealed: Sealed, aad?: Uint8Array): Uint8Array;
  /** Decrypt and decode as UTF-8 text. */
  openText(sealed: Sealed, aad?: Uint8Array): string;
}

/**
 * Encrypt toward a recipient's public key (raw bytes or base64). The sender
 * needs no secret of their own.
 */
export declare function seal(
  recipientPublicKey: Uint8Array | string,
  plaintext: ByteInput,
  aad?: Uint8Array,
): Sealed;

// ---------------------------------------------------------------------------
// Vault: thesis QKD + PQC reference pipeline (BB84 -> ML-KEM-768 -> AES-GCM)
// ---------------------------------------------------------------------------

/** Encrypted blob produced by Vault.encrypt(). JSON-serializable. */
export interface Encrypted {
  ciphertext: string;
  nonce: string;
  kem_ciphertext: string;
  qkd_key: string;
  algorithm: string;
  qber: number;
  version: string;
}

export interface VaultConfig {
  numQubits?: number;
  noise?: NoiseModel;
  threshold?: number;
}

/**
 * Three-layer hybrid encryption engine (reference implementation of the thesis
 * QKD + PQC pipeline). Key pair persists via a 64-byte seed.
 */
export declare class Vault {
  config: Required<VaultConfig>;
  constructor(config?: VaultConfig, seed?: Uint8Array);
  static fromSecretSeed(seed: Uint8Array, config?: VaultConfig): Vault;
  static fromSecretSeedB64(seedB64: string, config?: VaultConfig): Vault;
  /** 64-byte secret seed. Treat as a private key. */
  secretSeed(): Uint8Array;
  secretSeedB64(): string;
  /** Runs BB84 -> ML-KEM-768 -> AES-256-GCM. Throws QKD_COMPROMISED on eavesdropping. */
  encrypt(plaintext: ByteInput): Encrypted;
  decrypt(enc: Encrypted): Uint8Array;
  /** Decrypt and decode as UTF-8 text. */
  decryptText(enc: Encrypted): string;
}

// ---------------------------------------------------------------------------
// Signer: ML-DSA-65 digital signatures (FIPS 204)
// ---------------------------------------------------------------------------

/** Signature blob produced by Signer. JSON-serializable, self-contained. */
export interface Signed {
  /** ML-DSA-65 signature (3309 bytes), base64. */
  signature: string;
  /** ML-DSA-65 public key (1952 bytes), base64. */
  public_key: string;
  /** QBER of the pre-signing QKD channel check (null for signRaw). */
  qber: number | null;
  algorithm: string;
  version: string;
}

export interface SignerConfig {
  numQubits?: number;
  noise?: NoiseModel;
  threshold?: number;
}

/**
 * ML-DSA-65 signing engine. Identity persists via a 32-byte seed (FIPS 204,
 * interoperable with the Rust crate).
 */
export declare class Signer {
  config: Required<SignerConfig>;
  constructor(config?: SignerConfig, seed?: Uint8Array);
  static fromSecretSeed(seed: Uint8Array, config?: SignerConfig): Signer;
  static fromSecretSeedB64(seedB64: string, config?: SignerConfig): Signer;
  /** 32-byte secret seed. Treat as a private key. */
  secretSeed(): Uint8Array;
  secretSeedB64(): string;
  /** 1952-byte ML-DSA-65 public key. */
  publicKey(): Uint8Array;
  publicKeyB64(): string;
  /** High-assurance signature: runs BB84 before signing. */
  sign(message: ByteInput): Signed;
  /** Direct signature without QKD channel check (batch operations). */
  signRaw(message: ByteInput): Signed;
  /** Verify with this instance's public key. */
  verify(message: ByteInput, signed: Signed): boolean;
  /** Verify with only a public key + signature (blockchain validation model). */
  static verifyStandalone(message: ByteInput, publicKeyB64: string, signatureB64: string): boolean;
  /** Verify a Signed blob using its embedded public key. */
  static verifySigned(message: ByteInput, signed: Signed): boolean;
}

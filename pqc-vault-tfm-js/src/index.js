// pqc-vault-tfm: libreria de cifrado hibrido post-cuantico y firma digital.
//
// BB84 (QKD simulado) + ML-KEM-768 (FIPS 203) + ML-DSA-65 (FIPS 204) + AES-256-GCM.
//
// Trabajo Fin de Master (Master Universitario en Computacion Cuantica, UNIR)
// por Carlos Julio Montano Rivera.

export { Bb84, NoiseModel, runBb84, DEFAULT_QUBITS, DEFAULT_THRESHOLD } from './qkd.js';
// Cifrado de clave publica orientado a produccion (recomendado para datos reales).
export { KeyPair, seal } from './pke.js';
// Demostrador academico del pipeline QKD del TFM (la capa BB84 es simulada).
export { Vault } from './vault.js';
export { Signer } from './signer.js';
export { PqcError, ErrorCode } from './errors.js';

/* pqc_vault.h — C ABI for pqc-vault-tfm
 *
 * Post-quantum encryption (ML-KEM-768 + AES-256-GCM, FIPS 203) and digital
 * signatures (ML-DSA-65, FIPS 204), with a BB84 QKD simulation.
 *
 * ABI conventions:
 *   - Every function returns a malloc'd UTF-8 string holding a JSON envelope:
 *       {"ok": <result>}   on success
 *       {"err": "<message>"} on failure
 *   - Every returned string MUST be released with pqc_free() exactly once.
 *   - All string parameters are NUL-terminated UTF-8.
 *   - Thread-safe: no global state; call from any thread.
 */
#ifndef PQC_VAULT_H
#define PQC_VAULT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Release a string returned by any function below. NULL is a safe no-op. */
void  pqc_free(char *ptr);

/* {"ok":"<version>"} */
char *pqc_version(void);

/* --- Public-key encryption (ML-KEM-768 + AES-256-GCM) ------------------- */

/* Generate a key pair. {"ok":{"secret_seed":"…","public_key":"…",…}}
 * The secret_seed field is sensitive: store it like a private key. */
char *pqc_keypair_generate(void);

/* {"ok":"<public key, base64>"} */
char *pqc_keypair_public_key(const char *keypair_json);

/* Encrypt UTF-8 plaintext toward a base64 public key.
 * {"ok":{Sealed JSON}} — the blob contains no keys. */
char *pqc_seal(const char *recipient_public_key_b64, const char *plaintext);

/* Decrypt a Sealed JSON with a KeyPair JSON. {"ok":"<plaintext>"} */
char *pqc_open(const char *keypair_json, const char *sealed_json);

/* --- Digital signatures (ML-DSA-65) -------------------------------------- */

/* New signing identity. {"ok":"<32-byte seed, base64>"} — sensitive. */
char *pqc_signer_generate(void);

/* {"ok":"<public key, base64>"} */
char *pqc_signer_public_key(const char *seed_b64);

/* Sign a UTF-8 message. {"ok":{Signed JSON}} (self-contained: includes the
 * public key, so anyone can verify). */
char *pqc_sign(const char *seed_b64, const char *message);

/* Verify a Signed JSON against a message. {"ok":true|false} */
char *pqc_verify(const char *message, const char *signed_json);

/* --- BB84 QKD simulation -------------------------------------------------- */

/* Run the BB84 protocol.
 * {"ok":{"qber":…,"sifted_bits":…,"sample_bits":…,"shared_key_b64":"…"}}
 * or {"err":"…"} when QBER exceeds the threshold (eavesdropping detected). */
char *pqc_bb84(uint32_t num_qubits,
               double   bit_flip_probability,
               double   eavesdrop_probability,
               double   threshold);

#ifdef __cplusplus
}
#endif

#endif /* PQC_VAULT_H */

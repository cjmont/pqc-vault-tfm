// Tests con el runner integrado de Node (node --test).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Bb84, NoiseModel, Vault, Signer, PqcError, ErrorCode } from '../src/index.js';

test('BB84 canal ideal produce clave de 256 bits', () => {
  const r = new Bb84(2000).run();
  assert.equal(r.sharedKey.length, 32);
  assert.equal(r.eavesdropperDetected, false);
  assert.ok(r.qber <= 0.11);
});

test('BB84 ruido benigno no dispara falso positivo', () => {
  const r = new Bb84(2000).noise(NoiseModel.noisy(0.02)).threshold(0.11).run();
  assert.equal(r.eavesdropperDetected, false);
});

test('BB84 espia activo es detectado y aborta', () => {
  assert.throws(
    () => new Bb84(2000).noise(NoiseModel.withEavesdropper(1.0)).threshold(0.11).run(),
    (e) => e instanceof PqcError && e.code === ErrorCode.QKD_COMPROMISED && e.details.qber > e.details.threshold,
  );
});

test('Vault cifra y descifra (roundtrip)', () => {
  const vault = new Vault();
  const enc = vault.encrypt('datos financieros sensibles');
  const dec = new TextDecoder().decode(vault.decrypt(enc));
  assert.equal(dec, 'datos financieros sensibles');
});

test('Vault kem_ciphertext tiene 1088 bytes', () => {
  const vault = new Vault();
  const enc = vault.encrypt('x');
  assert.equal(Buffer.from(enc.kem_ciphertext, 'base64').length, 1088);
});

test('Vault Encrypted es JSON-serializable con claves snake_case', () => {
  const vault = new Vault();
  const enc = vault.encrypt('persistible');
  const json = JSON.stringify(enc);
  const back = JSON.parse(json);
  assert.deepEqual(Object.keys(back).sort(), [
    'algorithm', 'ciphertext', 'kem_ciphertext', 'nonce', 'qber', 'qkd_key', 'version',
  ]);
  const dec = new TextDecoder().decode(vault.decrypt(back));
  assert.equal(dec, 'persistible');
});

test('Vault descifrado falla con ciphertext manipulado', () => {
  const vault = new Vault();
  const enc = vault.encrypt('intacto');
  enc.ciphertext = Buffer.from(Buffer.from(enc.ciphertext, 'base64').map((b, i) => (i === 0 ? b ^ 0xff : b))).toString('base64');
  assert.throws(() => vault.decrypt(enc), (e) => e.code === ErrorCode.DECRYPTION);
});

test('Vault aborta bajo espionaje', () => {
  const vault = new Vault({ noise: NoiseModel.withEavesdropper(1.0) });
  assert.throws(() => vault.encrypt('secreto'), (e) => e.code === ErrorCode.QKD_COMPROMISED);
});

test('Vault: persistencia por semilla descifra datos antiguos', () => {
  const vault = new Vault();
  const enc = vault.encrypt('dato de la sesion anterior');
  const seedB64 = vault.secretSeedB64();

  // Nueva instancia (p. ej. tras reiniciar la app) recuperada desde la semilla.
  const vault2 = Vault.fromSecretSeedB64(seedB64);
  assert.equal(vault2.decryptText(enc), 'dato de la sesion anterior');
});

test('Vault: decryptText devuelve cadena UTF-8 directamente', () => {
  const vault = new Vault();
  const enc = vault.encrypt('texto plano');
  assert.equal(vault.decryptText(enc), 'texto plano');
});

test('Signer firma y verifica', () => {
  const signer = new Signer();
  const signed = signer.signRaw('bloque #1');
  assert.ok(signer.verify('bloque #1', signed));
});

test('Signer verificacion independiente (modelo blockchain)', () => {
  const signer = new Signer();
  const signed = signer.signRaw('transaccion');
  assert.ok(Signer.verifySigned('transaccion', signed));
});

test('Signer rechaza mensaje manipulado', () => {
  const signer = new Signer();
  const signed = signer.signRaw('original');
  assert.equal(Signer.verifySigned('manipulado', signed), false);
});

test('Signer firma y pubkey tienen tamanos FIPS 204', () => {
  const signer = new Signer();
  const signed = signer.signRaw('x');
  assert.equal(Buffer.from(signed.signature, 'base64').length, 3309);
  assert.equal(Buffer.from(signed.public_key, 'base64').length, 1952);
});

test('Signer sign() incluye qber del canal QKD', () => {
  const signer = new Signer();
  const signed = signer.sign('alta garantia');
  assert.equal(typeof signed.qber, 'number');
  assert.ok(Signer.verifySigned('alta garantia', signed));
});

// Tests del modulo pke (cifrado de clave publica orientado a produccion).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { KeyPair, seal, Signer, PqcError, ErrorCode } from '../src/index.js';

const dec = (u8) => new TextDecoder().decode(u8);

test('Alice cifra hacia Bob y solo Bob abre', () => {
  const bob = KeyPair.generate();
  const sealed = seal(bob.publicKeyB64(), 'mensaje para Bob'); // emisor sin secretos
  assert.equal(dec(bob.open(sealed)), 'mensaje para Bob');
});

test('un tercero no puede abrir', () => {
  const bob = KeyPair.generate();
  const carol = KeyPair.generate();
  const sealed = seal(bob.publicKey(), 'secreto');
  assert.throws(() => carol.open(sealed), (e) => e.code === ErrorCode.DECRYPTION);
});

test('persistencia roundtrip mantiene la identidad', () => {
  const bob = KeyPair.generate();
  const pkBefore = bob.publicKeyB64();
  const sealed = seal(bob.publicKey(), 'persistente');

  const json = JSON.stringify(bob.toJSON());
  const bob2 = KeyPair.fromJSON(json);

  assert.equal(bob2.publicKeyB64(), pkBefore);
  assert.equal(dec(bob2.open(sealed)), 'persistente');
});

test('Sealed no contiene ninguna clave', () => {
  const bob = KeyPair.generate();
  const sealed = seal(bob.publicKey(), 'x');
  const json = JSON.stringify(sealed);
  assert.ok(!json.includes('qkd_key'));
  assert.ok(!json.includes('secret'));
  assert.ok(!json.includes('public_key'));
  assert.deepEqual(Object.keys(sealed).sort(), ['algorithm', 'ciphertext', 'kem_ciphertext', 'nonce', 'version']);
});

test('tamanos FIPS del blob', () => {
  const bob = KeyPair.generate();
  assert.equal(bob.publicKey().length, 1184);
  const sealed = seal(bob.publicKey(), 'x');
  assert.equal(Buffer.from(sealed.kem_ciphertext, 'base64').length, 1088);
});

test('AAD debe coincidir', () => {
  const bob = KeyPair.generate();
  const aad = new TextEncoder().encode('contexto-v1');
  const sealed = seal(bob.publicKey(), 'datos', aad);
  assert.equal(dec(bob.open(sealed, aad)), 'datos');
  assert.throws(() => bob.open(sealed, new TextEncoder().encode('otro')));
});

test('clave publica de tamano invalido es rechazada', () => {
  assert.throws(() => seal(new Uint8Array(10), 'x'), (e) => e instanceof PqcError && e.code === ErrorCode.INVALID_KEY);
});

test('KeyPair: semilla de 64 bytes reconstruye el par', () => {
  const kp = KeyPair.generate();
  const kp2 = KeyPair.fromSecretSeed(kp.secretSeed());
  assert.deepEqual(kp2.publicKey(), kp.publicKey());
});

test('KeyPair: el JSON usa secret_seed (formato interoperable con Rust)', () => {
  const kp = KeyPair.generate();
  const json = kp.toJSON();
  assert.ok(json.secret_seed, 'debe exponer secret_seed');
  assert.equal(Buffer.from(json.secret_seed, 'base64').length, 64);
  assert.ok(!('secret_key' in json), 'no debe exponer la clave expandida');
});

test('openText devuelve cadena UTF-8 directamente', () => {
  const bob = KeyPair.generate();
  const sealed = seal(bob.publicKey(), 'texto con acentos: cifrado cuántico');
  assert.equal(bob.openText(sealed), 'texto con acentos: cifrado cuántico');
});

test('Signer: persistencia por semilla mantiene identidad', () => {
  const signer = new Signer();
  const seed = signer.secretSeed();
  assert.equal(seed.length, 32);
  const signed = signer.signRaw('identidad estable');

  const signer2 = Signer.fromSecretSeed(seed);
  assert.deepEqual(signer2.publicKey(), signer.publicKey());
  assert.ok(signer2.verify('identidad estable', signed));
});

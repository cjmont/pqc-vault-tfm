// Demostracion end-to-end de pqc-vault-tfm (Node).
// Ejecutar con: node examples/demo.js
import { Bb84, NoiseModel, Vault, Signer, KeyPair, seal } from '../src/index.js';

console.log('== pqc-vault-tfm (Node) : demostracion ==\n');

// 1) BB84 sobre canal con ruido benigno.
console.log('[1] BB84 sobre canal con ruido (3%)');
const qkd = new Bb84(2000).noise(NoiseModel.noisy(0.03)).threshold(0.11).run();
console.log(`    QBER = ${qkd.qber.toFixed(4)}`);
console.log(`    bits tamizados = ${qkd.siftedBits}`);
console.log(`    clave compartida = ${qkd.sharedKey.length} bytes\n`);

// 2) BB84 bajo espionaje -> aborta.
console.log('[2] BB84 con espia activo (intercepta 100%)');
try {
  new Bb84(2000).noise(NoiseModel.withEavesdropper(1.0)).threshold(0.11).run();
  console.log('    (inesperado) no se detecto el espia');
} catch (e) {
  console.log(`    espia detectado y abortado: ${e.message}\n`);
}

// 3) Cifrado hibrido de tres capas.
console.log('[3] Cifrado hibrido Vault (BB84 + ML-KEM-768 + AES-256-GCM)');
const vault = new Vault({ noise: NoiseModel.noisy(0.02) });
const mensaje = 'Transferencia: 1000 EUR a IBAN ES00...';
const enc = vault.encrypt(mensaje);
console.log(`    algoritmo  = ${enc.algorithm}`);
console.log(`    kem_ct     = ${Buffer.from(enc.kem_ciphertext, 'base64').length} bytes`);
const dec = new TextDecoder().decode(vault.decrypt(enc));
console.log(`    descifrado OK = ${dec === mensaje}\n`);

// 4) JSON.
console.log('[4] Serializacion JSON del objeto Encrypted');
console.log(`    longitud JSON = ${JSON.stringify(enc).length} bytes\n`);

// 5) Firma digital.
console.log('[5] Firma digital ML-DSA-65 (Signer)');
const signer = new Signer();
const bloque = 'bloque #128: hash=0xabcd...';
const firma = signer.signRaw(bloque);
console.log(`    firma  = ${Buffer.from(firma.signature, 'base64').length} bytes`);
console.log(`    pubkey = ${Buffer.from(firma.public_key, 'base64').length} bytes`);
console.log(`    verificacion independiente = ${Signer.verifySigned(bloque, firma)}`);
console.log(`    verificacion manipulada    = ${Signer.verifySigned('bloque #128: hash=0xMALO', firma)} (debe ser false)\n`);

// 6) Cifrado de clave publica orientado a produccion (modulo pke).
console.log('[6] PKE produccion: Alice cifra hacia la clave publica de Bob');
const bob = KeyPair.generate();
const sealed = seal(bob.publicKey(), 'datos para Bob');
console.log(`    Sealed sin claves embebidas; kem_ct = ${Buffer.from(sealed.kem_ciphertext, 'base64').length} bytes`);
console.log(`    Bob descifra OK = ${new TextDecoder().decode(bob.open(sealed)) === 'datos para Bob'}`);
const bobReloaded = KeyPair.fromJSON(bob.toJSON());
console.log(`    Bob recargado desde JSON abre OK = ${new TextDecoder().decode(bobReloaded.open(sealed)) === 'datos para Bob'}\n`);

console.log('== demostracion completada ==');

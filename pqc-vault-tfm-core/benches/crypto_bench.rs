//! Benchmarks con Criterion (RNF5). Ejecutar con: `cargo bench`.

use criterion::{criterion_group, criterion_main, Criterion};
use pqc_vault_tfm::{Bb84, NoiseModel, Signer, Vault};

fn bench_bb84(c: &mut Criterion) {
    c.bench_function("bb84_2000_qubits", |b| {
        b.iter(|| {
            Bb84::new(2000)
                .noise(NoiseModel::noisy(0.02))
                .threshold(0.11)
                .run()
                .unwrap()
        })
    });
}

fn bench_vault_encrypt(c: &mut Criterion) {
    let vault = Vault::new();
    let payload = vec![0u8; 1024];
    c.bench_function("vault_encrypt_1kb", |b| {
        b.iter(|| vault.encrypt(&payload).unwrap())
    });
}

fn bench_vault_roundtrip(c: &mut Criterion) {
    let vault = Vault::new();
    let payload = vec![0u8; 1024];
    c.bench_function("vault_roundtrip_1kb", |b| {
        b.iter(|| {
            let enc = vault.encrypt(&payload).unwrap();
            vault.decrypt(&enc).unwrap()
        })
    });
}

fn bench_sign(c: &mut Criterion) {
    let signer = Signer::new();
    let msg = b"bloque blockchain";
    c.bench_function("ml_dsa_sign_raw", |b| {
        b.iter(|| signer.sign_raw(msg))
    });
}

criterion_group!(
    benches,
    bench_bb84,
    bench_vault_encrypt,
    bench_vault_roundtrip,
    bench_sign
);
criterion_main!(benches);

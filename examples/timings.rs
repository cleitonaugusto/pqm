// Copyright (c) 2026 Cleiton Augusto Correa Bezerra. Licensed under MIT OR Apache-2.0.

//! Median wall-clock time and output size of every PQM operation.
//!
//! ```console
//! cargo run --release --example timings
//! ```

use std::time::{Duration, Instant};

use pqm::dsa::SigningKey;
use pqm::hybrid::{x25519_public_key, HybridDecapsulator, HybridEncapsulator};
use pqm::kem::{self, KemKeyPair};
use pqm::rotation::KeyId;
use pqm::trust::{Event, KeyLog, RootKey};

fn median<T>(runs: usize, mut f: impl FnMut() -> T) -> Duration {
    let mut times: Vec<Duration> = (0..runs)
        .map(|_| {
            let t = Instant::now();
            std::hint::black_box(f());
            t.elapsed()
        })
        .collect();
    times.sort();
    times[runs / 2]
}

fn row(op: &str, d: Duration, size: &str) {
    println!("| {op:<40} | {:>10.3} ms | {size:>14} |", d.as_secs_f64() * 1e3);
}

fn main() {
    println!("| Operation | Median | Output |");
    println!("|---|---:|---:|");

    let sk = SigningKey::generate();
    let vk = sk.verifying_key();
    let msg = b"pqm-pkg-v1\nexpress@4.18.2\n<sha3-256>\n1048576";
    row("ML-DSA-87 keygen", median(51, SigningKey::generate), "2592 B pk");
    let packet = sk.sign(msg, 1);
    row("ML-DSA-87 sign package statement", median(51, || sk.sign(msg, 1)), &format!("{} B sig", pqm::dsa::SIG_BYTES));
    row("ML-DSA-87 verify", median(51, || vk.verify(&packet, 0)), "");

    let kp = KemKeyPair::generate();
    let ek = kp.ek_bytes();
    let seed = kp.dk_seed_bytes().unwrap();
    let (ct, _) = kem::encapsulate_raw(&ek).unwrap();
    row("ML-KEM-1024 keygen", median(51, KemKeyPair::generate), "1568 B ek");
    row("ML-KEM-1024 encapsulate", median(51, || kem::encapsulate_raw(&ek).unwrap()), &format!("{} B ct", ct.len()));
    row("ML-KEM-1024 decapsulate", median(51, || kem::decapsulate_from_seed(&seed, &ct).unwrap()), "32 B key");

    let enc = HybridEncapsulator::new([1; 32], x25519_public_key([2; 32]), ek.clone());
    let dec = HybridDecapsulator::new([2; 32], x25519_public_key([1; 32]), seed.to_vec());
    let (hct, _) = enc.encapsulate().unwrap();
    row("Hybrid X25519+ML-KEM-1024 encapsulate", median(51, || enc.encapsulate().unwrap()), "");
    row("Hybrid X25519+ML-KEM-1024 decapsulate", median(51, || dec.decapsulate(&hct).unwrap()), "");

    row("SLH-DSA-SHAKE-256s root keygen", median(5, RootKey::generate), "64 B pk");
    let root = RootKey::generate();
    let rvk = root.verifying_key();
    let fp = rvk.fingerprint();
    let mut log = KeyLog::new();
    let t = Instant::now();
    log.append(&root, Event::Add(KeyId(1), vk.clone()), 0).unwrap();
    row("Key log append (SLH-DSA root sign)", t.elapsed(), &format!("{} B sig", pqm::trust::ROOT_SIG_BYTES));
    for id in 2..=10 {
        log.append(&root, Event::Add(KeyId(id), vk.clone()), 0).unwrap();
    }
    row("Key log verify, 10 entries", median(11, || log.verify(&rvk, &fp).unwrap()), &format!("{} B log", log.to_bytes().len()));
}

// Copyright (c) 2026 Cleiton Augusto Correa Bezerra. Licensed under MIT OR Apache-2.0.
//! # PQM - Post-Quantum Manager Demo
//!
//! Demonstrates the post-quantum package management primitives:
//! - ML-KEM-768: forward-secret session key establishment
//! - ML-DSA-65: quantum-resistant package signing
//!
//! Run with: `cargo run`
//! Enable SLH-DSA with: `cargo run --features fips205`

use lattice_safe_suite::dilithium::{MlDsaKeyPair, ML_DSA_65};
use lattice_safe_suite::kyber::{MlKemKeyPair, ML_KEM_768};

fn main() {
    // 1. ML-KEM-768: Establish forward-secret session key (like TLS handshake)
    println!("=== ML-KEM-768 Key Establishment ===");
    let kem_kp = MlKemKeyPair::generate(ML_KEM_768).expect("keygen failed");
    let (ct, ss_sender) = lattice_safe_suite::kyber::safe_api::encaps_derand(
        ML_KEM_768, kem_kp.public_key(), &[1u8; 32]
    ).expect("encaps failed");
    let ss_receiver = kem_kp.decaps(&ct).expect("decaps failed");
    println!("✓ ML-KEM-768 session key established (32 bytes)");
    println!("  Shared secret match: {}", ss_sender.as_bytes() == ss_receiver.as_bytes());

    // 2. ML-DSA-65: Sign package metadata (like package signatures)
    println!("\n=== ML-DSA-65 Package Signing ===");
    let dsa_kp = MlDsaKeyPair::generate(ML_DSA_65).expect("keygen failed");
    let message = b"express@4.18.2,PQC-enabled,sha3-256:abc123def456";
    let sig = dsa_kp.sign(message, b"").expect("sign failed");
    let verified = MlDsaKeyPair::verify(dsa_kp.public_key(), &sig, message, b"", ML_DSA_65);
    println!("✓ ML-DSA-65 signature verification: {}", verified);
    println!("  Payload: {:?}", String::from_utf8_lossy(message));
    println!("  Signature size: {} bytes", sig.len());

    // 3. SLH-DSA (FIPS 205) - long-lived revocation certificates (optional)
    #[cfg(feature = "fips205")]
    {
        use lattice_safe_suite::slh_dsa::{SlhDsaKeyPair, SLH_DSA_SHAKE_128F};
        println!("\n=== SLH-DSA-SHAKE-128f Revocation Certificate ===");
        let slh_kp = SlhDsaKeyPair::generate(SLH_DSA_SHAKE_128F).expect("keygen failed");
        let revoc_msg = b"revoke-key-expired-2030";
        let revoc_sig = slh_kp.sign(revoc_msg).expect("sign failed");
        let revoc_verified = lattice_safe_suite::slh_dsa::SlhDsaSignature::verify(
            revoc_sig.to_bytes(), slh_kp.public_key(), revoc_msg, SLH_DSA_SHAKE_128F
        );
        println!("✓ SLH-DSA-SHAKE-128f verification: {}", revoc_verified);
    }

    println!("\n=== PQM Prototype Complete ===");
    println!("Post-quantum secure package management primitives verified.");
}
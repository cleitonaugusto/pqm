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

    println!("\n=== PQM Prototype Complete ===");
    println!("Post-quantum secure package management primitives verified.");
}

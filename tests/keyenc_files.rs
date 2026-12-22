//! Encrypted-key file round-trips for the signing key (ML-DSA-87) and the
//! decapsulation key (ML-KEM-1024). Verifies the on-disk file never contains the
//! plaintext seed and that a wrong passphrase is rejected.

use pqm::dsa::SigningKey;
use pqm::kem::{self, KemKeyPair};

fn tmp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("pqm-keyenc-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

#[test]
fn signing_key_encrypted_roundtrip() {
    let path = tmp("sign.pqmk");
    let path = path.to_str().unwrap();

    let sk = SigningKey::generate();
    let plain_seed = sk.to_seed_bytes();
    sk.save_encrypted(path, b"strong passphrase").unwrap();

    // On-disk file must not contain the raw seed, and must carry the PQMK1 magic.
    let on_disk = std::fs::read(path).unwrap();
    assert_eq!(&on_disk[0..5], b"PQMK1");
    assert!(on_disk.windows(plain_seed.len()).all(|w| w != &plain_seed[..]));

    // Correct passphrase recovers a key that signs/verifies identically.
    let loaded = SigningKey::load_encrypted(path, b"strong passphrase").unwrap();
    assert_eq!(loaded.to_seed_bytes(), plain_seed);
    let packet = loaded.sign(b"express@4.18.2", 1);
    let (payload, nonce) = sk.verifying_key().verify(&packet, 0).unwrap();
    assert_eq!(payload, b"express@4.18.2");
    assert_eq!(nonce, 1);

    // Wrong passphrase is rejected.
    assert!(SigningKey::load_encrypted(path, b"wrong").is_err());

    std::fs::remove_file(path).ok();
}

#[test]
fn decapsulation_key_encrypted_roundtrip() {
    let dk_path = tmp("kem.dk.pqmk");
    let ek_path = tmp("kem.ek");
    let dk_path = dk_path.to_str().unwrap();
    let ek_path = ek_path.to_str().unwrap();

    let kp = KemKeyPair::generate();
    let plain_seed = kp.dk_seed_bytes().unwrap();
    kp.save_encrypted(dk_path, ek_path, b"pw-123").unwrap();

    let on_disk = std::fs::read(dk_path).unwrap();
    assert_eq!(&on_disk[0..5], b"PQMK1");
    assert!(on_disk.windows(plain_seed.len()).all(|w| w != &plain_seed[..]));

    // Correct passphrase recovers a working decapsulation key: a session key
    // encapsulated to the public EK must decapsulate to the same bytes.
    let (ct, ss_sender) = kem::encapsulate(ek_path).unwrap();
    let dk = KemKeyPair::load_decapsulation_key_encrypted(dk_path, b"pw-123").unwrap();
    let ss_receiver = kem::decapsulate(&dk, &ct).unwrap();
    assert_eq!(&ss_sender[..], &ss_receiver[..]);

    // Wrong passphrase is rejected.
    assert!(KemKeyPair::load_decapsulation_key_encrypted(dk_path, b"nope").is_err());

    std::fs::remove_file(dk_path).ok();
    std::fs::remove_file(ek_path).ok();
}

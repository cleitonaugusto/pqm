// Copyright (c) 2026 Cleiton Augusto Correa Bezerra. Licensed under MIT OR Apache-2.0.
//! # PQM — Post-Quantum Manager
//!
//! **Post-quantum primitives for signing and installing software packages.**
//!
//! PQM protects the software supply chain against both classical and quantum
//! adversaries, using the NIST-standardised post-quantum algorithms at their
//! highest security level (NIST Category 5, as required by NSA CNSA 2.0):
//!
//! | Algorithm | Standard | Purpose | Module |
//! |---|---|---|---|
//! | SLH-DSA-SHAKE-256s | FIPS 205 | Hash-based root signing the key log | `trust` |
//! | ML-DSA-87 witness cosignatures | FIPS 204 | Fresh, independently cosigned key log heads | `witness` |
//! | ML-DSA-87 | FIPS 204 | Package signing (non-repudiation) | [`dsa`] |
//! | ML-KEM-1024 | FIPS 203 | Session key establishment | [`kem`] |
//! | X25519 + ML-KEM-1024 | hybrid combiner | Defense in depth during PQ transition | [`hybrid`] |
//! | ML-DSA-87 + Ed25519 | FIPS 204 / RFC 8032 | Dual package co-signature (classical + PQ) | `cosign` |
//! | HMAC-SHA3-256 | FIPS 198-1 / 202 | Low-overhead per-message authentication | [`channel`] |
//! | Key IDs + revocation | — | Signing-key rotation | [`rotation`] |
//! | Monotonic nonces | — | Anti-replay | [`nonce`] |
//! | Seed in HSM / TPM2 | PKCS#11 / TPM2 | ML-DSA-87 seed off disk, in hardware | `hsm` |
//!
//! The signature and KEM arithmetic comes from the RustCrypto
//! [`ml-kem`](https://crates.io/crates/ml-kem),
//! [`ml-dsa`](https://crates.io/crates/ml-dsa) and
//! [`slh-dsa`](https://crates.io/crates/slh-dsa) crates; PQM adds the wire
//! formats, anti-replay, the trust chain and key-file handling around them.
//!
//! ## Features
//!
//! | Feature | Default | Enables |
//! |---|---|---|
//! | `std` | yes | OS CSPRNG, key files on disk (secret files written `0600`) |
//! | `hybrid` | yes | [`hybrid::HybridEncapsulator`] / [`hybrid::HybridDecapsulator`] |
//! | `trust` | yes | `trust`: SLH-DSA root and hash-chained key log; `witness`: cosigned heads |
//! | `cli` | yes | the `pqm` binary |
//! | `pkcs11` | no | `hsm::Pkcs11Signer`: keep the ML-DSA-87 seed in a PKCS#11 HSM |
//! | `tpm2` | no | `hsm::Tpm2Signer`: keep the ML-DSA-87 seed in a TPM2 NV index |
//! | `ed25519` | no | `cosign::CoSigningKey`: dual ML-DSA-87 + Ed25519 co-signatures |
//! | `keyenc` | no | `keyenc`: passphrase-encrypted secret keys at rest (Argon2id + XChaCha20-Poly1305) |
//! | `dsse` | no | `dsse`: DSSE envelopes with ML-DSA-87 signatures, for in-toto / SLSA interop |
//!
//! With `--no-default-features` the crate is `no_std + alloc`: bring your own
//! RNG through the `*_from_rng` / `*_with_rng` constructors.
//!
//! ## Sign and verify a package (ML-DSA-87)
//!
//! ```rust
//! use pqm::dsa::SigningKey;
//!
//! // Registry: generate once, publish the verifying key.
//! let sk = SigningKey::generate();
//! let vk = sk.verifying_key();
//!
//! // Registry: sign the package metadata with a strictly increasing nonce.
//! let packet = sk.sign(b"express@4.18.2,sha3-256:abc123", 1);
//!
//! // Installer: verify. `0` is the last nonce this installer accepted.
//! let (payload, nonce) = vk.verify(&packet, 0).expect("valid signature");
//! assert_eq!(payload, b"express@4.18.2,sha3-256:abc123");
//! assert_eq!(nonce, 1);
//!
//! // Replaying the same packet is rejected.
//! assert!(vk.verify(&packet, nonce).is_none());
//! ```
//!
//! ## Establish a session key and authenticate messages
//!
//! ```rust
//! use pqm::channel::{AuthChannel, ChannelDomain};
//! use pqm::kem::{self, KemKeyPair};
//!
//! // Installer: generate an ML-KEM-1024 key pair, send the public key.
//! let installer = KemKeyPair::generate();
//!
//! // Registry: encapsulate a fresh session key to the installer.
//! let (ciphertext, registry_key) = kem::encapsulate_raw(&installer.ek_bytes()).unwrap();
//!
//! // Installer: recover the same session key.
//! let installer_key =
//!     kem::decapsulate_from_seed(&installer.dk_seed_bytes().unwrap(), &ciphertext).unwrap();
//! assert_eq!(*registry_key, *installer_key);
//!
//! // Both sides derive a domain-separated HMAC-SHA3-256 channel.
//! let tx = AuthChannel::new(&registry_key, ChannelDomain::Registry);
//! let rx = AuthChannel::new(&installer_key, ChannelDomain::Registry);
//! let packet = tx.sign(b"express@4.18.2", 1);
//! let (payload, _) = rx.verify(&packet, 0).expect("authenticated");
//! assert_eq!(payload, b"express@4.18.2");
//! ```
//!
//! ## Hybrid key exchange (X25519 + ML-KEM-1024)
//!
//! ```rust
//! # #[cfg(feature = "hybrid")] {
//! use pqm::hybrid::{x25519_public_key, HybridDecapsulator, HybridEncapsulator};
//! use pqm::kem::KemKeyPair;
//!
//! // Static X25519 keys, provisioned out-of-band (use a CSPRNG in practice).
//! let registry_x_sk = [0x11u8; 32];
//! let installer_x_sk = [0x22u8; 32];
//! let installer_kem = KemKeyPair::generate();
//!
//! let enc = HybridEncapsulator::new(
//!     registry_x_sk,
//!     x25519_public_key(installer_x_sk),
//!     installer_kem.ek_bytes(),
//! );
//! let (ct, registry_key) = enc.encapsulate().unwrap();
//!
//! let dec = HybridDecapsulator::new(
//!     installer_x_sk,
//!     x25519_public_key(registry_x_sk),
//!     installer_kem.dk_seed_bytes().unwrap().to_vec(),
//! );
//! let installer_key = dec.decapsulate(&ct).unwrap();
//! assert_eq!(*registry_key, *installer_key);
//! # }
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
#![doc(html_logo_url = "https://raw.githubusercontent.com/cleitonaugusto/pqm/main/docs/img/mascot.svg")]
extern crate alloc;

pub mod channel;
pub mod dsa;
pub mod hybrid;
pub mod kem;
pub mod nonce;
pub mod rotation;
pub mod signer;
#[cfg(feature = "ed25519")]
pub mod cosign;
#[cfg(feature = "keyenc")]
pub mod keyenc;
#[cfg(feature = "dsse")]
pub mod dsse;
#[cfg(any(feature = "pkcs11", feature = "tpm2"))]
pub mod hsm;
#[cfg(feature = "trust")]
pub mod trust;
#[cfg(feature = "trust")]
pub mod witness;

/// Convenience re-exports for the most common types.
pub mod prelude {
    pub use crate::channel::{AuthChannel, ChannelDomain};
    pub use crate::dsa::{SigningKey, VerifyingKey};
    pub use crate::kem;
    pub use crate::nonce::{SimpleNonce, SimpleNonceTracker};
    #[cfg(target_has_atomic = "64")]
    pub use crate::nonce::{AtomicNonce, NonceTracker};
    pub use crate::rotation::{KeyId, KeyRegistry, RotatingSigningKey};
    pub use crate::signer::{InMemorySigner, Signer, SignerError};
}

/// PQM crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// PQM crate author.
pub const AUTHOR: &str = "Cleiton Augusto Correa Bezerra";
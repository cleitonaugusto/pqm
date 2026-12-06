// Copyright (c) 2026 Cleiton Augusto Correa Bezerra. Licensed under MIT OR Apache-2.0.
//! # PQM - Post-Quantum Manager
//!
//! **Post-quantum package manager for secure software installation.**
//!
//! PQM secures the installation of software packages against both classical and
//! quantum adversaries, using NIST-standardised post-quantum algorithms:
//!
//! | Algorithm | Standard | Purpose |
//! |---|---|---|
//! | ML-KEM-1024 | FIPS 203 | Session key establishment (forward secrecy) |
//! | ML-DSA-87   | FIPS 204 | Package signing (non-repudiation) |
//! | HMAC-SHA3-256 | FIPS 202 | Per-package authentication (low overhead) |
//! | X25519 + ML-KEM | Hybrid | Classical/PQC combined key exchange |
//!
//! ## Quick start
//!
//! ### Establish a forward-secret session (std feature)
//!
//! ```rust,no_run,ignore
//! use pqm::prelude::*;
//!
//! // Registry: generate ML-KEM key pair and save public key
//! let keypair = pqm::kem::KemKeyPair::generate();
//! keypair.save("installer_kem_dk.bin", "installer_kem_ek.bin").unwrap();
//!
//! // Registry: encapsulate session key for installer
//! let (ciphertext, session_key) = pqm::kem::encapsulate("installer_kem_ek.bin").unwrap();
//! // Send `ciphertext` to installer over any channel
//!
//! // Installer: decapsulate to recover session key
//! let dk = pqm::kem::KemKeyPair::load_decapsulation_key("installer_kem_dk.bin").unwrap();
//! let session_key = pqm::kem::decapsulate(&dk, &ciphertext).unwrap();
//! // Both sides now have session_key for deriving install keys
//!
//! // Authenticate packages with HMAC-SHA3-256
//! let c2_tx = pqm::channel::AuthChannel::new(&session_key, pqm::channel::ChannelDomain::C2);
//! let packet = c2_tx.sign(b"express@4.18.2", 1);
//!
//! // Verify
//! let c2_rx = pqm::channel::AuthChannel::new(&session_key, pqm::channel::ChannelDomain::C2);
//! let (payload, nonce) = c2_rx.verify(&packet, 0).expect("authenticated");
//! assert_eq!(payload, b"express@4.18.2");
//! ```
//!
//! ### Package signing with non-repudiation (ML-DSA-87)
//!
//! ```rust,no_run,ignore
//! use pqm::dsa::{SigningKey, VerifyingKey};
//!
//! // Registry: key generation (run once)
//! let sk = SigningKey::generate();
//! let packet = sk.sign(b"express@4.18.2,sha3-256:abc123...");
//!
//! // Drone: verify
//! let vk = sk.verifying_key();
//! let (payload, nonce) = vk.verify(&packet, 0).expect("valid signature!");
//! assert_eq!(payload, b"express@4.18.2,sha3-256:abc123...");
//! ```
//!
//! ### Hybrid key exchange (X25519 + ML-KEM)
//!
//! ```rust,no_run,ignore
//! use pqm::prelude::*;
//!
//! // Registry: generate static X25519 + ML-KEM key pairs
//! let kem_keypair = pqm::kem::KemKeyPair::generate();
//! kem_keypair.save("installer_kem_dk.bin", "installer_kem_ek.bin").unwrap();
//!
//! let x25519_sk = pqm::hybrid::x25519_dalek::StaticSecret::from([0u8; 32]);
//! let x25519_pk: [u8; 32] = *x25519_dalek::PublicKey::from(&x25519_sk).as_bytes();
//!
//! // Hybrid encapsulate: registry → installer
//! let enc = pqm::hybrid::HybridEncapsulator::new(
//!     x25519_sk,
//!     x25519_pk,
//!     kem_keypair.ek_bytes()
//! );
//! let (ct, session_key) = enc.encapsulate().unwrap();
//! // Installer decapsulates:
//! let dec = pqm::hybrid::HybridDecapsulator::new(
//!     x25519_sk,  // installer's X25519 sk
//!     x25519_pk,    // registry's X25519 pk
//!     kem_keypair.dk_seed_bytes().unwrap()
//! );
//! let session_key = dec.decapsulate(&ct).unwrap();
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;

pub mod channel;
pub mod dsa;
pub mod hybrid;
pub mod kem;
pub mod nonce;
pub mod rotation;
pub mod signer;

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
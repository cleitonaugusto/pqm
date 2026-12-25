// Copyright (c) 2026 Cleiton Augusto Correa Bezerra. Licensed under MIT OR Apache-2.0.

//! Ed25519 classical co-signatures for defense in depth (feature `ed25519`).
//!
//! A package is signed with **both** ML-DSA-87 (post-quantum) and Ed25519
//! (classical) over the same `[payload | nonce]`. Verification requires both
//! signatures to pass, so a forger needs to break *both* schemes at once:
//!
//! - If a lattice attack breaks ML-DSA, the Ed25519 half still holds.
//! - If a cryptographically relevant quantum computer breaks Ed25519 (ECDLP),
//!   the ML-DSA half still holds.
//!
//! This is the recommended mode during the transition to post-quantum
//! cryptography, when neither family is yet trusted alone.
//!
//! # Wire format
//!
//! A co-signed packet is a plain [`crate::dsa`] packet with a 64-byte Ed25519
//! signature appended:
//!
//! ```text
//! [ PQMSIG | ver | payload | nonce (8, LE) | ml_dsa_sig (4627) | ed25519_sig (64) ]
//! \__________________________  dsa packet  __________________________/
//! ```
//!
//! Stripping the Ed25519 suffix yields a packet a pure ML-DSA verifier still
//! accepts, so adopting co-signatures does not break existing verifiers; a
//! verifier that wants the extra assurance uses [`CoVerifyingKey`], which
//! rejects any packet missing a valid Ed25519 co-signature.
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "std")] {
//! use pqm::cosign::CoSigningKey;
//!
//! let sk = CoSigningKey::generate();
//! let vk = sk.verifying_key();
//!
//! let packet = sk.sign(b"express@4.18.2", 1);
//! let (payload, nonce) = vk.verify(&packet, 0).expect("both signatures valid");
//! assert_eq!(payload, b"express@4.18.2");
//! assert_eq!(nonce, 1);
//! # }
//! ```

extern crate alloc;
use alloc::vec::Vec;

use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};

use crate::dsa::{self, Error, SIG_BYTES};

/// Length of an Ed25519 signature in bytes.
pub const ED25519_SIG_BYTES: usize = 64;
/// Length of an Ed25519 seed or public key in bytes.
pub const ED25519_KEY_BYTES: usize = 32;
/// Per-packet overhead of a co-signed packet: the ML-DSA overhead plus the
/// 64-byte Ed25519 signature.
pub const COSIGN_OVERHEAD: usize = dsa::OVERHEAD + ED25519_SIG_BYTES;

/// Domain separator for the Ed25519 half, so its signature can never be
/// mistaken for one made over a bare message by the same key elsewhere.
const DOMAIN: &[u8] = b"pqm-ed25519-cosign-v1";

/// Builds the Ed25519 message: `DOMAIN ‖ payload ‖ nonce`, given the
/// `[payload | nonce]` prefix a dsa packet already contains.
fn ed_message(signed_prefix: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(DOMAIN.len() + signed_prefix.len());
    msg.extend_from_slice(DOMAIN);
    msg.extend_from_slice(signed_prefix);
    msg
}

/// A dual signing key: an ML-DSA-87 key plus an Ed25519 key.
pub struct CoSigningKey {
    mldsa: dsa::SigningKey,
    ed: EdSigningKey,
}

impl CoSigningKey {
    /// Pairs an existing ML-DSA-87 signing key with an Ed25519 key built from a
    /// 32-byte seed.
    pub fn from_parts(mldsa: dsa::SigningKey, ed25519_seed: &[u8; ED25519_KEY_BYTES]) -> Self {
        Self {
            mldsa,
            ed: EdSigningKey::from_bytes(ed25519_seed),
        }
    }

    /// Generates a fresh dual key (ML-DSA-87 + Ed25519) from the OS CSPRNG.
    #[cfg(feature = "std")]
    pub fn generate() -> Self {
        let mut seed = [0u8; ED25519_KEY_BYTES];
        getrandom::fill(&mut seed).expect("OS CSPRNG");
        let key = Self::from_parts(dsa::SigningKey::generate(), &seed);
        seed.fill(0);
        key
    }

    /// Returns the 32-byte Ed25519 seed, so the key can be persisted alongside
    /// the ML-DSA-87 seed. Treat it as secret.
    pub fn ed25519_seed(&self) -> [u8; ED25519_KEY_BYTES] {
        self.ed.to_bytes()
    }

    /// Borrows the inner ML-DSA-87 signing key (e.g. to save its seed).
    pub fn mldsa(&self) -> &dsa::SigningKey {
        &self.mldsa
    }

    /// Returns the public half for installers.
    pub fn verifying_key(&self) -> CoVerifyingKey {
        CoVerifyingKey {
            mldsa: self.mldsa.verifying_key(),
            ed: self.ed.verifying_key(),
        }
    }

    /// Signs `payload` with `nonce`, returning
    /// `[payload | nonce | ml_dsa_sig | ed25519_sig]`.
    pub fn sign(&self, payload: &[u8], nonce: u64) -> Vec<u8> {
        let mut packet = self.mldsa.sign(payload, nonce);
        // The ML-DSA packet is [magic | ver | payload | nonce | ml_dsa_sig];
        // everything before the 4627-byte signature is the framed prefix the
        // Ed25519 half co-signs. sign and verify slice it identically.
        let signed_prefix = &packet[..packet.len() - SIG_BYTES];
        let sig = self.ed.sign(&ed_message(signed_prefix));
        packet.extend_from_slice(&sig.to_bytes());
        packet
    }
}

/// A dual verifying key: an ML-DSA-87 verifying key plus an Ed25519 public key.
#[derive(Clone)]
pub struct CoVerifyingKey {
    mldsa: dsa::VerifyingKey,
    ed: EdVerifyingKey,
}

impl CoVerifyingKey {
    /// Pairs an ML-DSA-87 verifying key with a 32-byte Ed25519 public key.
    ///
    /// Returns [`Error::InvalidKey`] if the Ed25519 bytes are not a valid point.
    pub fn from_parts(
        mldsa: dsa::VerifyingKey,
        ed25519_public: &[u8; ED25519_KEY_BYTES],
    ) -> Result<Self, Error> {
        let ed = EdVerifyingKey::from_bytes(ed25519_public).map_err(|_| Error::InvalidKey)?;
        Ok(Self { mldsa, ed })
    }

    /// Returns the raw 32-byte Ed25519 public key.
    pub fn ed25519_public(&self) -> [u8; ED25519_KEY_BYTES] {
        self.ed.to_bytes()
    }

    /// Borrows the inner ML-DSA-87 verifying key.
    pub fn mldsa(&self) -> &dsa::VerifyingKey {
        &self.mldsa
    }

    /// Verifies a co-signed packet and extracts `(payload, nonce)`.
    ///
    /// Returns `None` unless **all** of the following hold:
    /// - the packet is long enough to contain both signatures and the nonce;
    /// - the ML-DSA-87 signature is valid over `[payload | nonce]`;
    /// - `nonce > last_nonce` (strict anti-replay, enforced by the ML-DSA half);
    /// - the Ed25519 signature is valid over `DOMAIN ‖ payload ‖ nonce`.
    pub fn verify<'a>(&self, packet: &'a [u8], last_nonce: u64) -> Option<(&'a [u8], u64)> {
        if packet.len() < COSIGN_OVERHEAD {
            return None;
        }
        let split = packet.len() - ED25519_SIG_BYTES;
        let (inner, ed_sig_bytes) = packet.split_at(split);

        // ML-DSA half: validates the signature and the monotonic nonce.
        let (payload, nonce) = self.mldsa.verify(inner, last_nonce)?;

        // Ed25519 half over the same [payload | nonce] prefix.
        let signed_prefix = &inner[..inner.len() - SIG_BYTES];
        let sig_arr: [u8; ED25519_SIG_BYTES] = ed_sig_bytes.try_into().ok()?;
        let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
        self.ed
            .verify_strict(&ed_message(signed_prefix), &sig)
            .ok()?;

        Some((payload, nonce))
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let sk = CoSigningKey::generate();
        let vk = sk.verifying_key();
        let packet = sk.sign(b"express@4.18.2", 7);
        let (payload, nonce) = vk.verify(&packet, 0).expect("both signatures valid");
        assert_eq!(payload, b"express@4.18.2");
        assert_eq!(nonce, 7);
    }

    #[test]
    fn anti_replay_is_enforced() {
        let sk = CoSigningKey::generate();
        let vk = sk.verifying_key();
        let packet = sk.sign(b"cmd", 5);
        assert!(vk.verify(&packet, 4).is_some(), "nonce 5 > 4 accepted");
        assert!(vk.verify(&packet, 5).is_none(), "nonce 5 == 5 is replay");
        assert!(vk.verify(&packet, 6).is_none(), "nonce 5 < 6 is replay");
    }

    #[test]
    fn stripping_the_ed25519_cosignature_fails() {
        let sk = CoSigningKey::generate();
        let vk = sk.verifying_key();
        let packet = sk.sign(b"cmd", 1);
        // Drop the 64-byte Ed25519 suffix: a co-verifier must reject it.
        let stripped = &packet[..packet.len() - ED25519_SIG_BYTES];
        assert!(vk.verify(stripped, 0).is_none());
        // The inner packet is still a valid *plain* ML-DSA packet, by design.
        assert!(sk.mldsa().verifying_key().verify(stripped, 0).is_some());
    }

    #[test]
    fn a_forged_ed25519_half_fails() {
        let sk = CoSigningKey::generate();
        let vk = sk.verifying_key();
        let mut packet = sk.sign(b"cmd", 1);
        // Flip a byte in the Ed25519 signature.
        let last = packet.len() - 1;
        packet[last] ^= 0x01;
        assert!(vk.verify(&packet, 0).is_none());
    }

    #[test]
    fn a_wrong_ed25519_key_fails() {
        let sk = CoSigningKey::generate();
        let other = CoSigningKey::generate();
        let packet = sk.sign(b"cmd", 1);
        // Same ML-DSA key, but the other key's Ed25519 public half: must not verify.
        let wrong = CoVerifyingKey::from_parts(
            sk.verifying_key().mldsa().clone(),
            &other.verifying_key().ed25519_public(),
        )
        .unwrap();
        assert!(wrong.verify(&packet, 0).is_none());
    }

    #[test]
    fn from_parts_roundtrips_keys() {
        let sk = CoSigningKey::generate();
        let seed = sk.ed25519_seed();
        let mldsa_seed = sk.mldsa().to_seed_bytes();
        let rebuilt = CoSigningKey::from_parts(
            dsa::SigningKey::from_seed_bytes(&mldsa_seed).unwrap(),
            &seed,
        );
        let packet = rebuilt.sign(b"x", 1);
        assert!(sk.verifying_key().verify(&packet, 0).is_some());
    }
}

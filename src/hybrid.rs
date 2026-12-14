// Copyright (c) 2026 Cleiton Augusto Correa Bezerra. Licensed under MIT OR Apache-2.0.

//! Hybrid classical/post-quantum key establishment (X25519 + ML-KEM-1024).
//!
//! Combines X25519 (classical) with ML-KEM-1024 (post-quantum) so an attacker
//! must break BOTH algorithms to compromise a session. The shared secrets are
//! joined with a concatenate-then-hash combiner in the style of
//! NIST SP 800-227 (hybrid key-encapsulation guidance).
//!
//! # Protocol (static X25519 + ephemeral ML-KEM)
//!
//! Both parties have static X25519 key pairs provisioned out-of-band (e.g. pinned in the installer config).
//! ML-KEM is ephemeral per session (provides PQ forward secrecy).
//!
//! ```text
//! Registry:  x25519_ss = X25519(registry_sk, installer_x25519_pk)
//! Registry:  (ct, ml_kem_ss) = ML-KEM-1024.Encapsulate(installer_ml_kem_ek)
//! Registry:  session_key = KDF(x25519_ss ∥ ml_kem_ss)   → send ct
//!
//! Installer: x25519_ss = X25519(installer_sk, registry_x25519_pk)
//! Installer: ml_kem_ss = ML-KEM-1024.Decapsulate(ct, installer_dk)
//! Installer: session_key = KDF(x25519_ss ∥ ml_kem_ss)   → same key
//! ```
//!
//! No extra round-trips versus PQ-only (ML-KEM ciphertext already required).
//!
//! # Security properties
//!
//! | Property | PQ-only | Hybrid |
//! |---|---|---|
//! | Quantum-safe session key | ✓ | ✓ |
//! | Classical hardness (X25519) | — | ✓ |
//! | PQ forward secrecy (ML-KEM ephemeral) | ✓ | ✓ |
//! | Classical forward secrecy | — | only if X25519 is ephemeral |
//!
//! Static X25519 does NOT provide classical forward secrecy — if the registry
//! X25519 static key is compromised, past sessions are exposed to a classical
//! attacker. ML-KEM provides PQ forward secrecy regardless.
//! For deployments requiring classical forward secrecy, rotate X25519 keys
//! periodically (treat them as medium-term rather than static).
//!
//! # Known limitation
//!
//! The combiner hashes only the two shared secrets and a domain label. It does
//! not bind the ML-KEM ciphertext or the X25519 public keys into the KDF, as
//! X-Wing (draft-connolly-cfrg-xwing-kem) does. Binding them is planned for the
//! next wire-format version (`pqm-hybrid-v2`); see `ROADMAP.md`.

use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

/// Type alias for clarity — a 32-byte session key in Zeroizing storage.
pub type SessionKey = Zeroizing<[u8; 32]>;

/// Domain separation label for the hybrid KDF.
const HYBRID_DOMAIN: &[u8] = b"pqm-hybrid-v1";

// ── Key establishment mode ────────────────────────────────────────────────────

/// Key establishment algorithm selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HybridMode {
    /// ML-KEM-1024 only. Default; use when X25519 infrastructure not deployed.
    PqOnly = 0,
    /// X25519 + ML-KEM-1024. Recommended during classical-to-PQ transition.
    Hybrid = 1,
    /// X25519 only. Emergency fallback if a PQ algorithm is found broken.
    ClassicOnly = 2,
}

impl core::fmt::Display for HybridMode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PqOnly      => f.write_str("pq-only"),
            Self::Hybrid      => f.write_str("hybrid"),
            Self::ClassicOnly => f.write_str("classic-only"),
        }
    }
}

// ── KeyEstablishment trait ────────────────────────────────────────────────────

/// Abstraction over session key establishment backends.
///
/// Implementations: `MlKemEstablishment` (current), `HybridEstablishment`
/// (X25519 + ML-KEM), `QkdEstablishment` (ETSI QKD), `PskEstablishment`
/// (pre-shared key emergency fallback).
pub trait KeyEstablishment {
    type Error: core::fmt::Debug + core::fmt::Display;
    type Ciphertext;

    /// Initiator (registry) side: produce a ciphertext and session key.
    fn encapsulate(&self) -> Result<(Self::Ciphertext, SessionKey), Self::Error>;

    /// Responder (installer) side: recover the session key from the ciphertext.
    fn decapsulate(&self, ct: &Self::Ciphertext) -> Result<SessionKey, Self::Error>;

    /// The mode this implementation operates in.
    fn mode(&self) -> HybridMode;
}

// ── KDF ───────────────────────────────────────────────────────────────────────

/// Derive hybrid session key from X25519 and ML-KEM shared secrets.
///
/// `SHA3-256(x25519_ss ∥ ml_kem_ss ∥ "pqm-hybrid-v1")`
///
/// Concatenate-then-hash combiner: the output stays pseudo-random as long as
/// EITHER component (x25519_ss OR ml_kem_ss) is.
pub fn derive_hybrid_session_key(x25519_ss: &[u8; 32], ml_kem_ss: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(x25519_ss);
    h.update(ml_kem_ss);
    h.update(HYBRID_DOMAIN);
    h.finalize().into()
}

// ── Error type ────────────────────────────────────────────────────────────────

#[derive(Debug, PartialEq, Eq)]
pub enum HybridError {
    InvalidPublicKey,
    InvalidCiphertext,
    Encapsulation,
    Decapsulation,
}

impl core::fmt::Display for HybridError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidPublicKey  => f.write_str("invalid X25519 public key"),
            Self::InvalidCiphertext => f.write_str("invalid ML-KEM ciphertext"),
            Self::Encapsulation     => f.write_str("ML-KEM encapsulation failed"),
            Self::Decapsulation     => f.write_str("ML-KEM decapsulation failed"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for HybridError {}

// ── X25519 helper ─────────────────────────────────────────────────────────────

/// Derive the X25519 public key for a 32-byte static secret.
#[cfg(feature = "hybrid")]
pub fn x25519_public_key(secret: [u8; 32]) -> [u8; 32] {
    let sk = x25519_dalek::StaticSecret::from(secret);
    *x25519_dalek::PublicKey::from(&sk).as_bytes()
}

// ── Hybrid encapsulator (registry side, requires `hybrid` feature) ─────────────

#[cfg(feature = "hybrid")]
/// Registry-side hybrid key establishment (X25519 static + ML-KEM-1024 ephemeral).
pub struct HybridEncapsulator {
    x25519_sk: x25519_dalek::StaticSecret,
    peer_x25519_pk: x25519_dalek::PublicKey,
    peer_ml_kem_ek: Vec<u8>,
}

#[cfg(feature = "hybrid")]
impl HybridEncapsulator {
    /// Construct the registry encapsulator.
    ///
    /// - `x25519_sk_bytes`: Registry static X25519 secret key (32 bytes)
    /// - `installer_x25519_pk_bytes`: Installer static X25519 public key (32 bytes)
    /// - `installer_ml_kem_ek`: Installer ML-KEM-1024 encapsulation key (1568 bytes)
    pub fn new(
        x25519_sk_bytes: [u8; 32],
        installer_x25519_pk_bytes: [u8; 32],
        installer_ml_kem_ek: Vec<u8>,
    ) -> Self {
        Self {
            x25519_sk: x25519_dalek::StaticSecret::from(x25519_sk_bytes),
            peer_x25519_pk: x25519_dalek::PublicKey::from(installer_x25519_pk_bytes),
            peer_ml_kem_ek: installer_ml_kem_ek,
        }
    }

    /// Encapsulate: returns `(ml_kem_ciphertext, hybrid_session_key)`.
    ///
    /// Send the ciphertext to the installer; keep the session key local.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), HybridError> {
        let x25519_ss = Zeroizing::new(*self.x25519_sk
            .diffie_hellman(&self.peer_x25519_pk)
            .as_bytes());

        let (ct, ml_kem_ss) = crate::kem::encapsulate_raw(&self.peer_ml_kem_ek)
            .map_err(|_| HybridError::Encapsulation)?;

        let session_key = derive_hybrid_session_key(&x25519_ss, &ml_kem_ss);
        Ok((ct, Zeroizing::new(session_key)))
    }
}

// ── Hybrid decapsulator (installer side, requires `hybrid` feature) ───────────

#[cfg(feature = "hybrid")]
/// Installer-side hybrid key establishment.
pub struct HybridDecapsulator {
    x25519_sk: x25519_dalek::StaticSecret,
    peer_x25519_pk: x25519_dalek::PublicKey,
    ml_kem_dk_seed: Zeroizing<Vec<u8>>,
}

#[cfg(feature = "hybrid")]
impl HybridDecapsulator {
    /// Construct the installer decapsulator.
    ///
    /// - `x25519_sk_bytes`: installer static X25519 secret key (32 bytes)
    /// - `registry_x25519_pk_bytes`: registry static X25519 public key (32 bytes)
    /// - `ml_kem_dk_seed`: installer ML-KEM-1024 decapsulation key seed (64 bytes, `d ‖ z`)
    pub fn new(
        x25519_sk_bytes: [u8; 32],
        registry_x25519_pk_bytes: [u8; 32],
        ml_kem_dk_seed: Vec<u8>,
    ) -> Self {
        Self {
            x25519_sk: x25519_dalek::StaticSecret::from(x25519_sk_bytes),
            peer_x25519_pk: x25519_dalek::PublicKey::from(registry_x25519_pk_bytes),
            ml_kem_dk_seed: Zeroizing::new(ml_kem_dk_seed),
        }
    }

    /// Decapsulate the ciphertext and recover the hybrid session key.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, HybridError> {
        let x25519_ss = Zeroizing::new(*self.x25519_sk
            .diffie_hellman(&self.peer_x25519_pk)
            .as_bytes());

        let ml_kem_ss = crate::kem::decapsulate_from_seed(&self.ml_kem_dk_seed, ct)
            .map_err(|_| HybridError::Decapsulation)?;

        let session_key = derive_hybrid_session_key(&x25519_ss, &ml_kem_ss);
        Ok(Zeroizing::new(session_key))
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kdf_is_deterministic() {
        let x25519_ss = [0x11_u8; 32];
        let ml_kem_ss = [0x22_u8; 32];
        let k1 = derive_hybrid_session_key(&x25519_ss, &ml_kem_ss);
        let k2 = derive_hybrid_session_key(&x25519_ss, &ml_kem_ss);
        assert_eq!(k1, k2);
    }

    #[test]
    fn test_kdf_differs_from_pq_component_alone() {
        let x25519_ss = [0x11_u8; 32];
        let ml_kem_ss = [0x22_u8; 32];
        let hybrid = derive_hybrid_session_key(&x25519_ss, &ml_kem_ss);
        // Hybrid key must not equal either component
        assert_ne!(hybrid, x25519_ss);
        assert_ne!(hybrid, ml_kem_ss);
    }

    #[test]
    fn test_kdf_order_matters() {
        let a = [0x11_u8; 32];
        let b = [0x22_u8; 32];
        let k1 = derive_hybrid_session_key(&a, &b);
        let k2 = derive_hybrid_session_key(&b, &a); // swapped
        assert_ne!(k1, k2, "KDF must not be commutative");
    }

    #[test]
    #[cfg(feature = "std")]
    fn test_hybrid_mode_display() {
        assert_eq!(HybridMode::PqOnly.to_string(), "pq-only");
        assert_eq!(HybridMode::Hybrid.to_string(), "hybrid");
        assert_eq!(HybridMode::ClassicOnly.to_string(), "classic-only");
    }

    /// Full roundtrip: registry encapsulates, installer decapsulates, both get same key.
    #[test]
    #[cfg(feature = "hybrid")]
    fn test_hybrid_encapsulate_decapsulate_roundtrip() {
        use crate::kem::KemKeyPair;

        // Pre-provisioned X25519 key pairs (registry + installer)
        let registry_x25519_sk = [0xAA_u8; 32];
        let installer_x25519_sk = [0xBB_u8; 32];
        let registry_x25519_pk: [u8; 32] = *x25519_dalek::PublicKey::from(
            &x25519_dalek::StaticSecret::from(registry_x25519_sk)
        ).as_bytes();
        let installer_x25519_pk: [u8; 32] = *x25519_dalek::PublicKey::from(
            &x25519_dalek::StaticSecret::from(installer_x25519_sk)
        ).as_bytes();

        // Installer ML-KEM key pair
        let installer_kem = KemKeyPair::generate();
        let installer_ek = installer_kem.ek_bytes();
        let installer_dk_seed = installer_kem.dk_seed_bytes().unwrap();

        // Registry encapsulates
        let enc = HybridEncapsulator::new(registry_x25519_sk, installer_x25519_pk, installer_ek.to_vec());
        let (ct, registry_key) = enc.encapsulate().unwrap();

        // Installer decapsulates
        let dec = HybridDecapsulator::new(installer_x25519_sk, registry_x25519_pk, installer_dk_seed.to_vec());
        let installer_key = dec.decapsulate(&ct).unwrap();

        assert_eq!(*registry_key, *installer_key, "registry and installer must derive the same session key");
    }

    #[test]
    #[cfg(feature = "hybrid")]
    fn test_wrong_x25519_key_produces_different_session_key() {
        use crate::kem::KemKeyPair;

        let registry_x25519_sk = [0xAA_u8; 32];
        let installer_x25519_sk = [0xBB_u8; 32];
        let wrong_installer_x25519_sk = [0xCC_u8; 32]; // impersonator

        let installer_x25519_pk: [u8; 32] = *x25519_dalek::PublicKey::from(
            &x25519_dalek::StaticSecret::from(installer_x25519_sk)
        ).as_bytes();
        let registry_x25519_pk: [u8; 32] = *x25519_dalek::PublicKey::from(
            &x25519_dalek::StaticSecret::from(registry_x25519_sk)
        ).as_bytes();

        let installer_kem = KemKeyPair::generate();
        let installer_ek = installer_kem.ek_bytes();
        let installer_dk_seed = installer_kem.dk_seed_bytes().unwrap();

        let enc = HybridEncapsulator::new(registry_x25519_sk, installer_x25519_pk, installer_ek.to_vec());
        let (ct, registry_key) = enc.encapsulate().unwrap();

        // Installer with the wrong X25519 key
        let dec_wrong = HybridDecapsulator::new(
            wrong_installer_x25519_sk, registry_x25519_pk, installer_dk_seed.to_vec()
        );
        let wrong_key = dec_wrong.decapsulate(&ct).unwrap();

        assert_ne!(*registry_key, *wrong_key, "wrong X25519 key must yield different session key");
    }
}
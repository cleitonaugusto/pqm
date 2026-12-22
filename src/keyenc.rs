// Copyright (c) 2026 Cleiton Augusto Correa Bezerra. Licensed under MIT OR Apache-2.0.

//! Passphrase-encrypted secret keys at rest (feature `keyenc`).
//!
//! By default `pqm` protects a secret key file only with filesystem
//! permissions (`0600`). That is lost the moment the file is copied to a
//! backup, a shared volume, or an object store. This module encrypts the key
//! material with a passphrase so the file is useless without it.
//!
//! The passphrase is stretched with **Argon2id** (memory-hard) and the key
//! material is sealed with **XChaCha20-Poly1305** (AEAD). The KDF parameters,
//! salt and nonce are stored in a self-describing header that is also bound
//! into the ciphertext as additional authenticated data, so tampering with the
//! header is detected on open.
//!
//! ```text
//! offset  size  field
//! 0       5     magic  "PQMK1"
//! 5       1     KDF id (1 = Argon2id)
//! 6       4     Argon2 memory cost, KiB (u32 LE)
//! 10      4     Argon2 time cost / passes (u32 LE)
//! 14      1     Argon2 parallelism (u8)
//! 15      1     AEAD id (1 = XChaCha20-Poly1305)
//! 16      16    salt
//! 32      24    nonce
//! 56      ..    ciphertext || 16-byte Poly1305 tag
//! ```
//!
//! # Example
//!
//! ```rust
//! # #[cfg(feature = "keyenc")] {
//! use pqm::keyenc::{seal, open};
//!
//! let secret = b"32-byte ML-DSA signing-key seed.";
//! let blob = seal(secret, b"correct horse battery staple").unwrap();
//! assert_ne!(&blob[56..], &secret[..]); // key material is not in the clear
//!
//! let recovered = open(&blob, b"correct horse battery staple").unwrap();
//! assert_eq!(&recovered[..], secret);
//!
//! // A wrong passphrase fails to authenticate; it never returns garbage.
//! assert!(open(&blob, b"wrong passphrase").is_err());
//! # }
//! ```

use alloc::vec::Vec;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use core::fmt;
use zeroize::Zeroizing;

const MAGIC: &[u8; 5] = b"PQMK1";
const KDF_ARGON2ID: u8 = 1;
const AEAD_XCHACHA20POLY1305: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
/// Length of the self-describing header that precedes the ciphertext.
const HEADER_LEN: usize = 56;

/// Argon2id cost parameters used to stretch the passphrase into the AEAD key.
///
/// [`Default`] follows the OWASP recommendation for Argon2id (19 MiB of memory,
/// 2 passes, 1 lane). Lower them only for throwaway or test keys.
#[derive(Clone, Copy, Debug)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_cost: u32,
    /// Time cost (number of passes).
    pub t_cost: u32,
    /// Degree of parallelism (lanes).
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        // OWASP Argon2id: 19456 KiB (19 MiB), t = 2, p = 1.
        Self { m_cost: 19_456, t_cost: 2, p_cost: 1 }
    }
}

/// Errors from sealing or opening an encrypted key file.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyEncError {
    /// The OS CSPRNG failed to produce a salt or nonce.
    Rng,
    /// The Argon2id parameters were rejected or key derivation failed.
    Kdf,
    /// The blob is too short, has the wrong magic, or an unknown KDF/AEAD id.
    BadFormat,
    /// Authentication failed: wrong passphrase or tampered ciphertext.
    Decrypt,
}

impl fmt::Display for KeyEncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rng => write!(f, "could not read the OS CSPRNG"),
            Self::Kdf => write!(f, "passphrase key derivation failed"),
            Self::BadFormat => write!(f, "not a PQMK1 encrypted key file"),
            Self::Decrypt => write!(f, "wrong passphrase or corrupted key file"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for KeyEncError {}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, KeyEncError> {
    let p = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|_| KeyEncError::Kdf)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|_| KeyEncError::Kdf)?;
    Ok(key)
}

fn write_header(salt: &[u8; SALT_LEN], nonce: &[u8; NONCE_LEN], params: &KdfParams) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[0..5].copy_from_slice(MAGIC);
    h[5] = KDF_ARGON2ID;
    h[6..10].copy_from_slice(&params.m_cost.to_le_bytes());
    h[10..14].copy_from_slice(&params.t_cost.to_le_bytes());
    h[14] = params.p_cost as u8;
    h[15] = AEAD_XCHACHA20POLY1305;
    h[16..32].copy_from_slice(salt);
    h[32..56].copy_from_slice(nonce);
    h
}

/// Encrypts `plaintext` under `passphrase` with the default (OWASP) Argon2id
/// parameters, returning a self-describing blob ready to write to disk.
pub fn seal(plaintext: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, KeyEncError> {
    seal_with(plaintext, passphrase, &KdfParams::default())
}

/// Like [`seal`] but with explicit Argon2id cost parameters.
pub fn seal_with(
    plaintext: &[u8],
    passphrase: &[u8],
    params: &KdfParams,
) -> Result<Vec<u8>, KeyEncError> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|_| KeyEncError::Rng)?;
    getrandom::fill(&mut nonce).map_err(|_| KeyEncError::Rng)?;

    let header = write_header(&salt, &nonce, params);
    let key = derive_key(passphrase, &salt, params)?;

    let cipher = XChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad: &header })
        .map_err(|_| KeyEncError::Decrypt)?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts a blob produced by [`seal`], returning the key material in a
/// zeroizing buffer. Fails with [`KeyEncError::Decrypt`] on a wrong passphrase
/// or any tampering, and never returns unauthenticated bytes.
pub fn open(blob: &[u8], passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyEncError> {
    if blob.len() < HEADER_LEN || &blob[0..5] != MAGIC {
        return Err(KeyEncError::BadFormat);
    }
    if blob[5] != KDF_ARGON2ID || blob[15] != AEAD_XCHACHA20POLY1305 {
        return Err(KeyEncError::BadFormat);
    }
    let params = KdfParams {
        m_cost: u32::from_le_bytes([blob[6], blob[7], blob[8], blob[9]]),
        t_cost: u32::from_le_bytes([blob[10], blob[11], blob[12], blob[13]]),
        p_cost: blob[14] as u32,
    };
    let header = &blob[0..HEADER_LEN];
    let salt = &blob[16..32];
    let nonce = &blob[32..56];
    let ciphertext = &blob[HEADER_LEN..];

    let key = derive_key(passphrase, salt, &params)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
    let plaintext = cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ciphertext, aad: header })
        .map_err(|_| KeyEncError::Decrypt)?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cheap parameters so the test suite stays fast; real keys use Default.
    fn test_params() -> KdfParams {
        KdfParams { m_cost: 64, t_cost: 1, p_cost: 1 }
    }

    #[test]
    fn roundtrip_recovers_plaintext() {
        let secret = b"32-byte ML-DSA signing-key seed.";
        let blob = seal_with(secret, b"hunter2", &test_params()).unwrap();
        let out = open(&blob, b"hunter2").unwrap();
        assert_eq!(&out[..], secret);
    }

    #[test]
    fn plaintext_is_not_in_the_blob() {
        let secret = b"a very secret 32-byte key seed!!";
        let blob = seal_with(secret, b"pw", &test_params()).unwrap();
        // The raw seed must not appear anywhere in the sealed file.
        assert!(blob.windows(secret.len()).all(|w| w != &secret[..]));
    }

    #[test]
    fn wrong_passphrase_fails() {
        let blob = seal_with(b"seed", b"right", &test_params()).unwrap();
        assert_eq!(open(&blob, b"wrong"), Err(KeyEncError::Decrypt));
    }

    #[test]
    fn tampered_header_is_rejected() {
        let mut blob = seal_with(b"seed", b"pw", &test_params()).unwrap();
        blob[16] ^= 0x01; // flip a salt byte (part of the AAD header)
        assert_eq!(open(&blob, b"pw"), Err(KeyEncError::Decrypt));
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let mut blob = seal_with(b"seed", b"pw", &test_params()).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert_eq!(open(&blob, b"pw"), Err(KeyEncError::Decrypt));
    }

    #[test]
    fn foreign_blob_is_bad_format() {
        assert_eq!(open(b"not a pqm key file at all....", b"pw"), Err(KeyEncError::BadFormat));
        assert_eq!(open(b"", b"pw"), Err(KeyEncError::BadFormat));
    }

    #[test]
    fn params_are_persisted_in_header() {
        let p = KdfParams { m_cost: 128, t_cost: 3, p_cost: 1 };
        let blob = seal_with(b"seed", b"pw", &p).unwrap();
        assert_eq!(u32::from_le_bytes([blob[6], blob[7], blob[8], blob[9]]), 128);
        assert_eq!(u32::from_le_bytes([blob[10], blob[11], blob[12], blob[13]]), 3);
        // open must honour the stored params, not the defaults.
        assert_eq!(&open(&blob, b"pw").unwrap()[..], b"seed");
    }
}

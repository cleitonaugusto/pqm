// Copyright (c) 2026 Cleiton Augusto Correa Bezerra. Licensed under MIT OR Apache-2.0.

//! ML-KEM-1024 session key establishment (NIST FIPS 203).
//!
//! Provides forward-secret session keys for authenticating package installs.
//! The registry encapsulates a 32-byte session key using the installer's
//! public encapsulation key; both sides then use the shared secret to derive
//! per-operation keys.
//!
//! # Key storage
//!
//! | File | Who holds it | Content |
//! |---|---|---|
//! | `installer_ek.bin` | Installer + registry copy | 1568-byte public encapsulation key |
//! | `installer_dk.bin` | Installer only (PRIVATE) | 64-byte seed for decapsulation key |
//!
//! # Example (std)
//!
//! ```rust,no_run
//! use pqm::kem::{KemKeyPair, encapsulate, decapsulate};
//!
//! let keypair = KemKeyPair::generate();
//! keypair.save("installer_kem_dk.bin", "installer_kem_ek.bin").unwrap();
//!
//! let (ciphertext, session_key) = encapsulate("installer_kem_ek.bin").unwrap();
//! // Send `ciphertext` to installer (e.g., over TLS)
//!
//! let dk = KemKeyPair::load_decapsulation_key("installer_kem_dk.bin").unwrap();
//! let session_key = decapsulate(&dk, &ciphertext).unwrap();
//! // Now both sides have session_key for deriving install keys
//! ```

use alloc::vec::Vec;
use core::fmt;
use ml_kem::{
    kem::{Encapsulate, TryDecapsulate},
    DecapsulationKey, EncapsulationKey, Kem, KeyExport, MlKem1024,
};
use zeroize::Zeroizing;

/// Write secret key material to disk with owner-only permissions (0600).
#[cfg(feature = "std")]
fn write_secret_file(path: &str, data: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data)
    }
}

/// Size of the ML-KEM-1024 public encapsulation key in bytes.
pub const EK_BYTES: usize = 1568;
/// Size of the decapsulation key seed stored on disk (FIPS 203: d || z, two 32-byte values).
pub const DK_SEED_BYTES: usize = 64;
/// Size of the established shared secret (session key).
pub const SESSION_KEY_BYTES: usize = 32;

/// A zeroized 32-byte session key derived from ML-KEM encapsulation.
pub type SessionKey = Zeroizing<[u8; SESSION_KEY_BYTES]>;

/// An ML-KEM-1024 key pair.
pub struct KemKeyPair {
    dk: DecapsulationKey<MlKem1024>,
    ek: EncapsulationKey<MlKem1024>,
}

impl KemKeyPair {
    /// Generates a fresh ML-KEM-1024 key pair using the OS CSPRNG.
    #[cfg(feature = "std")]
    pub fn generate() -> Self {
        let (dk, ek) = MlKem1024::generate_keypair();
        Self { dk, ek }
    }

    /// Generates a fresh ML-KEM-1024 key pair using the provided CSPRNG.
    ///
    /// Use this on embedded targets that provide their own hardware RNG.
    pub fn generate_from_rng<R>(rng: &mut R) -> Self
    where
        R: rand_core::CryptoRng,
    {
        let (dk, ek) = MlKem1024::generate_keypair_from_rng(rng);
        Self { dk, ek }
    }

    /// Returns the DK seed bytes (64 bytes: d‖z) without writing to disk.
    pub fn dk_seed_bytes(&self) -> Result<[u8; DK_SEED_BYTES], Error> {
        let seed = self.dk.to_seed().ok_or(Error::KeyExport)?;
        let mut out = [0u8; DK_SEED_BYTES];
        out.copy_from_slice(&seed[..]);
        Ok(out)
    }

    /// Returns the encapsulation key bytes (1568 bytes).
    pub fn ek_bytes(&self) -> Vec<u8> {
        self.ek.to_bytes()[..].to_vec()
    }

    /// Saves the key pair to disk.
    ///
    /// The decapsulation key seed is written with mode 0600 (owner read/write only).
    /// The encapsulation key is public and written with default permissions.
    #[cfg(feature = "std")]
    pub fn save(&self, dk_path: &str, ek_path: &str) -> Result<(), Error> {
        let seed = Zeroizing::new(self.dk_seed_bytes()?);
        write_secret_file(dk_path, &seed[..]).map_err(Error::Io)?;
        let ek_bytes = self.ek.to_bytes();
        std::fs::write(ek_path, &ek_bytes[..]).map_err(Error::Io)?;
        Ok(())
    }

    /// Saves the key pair with the decapsulation key seed **encrypted** under
    /// `passphrase` (feature `keyenc`).
    ///
    /// Like [`save`](Self::save) it writes the secret file `0600` and the public
    /// encapsulation key with default permissions, but the DK seed is sealed with
    /// Argon2id + XChaCha20-Poly1305 (see [`crate::keyenc`]) so the file is useless
    /// without the passphrase. Load it back with
    /// [`load_decapsulation_key_encrypted`](Self::load_decapsulation_key_encrypted).
    #[cfg(feature = "keyenc")]
    pub fn save_encrypted(&self, dk_path: &str, ek_path: &str, passphrase: &[u8]) -> Result<(), Error> {
        let seed = Zeroizing::new(self.dk_seed_bytes()?);
        let blob = crate::keyenc::seal(&seed[..], passphrase).map_err(|_| Error::InvalidKey)?;
        write_secret_file(dk_path, &blob).map_err(Error::Io)?;
        let ek_bytes = self.ek.to_bytes();
        std::fs::write(ek_path, &ek_bytes[..]).map_err(Error::Io)?;
        Ok(())
    }

    /// Loads the decapsulation key from a 64-byte seed file.
    #[cfg(feature = "std")]
    pub fn load_decapsulation_key(dk_path: &str) -> Result<DecapsulationKey<MlKem1024>, Error> {
        let bytes = std::fs::read(dk_path).map_err(Error::Io)?;
        let seed = ml_kem::array::Array::try_from(bytes.as_slice())
            .map_err(|_| Error::InvalidKey)?;
        Ok(DecapsulationKey::<MlKem1024>::from_seed(seed))
    }

    /// Loads the decapsulation key from a file written by
    /// [`save_encrypted`](Self::save_encrypted) (feature `keyenc`). A wrong
    /// passphrase or any tampering fails with [`Error::InvalidKey`].
    #[cfg(feature = "keyenc")]
    pub fn load_decapsulation_key_encrypted(
        dk_path: &str,
        passphrase: &[u8],
    ) -> Result<DecapsulationKey<MlKem1024>, Error> {
        let blob = std::fs::read(dk_path).map_err(Error::Io)?;
        let seed_bytes = crate::keyenc::open(&blob, passphrase).map_err(|_| Error::InvalidKey)?;
        let seed = ml_kem::array::Array::try_from(seed_bytes.as_slice())
            .map_err(|_| Error::InvalidKey)?;
        Ok(DecapsulationKey::<MlKem1024>::from_seed(seed))
    }

    /// Loads the encapsulation key from a 1568-byte file.
    #[cfg(feature = "std")]
    pub fn load_encapsulation_key(ek_path: &str) -> Result<EncapsulationKey<MlKem1024>, Error> {
        let bytes = std::fs::read(ek_path).map_err(Error::Io)?;
        let arr = ml_kem::array::Array::try_from(bytes.as_slice())
            .map_err(|_| Error::InvalidKey)?;
        EncapsulationKey::<MlKem1024>::new(&arr)
            .map_err(|_| Error::InvalidKey)
    }
}

/// Registry: encapsulate a fresh session key using the installer's public key from a file.
///
/// Returns `(ciphertext, session_key)`.
#[cfg(feature = "std")]
pub fn encapsulate(ek_path: &str) -> Result<(Vec<u8>, SessionKey), Error> {
    let ek = KemKeyPair::load_encapsulation_key(ek_path)?;
    let (ct, ss) = ek.encapsulate();
    let mut key = Zeroizing::new([0u8; SESSION_KEY_BYTES]);
    key.copy_from_slice(ss.as_ref());
    Ok((ct[..].to_vec(), key))
}

/// Installer: encapsulate using raw EK bytes and OS CSPRNG (no file I/O).
#[cfg(feature = "std")]
pub fn encapsulate_raw(ek_bytes: &[u8]) -> Result<(Vec<u8>, SessionKey), Error> {
    let arr = ml_kem::array::Array::try_from(ek_bytes)
        .map_err(|_| Error::InvalidKey)?;
    let ek = EncapsulationKey::<MlKem1024>::new(&arr)
        .map_err(|_| Error::InvalidKey)?;
    let (ct, ss) = ek.encapsulate();
    let mut key = Zeroizing::new([0u8; SESSION_KEY_BYTES]);
    key.copy_from_slice(ss.as_ref());
    Ok((ct[..].to_vec(), key))
}

/// Encapsulate using raw EK bytes and a caller-provided CSPRNG.
///
/// Available in `no_std + alloc` contexts. Pass a hardware RNG on embedded.
pub fn encapsulate_raw_with_rng<R>(
    ek_bytes: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, SessionKey), Error>
where
    R: rand_core::CryptoRng + ?Sized,
{
    let arr = ml_kem::array::Array::try_from(ek_bytes)
        .map_err(|_| Error::InvalidKey)?;
    let ek = EncapsulationKey::<MlKem1024>::new(&arr)
        .map_err(|_| Error::InvalidKey)?;
    let (ct, ss) = ek.encapsulate_with_rng(rng);
    let mut key = Zeroizing::new([0u8; SESSION_KEY_BYTES]);
    key.copy_from_slice(ss.as_ref());
    Ok((ct[..].to_vec(), key))
}

/// Decapsulate using raw DK seed bytes (no file I/O).
pub fn decapsulate_from_seed(dk_seed: &[u8], ciphertext: &[u8]) -> Result<SessionKey, Error> {
    let seed = ml_kem::array::Array::try_from(dk_seed)
        .map_err(|_| Error::InvalidKey)?;
    let dk = DecapsulationKey::<MlKem1024>::from_seed(seed);
    decapsulate(&dk, ciphertext)
}

/// Installer: decapsulate the session key from the registry's ciphertext.
pub fn decapsulate(
    dk: &DecapsulationKey<MlKem1024>,
    ciphertext: &[u8],
) -> Result<SessionKey, Error> {
    use ml_kem::Ciphertext;
    let ct = Ciphertext::<MlKem1024>::try_from(ciphertext)
        .map_err(|_| Error::Decapsulation)?;
    let ss = dk.try_decapsulate(&ct)
        .map_err(|_| Error::Decapsulation)?;
    let mut key = Zeroizing::new([0u8; SESSION_KEY_BYTES]);
    key.copy_from_slice(ss.as_ref());
    Ok(key)
}

/// Errors from KEM operations.
#[derive(Debug)]
pub enum Error {
    #[cfg(feature = "std")]
    Io(std::io::Error),
    InvalidKey,
    KeyExport,
    Decapsulation,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "std")]
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::InvalidKey => write!(f, "invalid key"),
            Self::KeyExport => write!(f, "failed to export decapsulation key seed"),
            Self::Decapsulation => write!(f, "decapsulation failed"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    fn ss_bytes(ss: &impl AsRef<[u8]>) -> Vec<u8> {
        ss.as_ref().to_vec()
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_encap_decap_shared_secret_matches() {
        let (dk, ek) = MlKem1024::generate_keypair();
        let (ct, k_registry) = ek.encapsulate();
        let k_installer = dk.try_decapsulate(&ct).expect("decapsulation must succeed");
        assert_eq!(ss_bytes(&k_registry), ss_bytes(&k_installer), "shared secrets must match");
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_wrong_ciphertext_produces_different_key() {
        let (dk, ek) = MlKem1024::generate_keypair();
        let (mut ct, k_real) = ek.encapsulate();
        ct[0] ^= 0xFF;
        let k_wrong = dk.try_decapsulate(&ct).unwrap();
        assert_ne!(ss_bytes(&k_real), ss_bytes(&k_wrong));
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_keypair_save_load_roundtrip() {
        use std::fs;
        let pid = std::process::id();
        let dk_path = format!("/tmp/pqm_test_dk_{pid}.bin");
        let ek_path = format!("/tmp/pqm_test_ek_{pid}.bin");

        let keypair = KemKeyPair::generate();
        keypair.save(&dk_path, &ek_path).unwrap();

        let dk = KemKeyPair::load_decapsulation_key(&dk_path).unwrap();
        let ek = KemKeyPair::load_encapsulation_key(&ek_path).unwrap();

        let (ct, k_registry) = ek.encapsulate();
        let k_installer = dk.try_decapsulate(&ct).unwrap();
        assert_eq!(ss_bytes(&k_registry), ss_bytes(&k_installer));

        fs::remove_file(&dk_path).ok();
        fs::remove_file(&ek_path).ok();
    }
}
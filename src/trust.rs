// Copyright (c) 2026 Cleiton Augusto Correa Bezerra. Licensed under MIT OR Apache-2.0.

//! A signed, hash-chained key log rooted in SLH-DSA (FIPS 205).
//!
//! [`crate::rotation`] answers "which keys does this installer trust?", but
//! leaves open how an installer learns about new keys and revocations. This
//! module closes that gap with two tiers of keys built on different
//! hardness assumptions:
//!
//! | Tier | Algorithm | Hardness assumption | Signs | Lives |
//! |---|---|---|---|---|
//! | Root | SLH-DSA-SHAKE-256s | hash functions only | key events | offline |
//! | Operational | ML-DSA-87 | module lattices | packages | online |
//!
//! The root signs every key event (add, retire, revoke) as an entry in an
//! append-only log. Each entry commits to the hash of the previous one, and
//! the first entry commits to the root's public key. An installer that pins
//! only the 32-byte root fingerprint can therefore:
//!
//! - learn every operational key and its current status, with no other channel;
//! - detect a rewritten or reordered history (the hash chain breaks);
//! - keep trusting the root even if a lattice attack breaks ML-DSA, because
//!   SLH-DSA's security rests on SHA-3 alone. The root can then publish
//!   revocations and new keys while every lattice key is suspect.
//!
//! # Wire format
//!
//! ```text
//! entry body = "pqm-keylog-v1" ‖ seq u64 ‖ prev [32] ‖ timestamp u64
//!              ‖ kind u8 ‖ key_id u32 ‖ (ML-DSA-87 verifying key, if kind = add)
//! signature  = SLH-DSA-SHAKE-256s(root, body, ctx = "pqm-keylog-v1")
//! log file   = "PQMKLOG1" ‖ { len(body) u32 ‖ body ‖ signature }*
//! prev[0]    = SHA3-256("pqm-keylog-genesis" ‖ root verifying key)
//! prev[i+1]  = SHA3-256(body[i] ‖ signature[i])
//! ```
//!
//! All integers are little-endian.
//!
//! # Example
//!
//! ```rust
//! use pqm::dsa::SigningKey;
//! use pqm::rotation::{KeyId, RotatingSigningKey};
//! use pqm::trust::{Event, KeyLog, RootKey};
//!
//! let root = RootKey::generate();
//! let pinned = root.verifying_key().fingerprint(); // publish this out-of-band
//!
//! let op = RotatingSigningKey::from_signing_key(KeyId(1), SigningKey::generate());
//! let mut log = KeyLog::new();
//! log.append(&root, Event::Add(KeyId(1), op.verifying_key()), 1_700_000_000).unwrap();
//!
//! // Installer: knows only `pinned`, receives the root public key and the log.
//! let state = log.verify(&root.verifying_key(), &pinned).unwrap();
//! let packet = op.sign(b"express@4.18.2", 1);
//! assert!(state.registry().verify(&packet, 0).is_some());
//! ```

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;

use sha3::{Digest, Sha3_256};
use slh_dsa::signature::Keypair;
use zeroize::Zeroizing;

use crate::dsa::{VerifyingKey, VK_BYTES};
use crate::rotation::{KeyId, KeyRegistry};

/// SLH-DSA parameter set used for the root key (NIST security category 5).
pub type RootParams = slh_dsa::Shake256s;

/// Domain label: entry prefix and FIPS 205 context string.
const DOMAIN: &[u8] = b"pqm-keylog-v1";
const GENESIS: &[u8] = b"pqm-keylog-genesis";
const FILE_MAGIC: &[u8; 8] = b"PQMKLOG1";

/// Size of an SLH-DSA-SHAKE-256s signature in bytes (FIPS 205, Table 2).
pub const ROOT_SIG_BYTES: usize = 29_792;
/// Size of an SLH-DSA-SHAKE-256s verifying key in bytes.
pub const ROOT_VK_BYTES: usize = 64;
/// Size of an SLH-DSA-SHAKE-256s signing key in bytes.
pub const ROOT_SK_BYTES: usize = 128;

const HEADER_LEN: usize = DOMAIN.len() + 8 + 32 + 8 + 1 + 4;

// ── Root keys ─────────────────────────────────────────────────────────────────

/// The SLH-DSA root signing key. Keep it offline: it is only needed to add,
/// retire or revoke operational keys.
pub struct RootKey(slh_dsa::SigningKey<RootParams>);

impl RootKey {
    /// Generates a root key from the OS CSPRNG.
    #[cfg(feature = "std")]
    pub fn generate() -> Self {
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        Self(slh_dsa::SigningKey::new(&mut rng))
    }

    /// Generates a root key from a caller-provided CSPRNG.
    pub fn generate_from_rng<R: rand_core::CryptoRng + ?Sized>(rng: &mut R) -> Self {
        Self(slh_dsa::SigningKey::new(rng))
    }

    /// Decodes a 128-byte root signing key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TrustError> {
        slh_dsa::SigningKey::try_from(bytes).map(Self).map_err(|_| TrustError::InvalidKey)
    }

    /// Encodes the root signing key (128 bytes, zeroized on drop).
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.to_vec())
    }

    /// Returns the root verifying key.
    pub fn verifying_key(&self) -> RootVerifyingKey {
        RootVerifyingKey(self.0.verifying_key())
    }

    fn sign(&self, body: &[u8]) -> Vec<u8> {
        // Deterministic SLH-DSA (FIPS 205 §10.2 with opt_rand = PK.seed).
        self.0
            .try_sign_with_context(body, DOMAIN, None)
            .expect("context is shorter than 255 bytes")
            .to_vec()
    }
}

/// The SLH-DSA root verifying key. Installers pin its [`fingerprint`](Self::fingerprint).
#[derive(Clone, PartialEq, Eq)]
pub struct RootVerifyingKey(slh_dsa::VerifyingKey<RootParams>);

impl RootVerifyingKey {
    /// Decodes a 64-byte root verifying key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TrustError> {
        slh_dsa::VerifyingKey::try_from(bytes).map(Self).map_err(|_| TrustError::InvalidKey)
    }

    /// Encodes the root verifying key (64 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    /// SHA3-256 of the encoded key: the value installers pin.
    pub fn fingerprint(&self) -> [u8; 32] {
        Sha3_256::digest(self.to_bytes()).into()
    }

    fn verify(&self, body: &[u8], sig: &[u8]) -> bool {
        let Ok(sig) = slh_dsa::Signature::<RootParams>::try_from(sig) else {
            return false;
        };
        self.0.try_verify_with_context(body, DOMAIN, &sig).is_ok()
    }

    fn genesis(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(GENESIS);
        h.update(self.to_bytes());
        h.finalize().into()
    }
}

impl fmt::Debug for RootVerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RootVerifyingKey(")?;
        for b in &self.fingerprint()[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "…)")
    }
}

// ── Events and entries ────────────────────────────────────────────────────────

/// A key event recorded in the log.
#[derive(Clone)]
pub enum Event {
    /// Trust a new operational key. It starts out active.
    Add(KeyId, VerifyingKey),
    /// Stop signing with a key; its existing signatures stay valid.
    Retire(KeyId),
    /// Reject every signature made under a key, permanently.
    Revoke(KeyId),
}

impl Event {
    fn kind(&self) -> u8 {
        match self {
            Self::Add(..) => 1,
            Self::Retire(_) => 2,
            Self::Revoke(_) => 3,
        }
    }

    /// The key this event is about.
    pub fn key_id(&self) -> KeyId {
        match self {
            Self::Add(id, _) | Self::Retire(id) | Self::Revoke(id) => *id,
        }
    }
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Add(id, _) => write!(f, "Add({})", id.0),
            Self::Retire(id) => write!(f, "Retire({})", id.0),
            Self::Revoke(id) => write!(f, "Revoke({})", id.0),
        }
    }
}

/// Status of an operational key after replaying the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStatus {
    /// Signs new packages.
    Active,
    /// No longer signs, but its past signatures still verify.
    Retired,
    /// Signatures under this key are rejected.
    Revoked,
}

/// A decoded, signature-checked log entry.
#[derive(Clone, Debug)]
pub struct Entry {
    /// Position in the log, starting at 0.
    pub seq: u64,
    /// Hash of the previous entry (or the genesis value).
    pub prev: [u8; 32],
    /// Seconds since the Unix epoch, as claimed by the root holder.
    pub timestamp: u64,
    /// What happened.
    pub event: Event,
    /// SHA3-256 of this entry's body and signature.
    pub hash: [u8; 32],
}

#[derive(Clone)]
struct RawEntry {
    body: Vec<u8>,
    sig: Vec<u8>,
}

impl RawEntry {
    fn hash(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(&self.body);
        h.update(&self.sig);
        h.finalize().into()
    }
}

fn encode_body(seq: u64, prev: &[u8; 32], timestamp: u64, event: &Event) -> Vec<u8> {
    let mut b = Vec::with_capacity(HEADER_LEN + VK_BYTES);
    b.extend_from_slice(DOMAIN);
    b.extend_from_slice(&seq.to_le_bytes());
    b.extend_from_slice(prev);
    b.extend_from_slice(&timestamp.to_le_bytes());
    b.push(event.kind());
    b.extend_from_slice(&event.key_id().0.to_le_bytes());
    if let Event::Add(_, vk) = event {
        b.extend_from_slice(&vk.to_bytes());
    }
    b
}

fn decode_body(body: &[u8]) -> Option<(u64, [u8; 32], u64, Event)> {
    if body.len() < HEADER_LEN || &body[..DOMAIN.len()] != DOMAIN {
        return None;
    }
    let mut p = DOMAIN.len();
    let mut take = |n: usize| {
        let s = &body[p..p + n];
        p += n;
        s
    };
    let seq = u64::from_le_bytes(take(8).try_into().ok()?);
    let prev: [u8; 32] = take(32).try_into().ok()?;
    let timestamp = u64::from_le_bytes(take(8).try_into().ok()?);
    let kind = take(1)[0];
    let id = KeyId(u32::from_le_bytes(take(4).try_into().ok()?));
    let rest = &body[HEADER_LEN..];
    let event = match (kind, rest.len()) {
        (1, VK_BYTES) => Event::Add(id, VerifyingKey::from_bytes(rest).ok()?),
        (2, 0) => Event::Retire(id),
        (3, 0) => Event::Revoke(id),
        _ => return None,
    };
    Some((seq, prev, timestamp, event))
}

// ── State ─────────────────────────────────────────────────────────────────────

/// The trust state obtained by replaying a verified log.
pub struct TrustState {
    keys: BTreeMap<u32, (KeyStatus, VerifyingKey)>,
    entries: Vec<Entry>,
    head: [u8; 32],
}

impl TrustState {
    fn empty(genesis: [u8; 32]) -> Self {
        Self { keys: BTreeMap::new(), entries: Vec::new(), head: genesis }
    }

    /// Applies an event, enforcing the log's rules.
    fn apply(&mut self, event: &Event) -> Result<(), TrustError> {
        let id = event.key_id();
        let current = self.keys.get(&id.0).map(|(s, _)| *s);
        match (event, current) {
            (Event::Add(_, vk), None) => {
                self.keys.insert(id.0, (KeyStatus::Active, vk.clone()));
            }
            (Event::Add(..), Some(_)) => return Err(TrustError::KeyIdReused(id)),
            (Event::Retire(_), Some(KeyStatus::Active)) => self.set(id, KeyStatus::Retired),
            (Event::Revoke(_), Some(KeyStatus::Active | KeyStatus::Retired)) => self.set(id, KeyStatus::Revoked),
            (Event::Retire(_) | Event::Revoke(_), None) => return Err(TrustError::UnknownKey(id)),
            (Event::Retire(_) | Event::Revoke(_), Some(_)) => return Err(TrustError::InvalidTransition(id)),
        }
        Ok(())
    }

    fn set(&mut self, id: KeyId, status: KeyStatus) {
        if let Some(entry) = self.keys.get_mut(&id.0) {
            entry.0 = status;
        }
    }

    /// Status of `id`, if the log ever added it.
    pub fn status(&self, id: KeyId) -> Option<KeyStatus> {
        self.keys.get(&id.0).map(|(s, _)| *s)
    }

    /// The verifying key for `id`, if the log ever added it.
    pub fn verifying_key(&self, id: KeyId) -> Option<&VerifyingKey> {
        self.keys.get(&id.0).map(|(_, vk)| vk)
    }

    /// Every key ever added, with its current status, by ascending id.
    pub fn keys(&self) -> impl Iterator<Item = (KeyId, KeyStatus)> + '_ {
        self.keys.iter().map(|(id, (s, _))| (KeyId(*id), *s))
    }

    /// The newest active key, which should sign new packages.
    pub fn active_key(&self) -> Option<KeyId> {
        self.keys
            .iter()
            .rev()
            .find(|(_, (s, _))| *s == KeyStatus::Active)
            .map(|(id, _)| KeyId(*id))
    }

    /// A [`KeyRegistry`] holding the active and retired keys, with revoked
    /// keys marked as such.
    pub fn registry(&self) -> KeyRegistry {
        let mut reg = KeyRegistry::new();
        for (id, (status, vk)) in &self.keys {
            match status {
                KeyStatus::Revoked => reg.revoke(KeyId(*id)),
                _ => reg.register(KeyId(*id), vk.clone()),
            }
        }
        reg
    }

    /// The verified entries, oldest first.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Hash of the newest entry: a compact commitment to the whole history.
    /// Two installers that agree on the head agree on every key event.
    pub fn head(&self) -> [u8; 32] {
        self.head
    }
}

impl fmt::Debug for TrustState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustState")
            .field("keys", &self.keys().collect::<Vec<_>>())
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

// ── The log ───────────────────────────────────────────────────────────────────

/// An append-only, root-signed log of key events.
#[derive(Clone, Default)]
pub struct KeyLog {
    entries: Vec<RawEntry>,
}

impl KeyLog {
    /// An empty log.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the log has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Signs `event` with the root and appends it. The event is checked
    /// against the current state first (no reused ids, no un-revoking), and
    /// the existing log is verified against `root` before anything is signed.
    pub fn append(&mut self, root: &RootKey, event: Event, timestamp: u64) -> Result<Entry, TrustError> {
        let vk = root.verifying_key();
        let mut state = self.replay(&vk)?;
        state.apply(&event)?;
        let seq = self.entries.len() as u64;
        let body = encode_body(seq, &state.head, timestamp, &event);
        let sig = root.sign(&body);
        let raw = RawEntry { body, sig };
        let entry = Entry { seq, prev: state.head, timestamp, event, hash: raw.hash() };
        self.entries.push(raw);
        Ok(entry)
    }

    /// Verifies the log against a root key whose fingerprint the caller has
    /// pinned, and returns the resulting trust state.
    pub fn verify(&self, root: &RootVerifyingKey, pinned_fingerprint: &[u8; 32]) -> Result<TrustState, TrustError> {
        if &root.fingerprint() != pinned_fingerprint {
            return Err(TrustError::RootMismatch);
        }
        self.replay(root)
    }

    fn replay(&self, root: &RootVerifyingKey) -> Result<TrustState, TrustError> {
        let mut state = TrustState::empty(root.genesis());
        for (i, raw) in self.entries.iter().enumerate() {
            let seq = i as u64;
            if !root.verify(&raw.body, &raw.sig) {
                return Err(TrustError::BadSignature(seq));
            }
            let (s, prev, timestamp, event) = decode_body(&raw.body).ok_or(TrustError::Malformed)?;
            if s != seq {
                return Err(TrustError::OutOfOrder(seq));
            }
            if prev != state.head {
                return Err(TrustError::BrokenChain(seq));
            }
            state.apply(&event)?;
            let hash = raw.hash();
            state.entries.push(Entry { seq, prev, timestamp, event, hash });
            state.head = hash;
        }
        Ok(state)
    }

    /// Serializes the log.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::from(&FILE_MAGIC[..]);
        for e in &self.entries {
            out.extend_from_slice(&(e.body.len() as u32).to_le_bytes());
            out.extend_from_slice(&e.body);
            out.extend_from_slice(&e.sig);
        }
        out
    }

    /// Parses a serialized log. Signatures are checked by [`verify`](Self::verify).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TrustError> {
        let rest = bytes.strip_prefix(&FILE_MAGIC[..]).ok_or(TrustError::Malformed)?;
        let mut entries = Vec::new();
        let mut p = 0;
        while p < rest.len() {
            let len = rest.get(p..p + 4).ok_or(TrustError::Malformed)?;
            let len = u32::from_le_bytes(len.try_into().map_err(|_| TrustError::Malformed)?) as usize;
            if len > HEADER_LEN + VK_BYTES {
                return Err(TrustError::Malformed);
            }
            let body = rest.get(p + 4..p + 4 + len).ok_or(TrustError::Malformed)?.to_vec();
            let sig_at = p + 4 + len;
            let sig = rest.get(sig_at..sig_at + ROOT_SIG_BYTES).ok_or(TrustError::Malformed)?.to_vec();
            entries.push(RawEntry { body, sig });
            p = sig_at + ROOT_SIG_BYTES;
        }
        Ok(Self { entries })
    }
}

// ── Errors ────────────────────────────────────────────────────────────────────

/// Why a log or key was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrustError {
    /// The root key does not match the pinned fingerprint.
    RootMismatch,
    /// A key could not be decoded.
    InvalidKey,
    /// The log file is truncated or not a PQM key log.
    Malformed,
    /// Entry `n` does not carry a valid root signature.
    BadSignature(u64),
    /// Entry `n` has the wrong sequence number.
    OutOfOrder(u64),
    /// Entry `n` does not commit to the previous entry.
    BrokenChain(u64),
    /// An `Add` reused an existing key id.
    KeyIdReused(KeyId),
    /// A `Retire`/`Revoke` named a key the log never added.
    UnknownKey(KeyId),
    /// A transition the log forbids, such as un-revoking or retiring twice.
    InvalidTransition(KeyId),
}

impl fmt::Display for TrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootMismatch => f.write_str("root key does not match the pinned fingerprint"),
            Self::InvalidKey => f.write_str("invalid key encoding"),
            Self::Malformed => f.write_str("malformed key log"),
            Self::BadSignature(n) => write!(f, "key log entry {n} has an invalid root signature"),
            Self::OutOfOrder(n) => write!(f, "key log entry {n} is out of order"),
            Self::BrokenChain(n) => write!(f, "key log entry {n} breaks the hash chain"),
            Self::KeyIdReused(id) => write!(f, "key id {} is already in the log", id.0),
            Self::UnknownKey(id) => write!(f, "key {} is not in the log", id.0),
            Self::InvalidTransition(id) => write!(f, "invalid status change for key {}", id.0),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for TrustError {}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::dsa::SigningKey;
    use crate::rotation::RotatingSigningKey;

    fn op(id: u32) -> RotatingSigningKey {
        RotatingSigningKey::from_signing_key(KeyId(id), SigningKey::from_seed_bytes(&[id as u8; 32]).unwrap())
    }

    /// One root for the whole module: SLH-DSA-256s key generation is slow in debug builds.
    fn root() -> &'static RootKey {
        static ROOT: std::sync::OnceLock<RootKey> = std::sync::OnceLock::new();
        ROOT.get_or_init(RootKey::generate)
    }

    /// Add 1, add 2, retire 1 — signed once and shared, since each root
    /// signature costs seconds.
    fn rotated_log() -> KeyLog {
        static LOG: std::sync::OnceLock<KeyLog> = std::sync::OnceLock::new();
        LOG.get_or_init(|| {
            let mut log = KeyLog::new();
            log.append(root(), Event::Add(KeyId(1), op(1).verifying_key()), 10).unwrap();
            log.append(root(), Event::Add(KeyId(2), op(2).verifying_key()), 20).unwrap();
            log.append(root(), Event::Retire(KeyId(1)), 20).unwrap();
            log
        })
        .clone()
    }

    #[test]
    fn sizes_match_fips_205() {
        let vk = root().verifying_key();
        assert_eq!(vk.to_bytes().len(), ROOT_VK_BYTES);
        assert_eq!(root().to_bytes().len(), ROOT_SK_BYTES);
        assert_eq!(rotated_log().entries[0].sig.len(), ROOT_SIG_BYTES);
    }

    #[test]
    fn replay_derives_statuses_and_registry() {
        let log = rotated_log();
        let vk = root().verifying_key();
        let state = log.verify(&vk, &vk.fingerprint()).unwrap();
        assert_eq!(state.status(KeyId(1)), Some(KeyStatus::Retired));
        assert_eq!(state.status(KeyId(2)), Some(KeyStatus::Active));
        assert_eq!(state.active_key(), Some(KeyId(2)));
        // Retired keys still verify; the active one too.
        assert!(state.registry().verify(&op(1).sign(b"a", 1), 0).is_some());
        assert!(state.registry().verify(&op(2).sign(b"a", 1), 0).is_some());
    }

    #[test]
    fn revocation_is_enforced_and_permanent() {
        let mut log = rotated_log();
        log.append(root(), Event::Revoke(KeyId(1)), 30).unwrap();
        let vk = root().verifying_key();
        let state = log.verify(&vk, &vk.fingerprint()).unwrap();
        assert!(state.registry().verify(&op(1).sign(b"a", 1), 0).is_none());
        // No way back: re-adding or retiring a revoked key is refused before signing.
        assert_eq!(log.append(root(), Event::Add(KeyId(1), op(1).verifying_key()), 40).unwrap_err(), TrustError::KeyIdReused(KeyId(1)));
        assert_eq!(log.append(root(), Event::Retire(KeyId(1)), 40).unwrap_err(), TrustError::InvalidTransition(KeyId(1)));
        assert_eq!(log.len(), 4);
    }

    #[test]
    fn serialization_roundtrip() {
        let log = rotated_log();
        let bytes = log.to_bytes();
        let parsed = KeyLog::from_bytes(&bytes).unwrap();
        let vk = root().verifying_key();
        let a = log.verify(&vk, &vk.fingerprint()).unwrap();
        let b = parsed.verify(&vk, &vk.fingerprint()).unwrap();
        assert_eq!(a.head(), b.head());
        assert!(KeyLog::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn wrong_root_is_rejected() {
        let log = rotated_log();
        let other = RootKey::generate_from_rng(&mut rand_core::UnwrapErr(getrandom::SysRng));
        let ovk = other.verifying_key();
        let vk = root().verifying_key();
        // Fingerprint pinning catches a substituted root key...
        assert_eq!(log.verify(&ovk, &vk.fingerprint()).unwrap_err(), TrustError::RootMismatch);
        // ...and a log signed by one root does not verify under another.
        assert_eq!(log.verify(&ovk, &ovk.fingerprint()).unwrap_err(), TrustError::BadSignature(0));
    }

    #[test]
    fn tampering_is_detected() {
        let vk = root().verifying_key();
        let fp = vk.fingerprint();
        let log = rotated_log();

        // Flip a byte in the second entry's body (inside the key id field).
        let mut bytes = log.to_bytes();
        let second = 8 + 4 + log.entries[0].body.len() + ROOT_SIG_BYTES + 4;
        bytes[second + HEADER_LEN - 1] ^= 1;
        let t = KeyLog::from_bytes(&bytes).unwrap();
        assert_eq!(t.verify(&vk, &fp).unwrap_err(), TrustError::BadSignature(1));

        // Dropping an entry (e.g. hiding a revocation in the middle) breaks the chain.
        let mut dropped = rotated_log();
        dropped.entries.remove(1);
        assert_eq!(dropped.verify(&vk, &fp).unwrap_err(), TrustError::OutOfOrder(1));

        // Reordering entries is caught too.
        let mut swapped = rotated_log();
        swapped.entries.swap(1, 2);
        assert!(swapped.verify(&vk, &fp).is_err());
    }

    #[test]
    fn truncation_is_detectable_by_head() {
        // A truncated log is self-consistent (that is inherent to any log),
        // but its head differs, so installers comparing heads notice it.
        let full = rotated_log();
        let mut truncated = rotated_log();
        truncated.entries.pop();
        let vk = root().verifying_key();
        let fp = vk.fingerprint();
        assert_ne!(full.verify(&vk, &fp).unwrap().head(), truncated.verify(&vk, &fp).unwrap().head());
    }
}

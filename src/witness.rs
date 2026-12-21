// Copyright (c) 2026 Cleiton Augusto Correa Bezerra. Licensed under MIT OR Apache-2.0.

//! Witness cosignatures on the key log head, against freeze attacks.
//!
//! A replayed trust bundle is internally valid: every entry still carries a
//! good root signature. An attacker who controls distribution could therefore
//! keep serving an old bundle and hide a revocation (a *freeze attack*).
//!
//! Witnesses close that gap. A witness is an independent party with its own
//! ML-DSA-87 key. It replays the log, checks that it extends the last log it
//! saw, and signs a [`Checkpoint`]: the root fingerprint, the log length, the
//! head hash and the time. An installer that pins witness fingerprints then
//! requires a quorum of cosignatures on the **current** head, each younger
//! than a maximum age. An old bundle can't gather fresh cosignatures, and a
//! forked log can't gather cosignatures from honest witnesses that saw the
//! other branch.
//!
//! # Wire format
//!
//! ```text
//! checkpoint   = "pqm-checkpoint-v1" ‖ root fingerprint [32] ‖ size u64
//!                ‖ head [32] ‖ timestamp u64
//! cosignature  = ML-DSA-87 packet over the checkpoint, nonce = timestamp
//! cosig file   = "PQMCOSG1" ‖ { len u32 ‖ witness verifying key [2592] ‖ cosignature }*
//! ```
//!
//! All integers are little-endian.
//!
//! # Example
//!
//! ```rust
//! use pqm::dsa::SigningKey;
//! use pqm::rotation::KeyId;
//! use pqm::trust::{Event, KeyLog, RootKey};
//! use pqm::witness::{cosign, Checkpoint, Policy};
//!
//! let root = RootKey::generate();
//! let fp = root.verifying_key().fingerprint();
//! let mut log = KeyLog::new();
//! log.append(&root, Event::Add(KeyId(1), SigningKey::generate().verifying_key()), 1_000)?;
//! let state = log.verify(&root.verifying_key(), &fp)?;
//!
//! // A witness cosigns the head it verified.
//! let witness = SigningKey::generate();
//! let cp = Checkpoint::new(&fp, &state, 2_000);
//! let cosig = cosign(&witness, &cp);
//!
//! // The installer pins the witness and requires a fresh cosignature.
//! let policy = Policy { witnesses: vec![witness.verifying_key()], quorum: 1, max_age: 3_600 };
//! assert_eq!(policy.check(&fp, &state, &[cosig], 2_100), Ok(1));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use alloc::vec::Vec;
use core::fmt;

use sha3::{Digest, Sha3_256};

use crate::dsa::{SigningKey, VerifyingKey, VK_BYTES};
use crate::trust::TrustState;

/// Domain label at the start of every checkpoint.
const DOMAIN: &[u8] = b"pqm-checkpoint-v1";
/// Encoded checkpoint length.
pub const CHECKPOINT_BYTES: usize = DOMAIN.len() + 32 + 8 + 32 + 8;
/// Magic bytes of a cosignature file.
pub const COSIG_FILE_MAGIC: &[u8; 8] = b"PQMCOSG1";
/// How far in the future a checkpoint timestamp may be, to absorb clock skew.
pub const MAX_CLOCK_SKEW: u64 = 300;

/// What a witness vouches for: this root's log had `size` entries ending in
/// `head` at `timestamp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// SHA3-256 of the root verifying key.
    pub root_fingerprint: [u8; 32],
    /// Number of entries in the log.
    pub size: u64,
    /// Hash of the newest entry.
    pub head: [u8; 32],
    /// Seconds since the Unix epoch, by the witness's clock.
    pub timestamp: u64,
}

impl Checkpoint {
    /// The checkpoint of a verified log at `timestamp`.
    pub fn new(root_fingerprint: &[u8; 32], state: &TrustState, timestamp: u64) -> Self {
        Self {
            root_fingerprint: *root_fingerprint,
            size: state.entries().len() as u64,
            head: state.head(),
            timestamp,
        }
    }

    /// Canonical encoding, the exact bytes a witness signs.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(CHECKPOINT_BYTES);
        b.extend_from_slice(DOMAIN);
        b.extend_from_slice(&self.root_fingerprint);
        b.extend_from_slice(&self.size.to_le_bytes());
        b.extend_from_slice(&self.head);
        b.extend_from_slice(&self.timestamp.to_le_bytes());
        b
    }

    /// Decodes a checkpoint; `None` unless the bytes are exactly one checkpoint.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != CHECKPOINT_BYTES {
            return None;
        }
        let rest = bytes.strip_prefix(DOMAIN)?;
        let (fp, rest) = rest.split_at(32);
        let (size, rest) = rest.split_at(8);
        let (head, ts) = rest.split_at(32);
        Some(Self {
            root_fingerprint: fp.try_into().ok()?,
            size: u64::from_le_bytes(size.try_into().ok()?),
            head: head.try_into().ok()?,
            timestamp: u64::from_le_bytes(ts.try_into().ok()?),
        })
    }
}

/// Signs a checkpoint with a witness key. The timestamp doubles as the
/// packet nonce, so it must be non-zero.
pub fn cosign(witness: &SigningKey, checkpoint: &Checkpoint) -> Vec<u8> {
    witness.sign(&checkpoint.to_bytes(), checkpoint.timestamp)
}

/// Verifies one cosignature against a witness key and returns its checkpoint.
pub fn open(witness: &VerifyingKey, cosignature: &[u8]) -> Option<Checkpoint> {
    let (payload, nonce) = witness.verify(cosignature, 0)?;
    let cp = Checkpoint::from_bytes(payload)?;
    (cp.timestamp == nonce).then_some(cp)
}

/// SHA3-256 of a witness verifying key: what installers pin.
pub fn fingerprint(witness: &VerifyingKey) -> [u8; 32] {
    Sha3_256::digest(witness.to_bytes()).into()
}

/// Why a witness requirement was not met.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WitnessError {
    /// The policy asks for more witnesses than it pins, or for none.
    BadPolicy,
    /// Fewer than `quorum` pinned witnesses cosigned the current head
    /// within the allowed age. `found` counts the ones that did.
    QuorumNotMet {
        /// Witnesses with a valid, fresh cosignature on the current head.
        found: usize,
        /// Witnesses required.
        quorum: usize,
    },
}

impl fmt::Display for WitnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadPolicy => f.write_str("witness quorum must be between 1 and the number of pinned witnesses"),
            Self::QuorumNotMet { found, quorum } => write!(
                f,
                "{found} of {quorum} required witnesses cosigned the current key log head recently enough"
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for WitnessError {}

/// What an installer requires before trusting a key log.
#[derive(Clone)]
pub struct Policy {
    /// Pinned witness keys.
    pub witnesses: Vec<VerifyingKey>,
    /// How many distinct pinned witnesses must cosign.
    pub quorum: usize,
    /// Maximum cosignature age in seconds.
    pub max_age: u64,
}

impl Policy {
    /// Counts the pinned witnesses that cosigned exactly this root's current
    /// head, no earlier than `now - max_age` and no later than
    /// `now + MAX_CLOCK_SKEW`. Each witness counts once however many
    /// cosignatures it contributed; cosignatures from unpinned keys, on other
    /// roots or on older heads are ignored.
    pub fn check(
        &self,
        root_fingerprint: &[u8; 32],
        state: &TrustState,
        cosignatures: &[Vec<u8>],
        now: u64,
    ) -> Result<usize, WitnessError> {
        if self.quorum == 0 || self.quorum > self.witnesses.len() {
            return Err(WitnessError::BadPolicy);
        }
        let size = state.entries().len() as u64;
        let head = state.head();
        let oldest = now.saturating_sub(self.max_age);
        let newest = now.saturating_add(MAX_CLOCK_SKEW);
        let found = self
            .witnesses
            .iter()
            .filter(|w| {
                cosignatures.iter().any(|c| {
                    open(w, c).is_some_and(|cp| {
                        cp.root_fingerprint == *root_fingerprint
                            && cp.size == size
                            && cp.head == head
                            && (oldest..=newest).contains(&cp.timestamp)
                    })
                })
            })
            .count();
        if found >= self.quorum {
            Ok(found)
        } else {
            Err(WitnessError::QuorumNotMet { found, quorum: self.quorum })
        }
    }
}

/// Encodes cosignatures, each with its witness key, as a cosignature file.
pub fn encode_file(cosignatures: &[(VerifyingKey, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::from(&COSIG_FILE_MAGIC[..]);
    for (vk, sig) in cosignatures {
        let vk = vk.to_bytes();
        out.extend_from_slice(&((vk.len() + sig.len()) as u32).to_le_bytes());
        out.extend_from_slice(&vk);
        out.extend_from_slice(sig);
    }
    out
}

/// Largest record accepted in a cosignature file: key, checkpoint, nonce and signature.
const MAX_RECORD: usize = VK_BYTES + CHECKPOINT_BYTES + crate::dsa::OVERHEAD;

/// Parses a cosignature file into `(witness key, cosignature)` pairs.
/// Signatures are checked later, by [`Policy::check`].
pub fn decode_file(bytes: &[u8]) -> Option<Vec<(VerifyingKey, Vec<u8>)>> {
    let mut rest = bytes.strip_prefix(&COSIG_FILE_MAGIC[..])?;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let len = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        if !(VK_BYTES..=MAX_RECORD).contains(&len) {
            return None;
        }
        let record = rest.get(4..4 + len)?;
        let (vk, sig) = record.split_at(VK_BYTES);
        out.push((VerifyingKey::from_bytes(vk).ok()?, sig.to_vec()));
        rest = &rest[4 + len..];
    }
    Some(out)
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::rotation::KeyId;
    use crate::trust::{Event, KeyLog, RootKey};
    use std::sync::OnceLock;

    struct Fixture {
        fp: [u8; 32],
        old: TrustState,
        new: TrustState,
        w1: SigningKey,
        w2: SigningKey,
    }

    fn fixture() -> &'static Fixture {
        static F: OnceLock<Fixture> = OnceLock::new();
        F.get_or_init(|| {
            let root = RootKey::generate();
            let vk = root.verifying_key();
            let fp = vk.fingerprint();
            let mut log = KeyLog::new();
            log.append(&root, Event::Add(KeyId(1), SigningKey::generate().verifying_key()), 10).unwrap();
            let old = log.verify(&vk, &fp).unwrap();
            log.append(&root, Event::Revoke(KeyId(1)), 20).unwrap();
            let new = log.verify(&vk, &fp).unwrap();
            Fixture { fp, old, new, w1: SigningKey::generate(), w2: SigningKey::generate() }
        })
    }

    fn policy(quorum: usize) -> Policy {
        let f = fixture();
        Policy { witnesses: vec![f.w1.verifying_key(), f.w2.verifying_key()], quorum, max_age: 100 }
    }

    #[test]
    fn checkpoint_roundtrip() {
        let f = fixture();
        let cp = Checkpoint::new(&f.fp, &f.new, 7);
        assert_eq!(Checkpoint::from_bytes(&cp.to_bytes()), Some(cp));
        assert_eq!(cp.size, 2);
        assert_eq!(open(&f.w1.verifying_key(), &cosign(&f.w1, &cp)), Some(cp));
        assert_eq!(open(&f.w2.verifying_key(), &cosign(&f.w1, &cp)), None);
    }

    #[test]
    fn quorum_of_fresh_cosignatures_on_current_head() {
        let f = fixture();
        let cp = Checkpoint::new(&f.fp, &f.new, 1_000);
        let sigs = [cosign(&f.w1, &cp), cosign(&f.w2, &cp)];
        assert_eq!(policy(2).check(&f.fp, &f.new, &sigs, 1_050), Ok(2));
        // The same witness twice still counts once.
        let dup = [cosign(&f.w1, &cp), cosign(&f.w1, &cp)];
        assert_eq!(
            policy(2).check(&f.fp, &f.new, &dup, 1_050),
            Err(WitnessError::QuorumNotMet { found: 1, quorum: 2 })
        );
    }

    #[test]
    fn frozen_bundle_is_rejected() {
        let f = fixture();
        // Witnesses cosigned the old head; the attacker replays it after a revocation.
        let old_cp = Checkpoint::new(&f.fp, &f.old, 1_000);
        let sigs = [cosign(&f.w1, &old_cp), cosign(&f.w2, &old_cp)];
        // Old cosignatures don't vouch for the new head...
        assert!(policy(1).check(&f.fp, &f.new, &sigs, 1_050).is_err());
        // ...and replaying the old bundle fails once the cosignatures age out.
        assert_eq!(policy(1).check(&f.fp, &f.old, &sigs, 1_050), Ok(2));
        assert!(policy(1).check(&f.fp, &f.old, &sigs, 1_101).is_err());
    }

    #[test]
    fn other_root_future_time_and_unpinned_keys_do_not_count() {
        let f = fixture();
        let mut other = Checkpoint::new(&f.fp, &f.new, 1_000);
        other.root_fingerprint = [9; 32];
        assert!(policy(1).check(&f.fp, &f.new, &[cosign(&f.w1, &other)], 1_000).is_err());

        let future = Checkpoint::new(&f.fp, &f.new, 1_000 + MAX_CLOCK_SKEW + 1);
        assert!(policy(1).check(&f.fp, &f.new, &[cosign(&f.w1, &future)], 1_000).is_err());

        let stranger = SigningKey::generate();
        let cp = Checkpoint::new(&f.fp, &f.new, 1_000);
        assert!(policy(1).check(&f.fp, &f.new, &[cosign(&stranger, &cp)], 1_000).is_err());
    }

    #[test]
    fn bad_policy() {
        let f = fixture();
        assert_eq!(policy(0).check(&f.fp, &f.new, &[], 0), Err(WitnessError::BadPolicy));
        assert_eq!(policy(3).check(&f.fp, &f.new, &[], 0), Err(WitnessError::BadPolicy));
    }

    #[test]
    fn cosig_file_roundtrip_and_garbage() {
        let f = fixture();
        let cp = Checkpoint::new(&f.fp, &f.new, 5);
        let file = encode_file(&[(f.w1.verifying_key(), cosign(&f.w1, &cp))]);
        let parsed = decode_file(&file).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(fingerprint(&parsed[0].0), fingerprint(&f.w1.verifying_key()));
        assert!(decode_file(&file[..file.len() - 1]).is_none());
        assert!(decode_file(b"PQMCOSG1\xff\xff\xff\xff").is_none());
        assert!(decode_file(b"nope").is_none());
        assert_eq!(decode_file(COSIG_FILE_MAGIC).unwrap().len(), 0);
    }
}

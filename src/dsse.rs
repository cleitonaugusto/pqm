// Copyright (c) 2026 Cleiton Augusto Correa Bezerra. Licensed under MIT OR Apache-2.0.

//! DSSE envelopes with ML-DSA-87 signatures (feature `dsse`).
//!
//! [DSSE](https://github.com/secure-systems-lab/dsse) (Dead Simple Signing
//! Envelope) is the wire format that in-toto and SLSA provenance tooling speak.
//! This module wraps PQM's post-quantum signatures in that envelope, so an
//! in-toto attestation signed here is a drop-in for the ecosystem's existing
//! verifiers — except the signature is ML-DSA-87 (FIPS 204), not a classical
//! Ed25519 or ECDSA one that a quantum adversary could forge.
//!
//! The signature covers the DSSE **pre-authentication encoding** (PAE), not the
//! raw payload, so the `payloadType` is authenticated together with the payload
//! and a signature cannot be lifted onto a body of another type.
//!
//! ```text
//! PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body
//! ```
//!
//! # Example
//!
//! ```rust
//! use pqm::dsa::SigningKey;
//! use pqm::dsse::{self, Envelope};
//!
//! let sk = SigningKey::generate();
//! let vk = sk.verifying_key();
//!
//! // Build an in-toto Statement about a built artifact and seal it in a DSSE envelope.
//! let payload = dsse::in_toto_statement(
//!     "express-4.18.2.tgz",
//!     "sha3-256",
//!     "abc123",
//!     "https://slsa.dev/provenance/v1",
//!     serde_json::json!({ "buildType": "https://example.com/pqm-build" }),
//! );
//! let env = Envelope::sign(dsse::INTOTO_PAYLOAD_TYPE, &payload, &sk);
//!
//! // Ship it as JSON; a verifier parses it and checks the signature.
//! let json = env.to_json();
//! let parsed = Envelope::from_json(&json).unwrap();
//! assert!(parsed.verify(&vk));
//! ```

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use base64::engine::general_purpose::STANDARD as B64;
use core::fmt;
use serde::{Deserialize, Serialize};

use crate::dsa::{SigningKey, VerifyingKey};

/// `payloadType` for an in-toto Statement, per the in-toto attestation spec.
pub const INTOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

const HEX: &[u8; 16] = b"0123456789abcdef";

/// DSSE pre-authentication encoding of `payload_type` and `payload`.
///
/// `PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body`,
/// where each `LEN` is the ASCII-decimal UTF-8 byte length of what follows.
fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let header = alloc::format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    out
}

/// A `keyid` for DSSE: the lowercase hex SHA3-256 of the ML-DSA-87 verifying key.
///
/// It only tells a verifier which key a signature claims to be from; the proof is
/// always the signature itself, checked against a key the verifier already trusts.
pub fn keyid(vk: &VerifyingKey) -> String {
    use sha3::{Digest, Sha3_256};
    let digest = Sha3_256::digest(vk.to_bytes());
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// One signature inside a DSSE [`Envelope`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Signature {
    /// Hint identifying the signing key (see [`keyid`]). May be empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub keyid: String,
    /// The raw ML-DSA-87 signature over the PAE, base64 (standard) in JSON.
    #[serde(with = "b64")]
    pub sig: Vec<u8>,
}

/// A DSSE envelope: a payload, its type, and one or more signatures over the PAE.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Envelope {
    /// The payload's media type, e.g. [`INTOTO_PAYLOAD_TYPE`]. Authenticated by the PAE.
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    /// The payload bytes, base64 (standard) in JSON.
    #[serde(with = "b64")]
    pub payload: Vec<u8>,
    /// Signatures over `PAE(payload_type, payload)`.
    pub signatures: Vec<Signature>,
}

impl Envelope {
    /// Builds an envelope and signs it once with `sk`.
    pub fn sign(payload_type: &str, payload: &[u8], sk: &SigningKey) -> Self {
        let kid = keyid(&sk.verifying_key());
        let sig = sk.sign_raw(&pae(payload_type, payload));
        Envelope {
            payload_type: String::from(payload_type),
            payload: payload.to_vec(),
            signatures: vec![Signature { keyid: kid, sig }],
        }
    }

    /// Adds another signature over the same payload (threshold / multi-signer use).
    pub fn add_signature(&mut self, sk: &SigningKey) {
        let kid = keyid(&sk.verifying_key());
        let sig = sk.sign_raw(&pae(&self.payload_type, &self.payload));
        self.signatures.push(Signature { keyid: kid, sig });
    }

    /// Returns true if **any** signature verifies against `vk`.
    ///
    /// Callers needing a threshold over distinct keys should iterate the keys
    /// and count how many pass.
    pub fn verify(&self, vk: &VerifyingKey) -> bool {
        let msg = pae(&self.payload_type, &self.payload);
        self.signatures.iter().any(|s| vk.verify_raw(&msg, &s.sig))
    }

    /// Serializes to canonical DSSE JSON (`payload` and `sig` base64-encoded).
    pub fn to_json(&self) -> String {
        // The struct is plain data with no un-serializable values, so this holds.
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Parses a DSSE JSON envelope. Does not verify any signature.
    pub fn from_json(json: &str) -> Result<Self, Error> {
        serde_json::from_str(json).map_err(|_| Error::BadJson)
    }
}

/// Builds the bytes of an in-toto Statement (v1) for one subject.
///
/// `digest_alg` / `digest_hex` describe the subject (for example `"sha3-256"`
/// and the lowercase hex digest). The result is meant to be the payload of an
/// [`Envelope`] with [`INTOTO_PAYLOAD_TYPE`].
pub fn in_toto_statement(
    subject_name: &str,
    digest_alg: &str,
    digest_hex: &str,
    predicate_type: &str,
    predicate: serde_json::Value,
) -> Vec<u8> {
    let stmt = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": subject_name,
            "digest": { digest_alg: digest_hex },
        }],
        "predicateType": predicate_type,
        "predicate": predicate,
    });
    // `stmt` is a finite JSON value built here, so serialization cannot fail.
    serde_json::to_vec(&stmt).unwrap_or_default()
}

/// base64 (standard) for the `Vec<u8>` fields, matching the DSSE JSON schema.
mod b64 {
    use super::B64;
    use alloc::string::String;
    use alloc::vec::Vec;
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&B64.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        B64.decode(s.as_bytes()).map_err(serde::de::Error::custom)
    }
}

/// Errors from DSSE operations.
#[derive(Debug)]
pub enum Error {
    /// The JSON was not a well-formed DSSE envelope.
    BadJson,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadJson => write!(f, "malformed DSSE envelope JSON"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsa::SigningKey;

    #[test]
    fn pae_matches_dsse_spec_vector() {
        // Official DSSE protocol example.
        let got = pae("http://example.com/HelloWorld", b"hello world");
        assert_eq!(got, b"DSSEv1 29 http://example.com/HelloWorld 11 hello world");
    }

    #[test]
    fn sign_verify_roundtrip() {
        let sk = SigningKey::generate();
        let vk = sk.verifying_key();
        let env = Envelope::sign("application/vnd.test+json", b"{\"k\":1}", &sk);
        assert!(env.verify(&vk));
        assert_eq!(env.payload_type, "application/vnd.test+json");
        assert_eq!(env.signatures.len(), 1);
        assert_eq!(env.signatures[0].keyid, keyid(&vk));
    }

    #[test]
    fn json_roundtrip_then_verify() {
        let sk = SigningKey::generate();
        let vk = sk.verifying_key();
        let env = Envelope::sign("application/vnd.test+json", b"payload-bytes", &sk);
        let json = env.to_json();
        assert!(json.contains("\"payloadType\":\"application/vnd.test+json\""));
        let parsed = Envelope::from_json(&json).expect("valid JSON");
        assert_eq!(parsed.payload, b"payload-bytes");
        assert!(parsed.verify(&vk));
    }

    #[test]
    fn tampered_payload_rejected() {
        let sk = SigningKey::generate();
        let vk = sk.verifying_key();
        let mut env = Envelope::sign("t", b"original", &sk);
        env.payload = b"tampered".to_vec();
        assert!(!env.verify(&vk));
    }

    #[test]
    fn tampered_type_rejected() {
        // A signature over one payloadType must not verify under another.
        let sk = SigningKey::generate();
        let vk = sk.verifying_key();
        let mut env = Envelope::sign("type/a", b"body", &sk);
        env.payload_type = String::from("type/b");
        assert!(!env.verify(&vk));
    }

    #[test]
    fn tampered_signature_rejected() {
        let sk = SigningKey::generate();
        let vk = sk.verifying_key();
        let mut env = Envelope::sign("t", b"body", &sk);
        let last = env.signatures[0].sig.len() - 1;
        env.signatures[0].sig[last] ^= 0x01;
        assert!(!env.verify(&vk));
    }

    #[test]
    fn wrong_key_rejected() {
        let sk = SigningKey::generate();
        let other = SigningKey::generate();
        let env = Envelope::sign("t", b"body", &sk);
        assert!(!env.verify(&other.verifying_key()));
    }

    #[test]
    fn multi_signature_each_key_verifies() {
        let sk1 = SigningKey::generate();
        let sk2 = SigningKey::generate();
        let mut env = Envelope::sign("t", b"body", &sk1);
        env.add_signature(&sk2);
        assert_eq!(env.signatures.len(), 2);
        assert!(env.verify(&sk1.verifying_key()));
        assert!(env.verify(&sk2.verifying_key()));
        // A third, unrelated key still does not verify.
        assert!(!env.verify(&SigningKey::generate().verifying_key()));
    }

    #[test]
    fn keyid_is_64_hex_chars() {
        let vk = SigningKey::generate().verifying_key();
        let kid = keyid(&vk);
        assert_eq!(kid.len(), 64);
        assert!(kid.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }

    #[test]
    fn in_toto_statement_signs_and_verifies() {
        let sk = SigningKey::generate();
        let vk = sk.verifying_key();
        let payload = in_toto_statement(
            "express-4.18.2.tgz",
            "sha3-256",
            "deadbeef",
            "https://slsa.dev/provenance/v1",
            serde_json::json!({ "buildType": "https://example.com/pqm-build" }),
        );
        let env = Envelope::sign(INTOTO_PAYLOAD_TYPE, &payload, &sk);
        assert_eq!(env.payload_type, INTOTO_PAYLOAD_TYPE);

        let parsed = Envelope::from_json(&env.to_json()).unwrap();
        assert!(parsed.verify(&vk));

        // The parsed payload is a well-formed in-toto Statement.
        let stmt: serde_json::Value = serde_json::from_slice(&parsed.payload).unwrap();
        assert_eq!(stmt["_type"], "https://in-toto.io/Statement/v1");
        assert_eq!(stmt["subject"][0]["digest"]["sha3-256"], "deadbeef");
        assert_eq!(stmt["predicateType"], "https://slsa.dev/provenance/v1");
    }

    #[test]
    fn from_json_rejects_garbage() {
        assert!(Envelope::from_json("not json").is_err());
        assert!(Envelope::from_json("{}").is_err());
    }
}

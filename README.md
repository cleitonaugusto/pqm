# PQM — Post-Quantum Manager

![MSRV 1.87](https://img.shields.io/badge/MSRV-1.87-blue)
![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)
![no_std](https://img.shields.io/badge/no__std-alloc-green)

**Post-quantum package signing and verification for the software supply chain.**

A signature made today with RSA or ECDSA can be forged once a large enough quantum
computer exists, and package signatures live for years. PQM signs packages with
**ML-DSA-87** (FIPS 204), establishes session keys with **ML-KEM-1024** (FIPS 203),
and can combine ML-KEM with X25519 so an attacker has to break both.

PQM ships as two things:

- **`pqm` crate**: a small, `no_std`-capable Rust library with wire formats, anti-replay
  nonces, key rotation and revocation built around the RustCrypto
  [`ml-dsa`](https://crates.io/crates/ml-dsa) and [`ml-kem`](https://crates.io/crates/ml-kem) crates.
- **`pqm` CLI**: signs, verifies and installs package artifacts with a lockfile,
  an audit log and a compliance report that re-verifies everything it lists.

## Quick start

```console
$ cargo install --path .
$ pqm init
Generated ML-DSA-87 signing key 1
  fingerprint  5b0e8976011e136451e72a6e2890eac9279f0bacebd16542558c3f82509d4b2b
Initialised .pqm/ (lockfile, keys, signature store, content-addressed store)

$ pqm publish app.tgz --name app@1.0.0
Signed app@1.0.0
  sha3-256   eead70d16a2ff2048a5046d84a481b0f6f9a9b298aabf75fa6dcae13e6e58853
  key        1 (ML-DSA-87)
  nonce      1
  signature  app.tgz.pqmsig (4727 bytes)

$ pqm install app.tgz
Installed app@1.0.0 -> .pqm/cas/eead70d16a2ff2048a5046d84a481b0f6f9a9b298aabf75fa6dcae13e6e58853

$ echo backdoor >> app.tgz && pqm verify app.tgz
error: verification FAILED for app.tgz: content does not match the signature (signed sha3-256 eead70d16a2ff204, file has 0d4545c4634be826)
```

| Command | What it does |
|---|---|
| `pqm init` | Creates `.pqm/` and an ML-DSA-87 signing key (secret seed stored `0600`) |
| `pqm publish <file> [--name N]` | Signs `{name, SHA3-256, size}` and writes `<file>.pqmsig` |
| `pqm verify <file> [--sig S]` | Checks the signature, the key's status and the content digest |
| `pqm install <file> [--sig S]` | Verifies, then stores the file in the content-addressed store |
| `pqm rotate-key [--revoke ID]` | Starts a new key (old signatures stay valid) or revokes an old one |
| `pqm keys` | Lists keys with their SHA3-256 fingerprints and status |
| `pqm compliance-report [--format json]` | Re-verifies every package now; exits non-zero on any failure |
| `pqm hybrid` | Runs a live X25519 + ML-KEM-1024 exchange with fresh keys |

Every failed check exits with a non-zero status, so the commands can gate CI.

## Library

```rust
use pqm::dsa::SigningKey;

let sk = SigningKey::generate();
let vk = sk.verifying_key();

let packet = sk.sign(b"express@4.18.2,sha3-256:abc123", 1);
let (payload, nonce) = vk.verify(&packet, 0).expect("valid signature");
assert_eq!(payload, b"express@4.18.2,sha3-256:abc123");
assert!(vk.verify(&packet, nonce).is_none()); // replay rejected
```

| Module | Provides |
|---|---|
| `dsa` | ML-DSA-87 signing; packet = `payload ‖ nonce ‖ signature` |
| `kem` | ML-KEM-1024 key pairs, encapsulation, key files |
| `hybrid` | X25519 + ML-KEM-1024 key establishment (feature `hybrid`) |
| `channel` | HMAC-SHA3-256 authenticated messages with per-domain keys |
| `rotation` | Key IDs, `KeyRegistry` with multiple active keys and revocation |
| `nonce` | Monotonic nonce generators and replay trackers (lock-free variant) |
| `signer` | `Signer` trait so keys can move into an HSM later |

### Features

| Feature | Default | Enables |
|---|---|---|
| `std` | ✓ | OS CSPRNG, key files on disk |
| `hybrid` | ✓ | `HybridEncapsulator` / `HybridDecapsulator` (X25519 via `x25519-dalek`) |
| `cli` | ✓ | The `pqm` binary (adds `serde`, `serde_json`) |

`cargo build --no-default-features` gives a `no_std + alloc` library. Use the
`*_from_rng` / `*_with_rng` functions to supply a hardware RNG.

## Design

```
src/
├── lib.rs       crate docs, prelude
├── dsa.rs       ML-DSA-87 signing / verification
├── kem.rs       ML-KEM-1024 key establishment
├── hybrid.rs    X25519 + ML-KEM-1024 combiner
├── channel.rs   HMAC-SHA3-256 authenticated channel
├── rotation.rs  key IDs, registry, revocation
├── nonce.rs     anti-replay nonces
├── signer.rs    signing-backend trait
└── main.rs      the `pqm` CLI
```

- **Signed statement.** `publish` signs `pqm-pkg-v1 \n name \n sha3-256 \n size`, not the raw
  file. Verification recomputes the digest, so a valid signature over different bytes is useless.
- **Key rotation without downtime.** Each signature carries a 4-byte key ID. Rotation marks the
  old key *retired* (still verifies). Revocation rejects it outright, even for valid signatures.
- **Pinned keys.** The lockfile pins each public key by SHA3-256 fingerprint. A swapped `.pub`
  file is detected before any signature is checked.
- **Crash-safe lockfile.** Writes go to a temp file and are renamed into place.
- **Secrets.** Seed files are created `0600` inside a `0700` directory. In-memory secrets use `Zeroizing`.

## Testing

```console
$ cargo test                               # 45 unit, 9 end-to-end CLI, 6 doctests
$ cargo test --no-default-features --lib   # no_std + alloc build
$ cargo clippy --all-targets -- -D warnings
```

The end-to-end suite in `tests/cli.rs` runs the real binary against tampered content, tampered
signatures, signatures from a different key with the same ID, revoked keys and a corrupted
content-addressed store.

## Security

PQM has **not** been independently audited. Read [SECURITY.md](SECURITY.md) before relying on it.
Known limitations:

- **Hybrid combiner.** It hashes the two shared secrets only. It does not yet bind the ciphertext
  and public keys the way [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) does.
- **CNSA 2.0.** The parameter sets (ML-KEM-1024, ML-DSA-87) are the ones CNSA 2.0 requires.
  CNSA 2.0 specifies SHA-384/512 for hashing, though, and PQM digests packages with SHA3-256.
- **Trust distribution.** The CLI keeps public keys in the local project. Distributing registry
  keys to installers (and signed revocation notices) is not implemented yet.
- **No registry or network transport.** Packages are local files today.

## Roadmap

See [ROADMAP.md](ROADMAP.md). Next steps: `pqm-hybrid-v2` with ciphertext and public-key
binding, signed revocation notices, a registry protocol over the hybrid channel, and HSM signers.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.

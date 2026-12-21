# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.3.1] - 2026-12-21

### Changed

- Crate metadata for crates.io and docs.rs (repository, documentation, docs.rs all-features).
- ROADMAP.md is now a technical roadmap.
- README: CI badge, `cargo install pqm`, context on the December 2026 migration push.

### Fixed

- `no_std` test build (unused import, `std`-only KEM tests now gated) and leftover test payloads.

## [0.3.0] - 2026-12-14

### Fixed

- The `std` and `hybrid` Cargo features were used in the code but never declared,
  so key generation, key files, ML-KEM encapsulation, the hybrid exchange and
  25 of the 45 unit tests were silently compiled out. Both features are now
  declared and on by default.
- `KemKeyPair::save` did not compile once enabled. It now writes the
  decapsulation seed with mode `0600` through a zeroized buffer.
- Documentation stated ML-KEM-768 / ML-DSA-65; the code uses ML-KEM-1024 / ML-DSA-87.
- `HybridDecapsulator::new` documented a 32-byte seed; ML-KEM seeds are 64 bytes.

### Changed

- **CLI rewritten.** Every command now performs real cryptography. Previously
  `install`, `publish`, `verify` and `hybrid` only printed fixed success messages.
  `publish` signs with ML-DSA-87, `verify`/`install` check the signature, key
  status and SHA3-256 digest, and `compliance-report` re-verifies every package.
  All failures exit non-zero.
- `ChannelDomain::C2` and `ChannelDomain::Mesh` renamed to `Registry` and `Peer`
  (salts `pqm-registry-v1`, `pqm-peer-v1`). Leftover drone/ground-station
  terminology removed from docs and tests.
- `serde`/`serde_json` are now optional, behind the new default `cli` feature,
  so the library no longer depends on them.

### Added

- **`pqm::trust`: an SLH-DSA-rooted key log.** An SLH-DSA-SHAKE-256s (FIPS 205) root key
  signs every operational key event (add, retire, revoke) into an append-only,
  hash-chained log. Installers pin a 32-byte root fingerprint and replay the log
  to learn every key and revocation. The root's security does not depend on lattices.
- CLI: `export-trust`, `log`, and `verify --trust <bundle> --root <fingerprint>`, so
  installers can verify packages with no project and no keys of their own.
  `rotate-key` and `--revoke` are now root-signed log entries, and the lockfile pins
  the root fingerprint instead of storing key statuses.
- `examples/timings.rs` with measured latency and sizes for every operation.
- `pqm keys` and `pqm rotate-key --revoke <id>`; public keys pinned by fingerprint.
- `hybrid::x25519_public_key` and `RotatingSigningKey::from_signing_key` / `signing_key`.
- End-to-end CLI test suite (`tests/cli.rs`), including forged key logs and substituted
  roots; all doc examples now compile and run.
- CI (test on stable and MSRV 1.87, feature matrix, clippy, rustdoc), `SECURITY.md`,
  license files, crate metadata.

### Removed

- Unused dev-dependencies `criterion` and `hex`.

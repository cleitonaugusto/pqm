# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.10.0] - 2026-12-25

### Added

- **`PQM_PASSPHRASE_FILE` — read the key passphrase from a file instead of the
  environment.** The passphrase that unlocks an encrypted signing key no longer has
  to live in an environment variable, which is readable through `/proc/<pid>/environ`,
  inherited by child processes, and can land in a crash dump. Point
  `PQM_PASSPHRASE_FILE` at a file and `pqm` reads the passphrase from there (it takes
  precedence over `PQM_PASSPHRASE`; a single trailing newline is stripped). The
  resolved passphrase is now held in a `Zeroizing` buffer and wiped on drop.
  `PQM_PASSPHRASE` keeps working unchanged. (Raised by a reader on the 0.7.0 write-up.)

### Changed

- **Framed, domain-separated `.pqmsig` package packets (breaking wire-format change).**
  A package signature packet is now `[ "PQMSIG" | version(1) | payload | nonce_le8 |
  ml_dsa_sig ]`, and the ML-DSA-87 signature is computed over the domain-separated
  message `[ "pqm-package-v1" | payload | nonce ]` instead of over bare
  `payload | nonce`. This brings the flagship signature format in line with every
  other format in the crate, which already carry a magic/version and a
  per-use domain label (`PQMKLOG1`, `PQMCOSG1`, `PQMK1`, `pqm-hybrid-v1`,
  `pqm-checkpoint-v1`, `pqm-ed25519-cosign-v1`, ...): the explicit version byte lets a
  future layout be introduced unambiguously, and the domain label binds a package
  signature to the package-signing context so it cannot be cross-protocol confused
  with any other use of the same ML-DSA-87 key (the DSSE pre-authentication encoding,
  witness checkpoints, ...). All signing backends (in-memory, PKCS#11, TPM2) funnel
  through `SigningKey::sign`, so they inherit the new format with no backend change.
  **Signatures produced by 0.9.x do not verify under 0.10.0 and vice versa**; re-sign
  packages after upgrading. The co-signature (`cosign`) packet keeps its structure —
  the ML-DSA half is simply the new framed packet with the Ed25519 signature appended,
  so stripping the Ed25519 suffix still yields a valid pure-ML-DSA packet.

## [0.9.1] - 2026-12-22

### Changed

- Enable the `zeroize` feature on the `ml-dsa` and `slh-dsa` dependencies, so the
  in-memory ML-DSA-87 and SLH-DSA key material is wiped on drop. Defense in depth:
  the signing-key seed was already encrypted at rest (`keyenc`), and this clears the
  expanded key from RAM when it is dropped. No API or wire-format change.

## [0.9.0] - 2026-12-22

### Added

- **`pqm attest` — sign any artifact as a DSSE / in-toto attestation from the command
  line.** The `dsse` module shipped in 0.8.0 as a library; this exposes it in the CLI so
  the same root-signed, hash-chained key log that protects PQM packages can vouch for an
  artifact from any other ecosystem — an npm tarball, a pip wheel, a `.deb`, a container
  image. `pqm attest <file> [--name N] [--out F]` writes a standalone DSSE envelope
  (`<file>.dsse.json`) carrying an in-toto Statement (v1) over the file's SHA3-256 digest,
  signed with the active ML-DSA-87 operational key. `pqm attest verify <envelope> [<file>]`
  checks the envelope against the trusted key log (rejecting a signature from a key outside
  the log, or a revoked one) and, when a file is given, that its digest matches the one
  attested. Works inside a project or anywhere with `--trust <bundle> --root <fingerprint>`.
  The `cli` feature now enables `dsse`.

## [0.8.0] - 2026-12-21

### Added

- **DSSE envelopes with ML-DSA-87 signatures** (`dsse` module, `dsse` feature). Wraps
  PQM's post-quantum signatures in the [DSSE](https://github.com/secure-systems-lab/dsse)
  format that in-toto and SLSA provenance tooling speak, so a signed attestation is a
  drop-in for the ecosystem's verifiers — but the signature is ML-DSA-87 (FIPS 204)
  rather than a classical one. `Envelope::sign`/`verify` sign over the DSSE
  pre-authentication encoding (so the `payloadType` is authenticated with the payload),
  `add_signature` supports multiple signers, and `to_json`/`from_json` read and write the
  canonical DSSE JSON. `dsse::in_toto_statement` builds an in-toto Statement (v1) payload,
  and `dsse::keyid` derives a DSSE key id (SHA3-256 of the verifying key). New building
  blocks `dsa::SigningKey::sign_raw` and `dsa::VerifyingKey::verify_raw` sign and verify
  arbitrary bytes without PQM's packet framing.

## [0.7.0] - 2026-12-21

### Added

- **Encrypted secret keys at rest** (`keyenc` module, `keyenc` feature). Secret key
  seeds can now be sealed with a passphrase instead of relying on `0600` alone:
  `keyenc::seal`/`open` stretch the passphrase with **Argon2id** (memory-hard) and
  seal the seed with **XChaCha20-Poly1305**, storing the KDF parameters, salt and
  nonce in a self-describing `PQMK1` header that is authenticated as additional data.
  Wired into the key types — `dsa::SigningKey::{save_encrypted, load_encrypted}` and
  `kem::KemKeyPair::{save_encrypted, load_decapsulation_key_encrypted}` — and into the
  CLI: set `PQM_PASSPHRASE` and `pqm init`, `pqm publish`, `pqm rotate-key` and
  `pqm witness keygen/cosign` encrypt and transparently decrypt the key file. Plain
  seed files still load unchanged, so existing projects keep working.

## [0.6.0] - 2026-12-21

### Added

- **Ed25519 co-signatures** (`cosign` module, `ed25519` feature). `CoSigningKey`
  signs a package with both ML-DSA-87 and Ed25519 over the same `[payload | nonce]`;
  `CoVerifyingKey::verify` requires both signatures and the monotonic nonce. A
  co-signed packet is a plain `dsa` packet with a 64-byte Ed25519 signature appended
  (`[payload | nonce | ml_dsa_sig | ed25519_sig]`), so a pure ML-DSA verifier still
  accepts the stripped inner packet. Defense in depth for the PQ transition: forging
  requires breaking both the lattice and the elliptic-curve scheme. The Ed25519 half
  is domain-separated (`pqm-ed25519-cosign-v1`).

## [0.5.0] - 2026-12-21

### Added

- **Hardware signers** (`hsm` module). `Pkcs11Signer` (feature `pkcs11`) keeps the
  ML-DSA-87 seed in a PKCS#11 HSM — SoftHSM2, YubiHSM2, Thales Luna, AWS CloudHSM;
  `Tpm2Signer` (feature `tpm2`) keeps it in a TPM2 NV index — Raspberry Pi 5, Jetson
  Orin, any TPM2. The seed is read over an authenticated session into a `Zeroizing`
  buffer at each `sign()` and zeroized immediately, so no key material lives in the
  process between calls. Both implement the existing `Signer` trait and produce
  byte-identical packets to `InMemorySigner`. Imported once, offline, during the root
  key ceremony. Exercised in CI against SoftHSM2 and the `swtpm` simulator
  (`.github/workflows/hardware.yml`).

## [0.4.0] - 2026-12-21

### Added

- **Witness cosignatures** (`witness` module, `trust` feature). A witness holds an
  ML-DSA-87 key and cosigns a checkpoint of the key log: root fingerprint, size, head
  and time. `pqm witness keygen` creates a witness key; `pqm witness cosign` replays a
  trust bundle, refuses to sign a log that doesn't extend the last one it cosigned for
  that root (fork detection), and writes a `.pqmcosig` file.
- `pqm verify --cosigs <file> --witness <fp>... [--quorum N] [--max-age 7d]` requires a
  quorum of pinned witnesses to have cosigned the current head recently. A frozen
  (replayed) bundle fails once its cosignatures age out. This closes the freshness
  limitation documented in 0.3.
- Fuzz target for the cosignature file parser.

 - 2026-12-21

### Changed

- Crate metadata for crates.io and docs.rs (repository, documentation, docs.rs all-features).
- ROADMAP.md is now a technical roadmap.
- README: CI badge, `cargo install pqm`, context on the December 2026 migration push.

### Added

- Explanatory figures (trust chain, two-tier recovery) and the Tardi mascot, generated by `docs/img/gen.py`.
- Author section, `CITATION.cff` and GitHub Sponsors funding link.
- FAQ in the README.
- `cargo-fuzz` targets for the key log, signed packets and channel packets, run in CI.
- [Root key ceremony](docs/ROOT_KEY_CEREMONY.md) for keeping the SLH-DSA root offline, tested against the CLI.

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

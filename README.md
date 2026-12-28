# PQM — Post-Quantum Manager

<p align="center"><img src="https://raw.githubusercontent.com/cleitonaugusto/pqm/main/docs/img/banner.svg" alt="PQM: post-quantum package signing with a hash-based root of trust, with Tardi the tardigrade mascot" width="100%"></p>

[![CI](https://github.com/cleitonaugusto/pqm/actions/workflows/ci.yml/badge.svg)](https://github.com/cleitonaugusto/pqm/actions/workflows/ci.yml)
![MSRV 1.87](https://img.shields.io/badge/MSRV-1.87-blue)
![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)
![no_std](https://img.shields.io/badge/no__std-alloc-green)

**Post-quantum package signing with a hash-based root of trust.**

A signature made today with RSA or ECDSA can be forged once a large enough quantum
computer exists, and package signatures live for years. Swapping in a post-quantum
signature algorithm solves half the problem. The other half is how installers learn
which keys to trust, how keys rotate, and how a compromised key gets revoked, all
without a classical algorithm anywhere in the chain.

**What it does, quantum aside.** A publisher signs each release; an installer checks that
the artifact it is about to install is exactly what the publisher released. That catches a
tampered or substituted package — the supply-chain attack class already hitting registries
like npm today — and PQM signs any artifact (a tarball, a wheel, a binary), so it sits
beside cargo, npm or pip rather than replacing them. The post-quantum part is what keeps
that guarantee standing for the years a package signature has to last.

**Why now.** In December 2026 US agencies and AI labs disclosed newly found weaknesses in
some classical cryptography in use and called for a faster move to post-quantum algorithms
([joint statement](https://www.anthropic.com/news/joint-statement-cryptography)). PQM's root
of trust depends on no number-theoretic assumption at all, only on SHA-3.

PQM covers both halves with two tiers of keys built on **different hardness assumptions**:

| Tier | Algorithm | Security rests on | Signs | Kept |
|---|---|---|---|---|
| Root | **SLH-DSA-SHAKE-256s** (FIPS 205) | SHA-3 only | key events | offline |
| Operational | **ML-DSA-87** (FIPS 204) | module lattices | packages | online |

The root signs every key event (add, retire, revoke) into an append-only,
hash-chained **key log**. An installer pins one 32-byte root fingerprint and can then
verify any package, learn every rotation and revocation, and detect a rewritten history,
with no other trusted channel. If a lattice attack ever breaks ML-DSA, the hash-based
root still stands and can revoke and replace every operational key.

<p align="center"><img src="https://raw.githubusercontent.com/cleitonaugusto/pqm/main/docs/img/trust-chain.svg" alt="Trust chain: the SLH-DSA root signs a hash-chained key log; the log certifies ML-DSA-87 keys; packages signed by a revoked key are rejected; the installer pins only the root fingerprint" width="100%"></p>

<p align="center"><img src="https://raw.githubusercontent.com/cleitonaugusto/pqm/main/docs/img/two-tiers.svg" alt="If ML-DSA is broken, a single-key design has no way to recover, while PQM's hash-based root revokes and replaces the broken keys" width="100%"></p>

## How PQM compares

As of December 2026, from each project's public documentation:

| | PQM | Sigstore / cosign | pqsign | GPG / minisign |
|---|---|---|---|---|
| Post-quantum package signatures | ✓ ML-DSA-87 | experimental, not on public-good infra | ✓ hybrid Ed25519 + ML-DSA-65 | ✗ |
| NIST security category | 5 | — | 3 | — |
| Signed key rotation and revocation | ✓ root-signed key log | via certificates and transparency log (classical) | ✗ | partial (classical) |
| Root of trust independent of lattices | ✓ SLH-DSA (hash-based) | ✗ | ✗ | ✗ |
| Verify with only a pinned fingerprint, offline | ✓ | needs online roots / TUF | ✓ single key | ✓ single key |
| Protection against replayed (frozen) trust data | ✓ post-quantum witness cosignatures | ✓ TUF timestamps (classical) | ✗ | ✗ |
| Classical co-signature (Ed25519) | ✓ dual ML-DSA-87 + Ed25519 | ✓ (classical only today) | ✓ | ✓ (classical only) |
| Secret keys encrypted at rest | ✓ Argon2id + XChaCha20-Poly1305 (opt-in) | keyless / KMS | ✓ Argon2id + XChaCha20 | ✓ |
| Keys in hardware (HSM / TPM2) | ✓ PKCS#11 and TPM2 backends | via KMS | ✗ | ✗ |
| in-toto / SLSA attestations (DSSE) | ✓ DSSE envelopes with ML-DSA-87 | ✓ DSSE (classical) | ✗ | ✗ |
| `no_std` library | ✓ | ✗ | not documented | ✗ |

Sigstore is the right answer for keyless, identity-based signing and will matter more as
its ML-DSA support matures. PQM targets the case it doesn't cover yet: publishers who
manage their own keys and want the whole chain post-quantum today.

## FAQ

**What is it for?**
Proving that the artifact you install is exactly what its publisher released, in a way
that still holds once classical signatures (RSA, ECDSA, Ed25519) can be forged. Typical
users ship binaries, firmware or internal packages and need post-quantum signatures they
can show an auditor, or Rust projects that want signed releases today. The library also
runs in `no_std` for embedded verifiers.

**Why bother now? Quantum computers that break ECDSA don't exist yet.**
Signatures outlive the keys' safety: a release signed today is still installed years
from now. That is why CNSA 2.0 puts software and firmware signing first in its migration
schedule, and in December 2026 US agencies and AI labs asked for that migration to speed up.

**Why not Sigstore?**
Use Sigstore if you want keyless, identity-based signing. Its ML-DSA support is
experimental and isn't available on the public instance yet
([status](https://github.com/sigstore/cosign/issues/4960)). PQM is for publishers who
hold their own keys and want the whole chain post-quantum now, verifiable offline from
one pinned fingerprint.

**Other tools already sign with ML-DSA. What is different?**
They use a single key, and that's the problem. If that key leaks, or ML-DSA itself falls, the only key that
could announce a replacement is the compromised one. PQM separates a hash-based SLH-DSA
root from ML-DSA signing keys and records every rotation and revocation in a root-signed,
hash-chained log, so installers learn about revocations and recover without
re-provisioning.

**Is it production-ready?**
It isn't audited yet. The cryptography comes from the RustCrypto `ml-dsa`, `ml-kem` and
`slh-dsa` crates; PQM adds the formats, the key log and the CLI. Read the
[limitations](#security) before relying on it, and follow the
[root key ceremony](docs/ROOT_KEY_CEREMONY.md) to keep the root offline.

## Quick start

```console
$ cargo install pqm

# Publisher
$ pqm init
Generating SLH-DSA-SHAKE-256s root key (hash-based, FIPS 205)...
Initialised .pqm/ with ML-DSA-87 signing key 1, added to the root-signed key log.

Root fingerprint (publish this; installers pin it):
  fc28082f1a35bdb5beca462551d05dc7134a54f4a461682634c4afbb305d62c2

$ pqm publish app.tgz --name app@1.0.0
Signed app@1.0.0
  sha3-256   890c10611551ba3b8554b5264ec642455ad7ad79aaf89c5d28ae94275837c914
  key        1 (ML-DSA-87)
  signature  app.tgz.pqmsig (4734 bytes)

$ pqm export-trust trust.pqmtrust

# Installer: no project, no keys, just the files and the pinned fingerprint
$ pqm verify app.tgz --trust trust.pqmtrust --root fc28082f…5d62c2
Verified app@1.0.0
  key        1 (ML-DSA-87, active)
  key log    1 entries, head b9c54f6ddd8df1b3

# Publisher rotates, then revokes the old key; every event is root-signed
$ pqm rotate-key && pqm rotate-key --revoke 1 && pqm log
SEQ  TIME        EVENT    HASH              PREV
0    1797293656  add 1    b9c54f6ddd8df1b3  0079cbc72cc778cd
1    1797293661  add 2    16f6f96dd3a1709a  b9c54f6ddd8df1b3
2    1797293664  retire 1 0c8de9ce1abbc67a  16f6f96dd3a1709a
3    1797293667  revoke 1 221fb65a67466599  0c8de9ce1abbc67a

# Installer with the refreshed bundle
$ pqm verify app.tgz --trust trust.pqmtrust --root fc28082f…5d62c2
error: verification FAILED for app.tgz: signed by revoked key 1
```

| Command | What it does |
|---|---|
| `pqm init` | Creates `.pqm/`, an SLH-DSA root, ML-DSA-87 key 1 and the key log |
| `pqm publish <file> [--name N]` | Signs `{name, SHA3-256, size}`; writes `<file>.pqmsig` |
| `pqm verify <file> [--trust B --root FP]` | Checks key status, signature and digest, in a project or anywhere |
| `pqm install <file>` | Verifies, then stores the file in the content-addressed store |
| `pqm attest <file> [--name N]` | Signs any artifact as a DSSE / in-toto envelope (`<file>.dsse.json`) |
| `pqm attest verify <env.json> [<file>]` | Checks the envelope against the key log, and the file against its digest |
| `pqm rotate-key [--revoke ID]` | Root-signs a new key (old one retired), or a revocation |
| `pqm export-trust <out>` | Writes the root public key + key log for installers |
| `pqm keys` / `pqm log` | Key status / the full hash-chained history |
| `pqm compliance-report [--format json]` | Re-verifies the key log and every package; non-zero exit on failure |
| `pqm hybrid` | Runs a live X25519 + ML-KEM-1024 key exchange |
| `pqm witness keygen <dir>` | Creates an ML-DSA-87 witness key and prints its fingerprint |
| `pqm witness cosign --key K --trust B --root FP --out C` | Checks the log extends the last one this witness saw, then cosigns its head |

Every failed check exits non-zero, so the commands can gate CI.

## Attesting packages from any ecosystem

PQM signs any artifact by its digest, so the same root-signed key log that protects a
PQM package can vouch for a tarball from npm, a wheel from pip, a `.deb`, or a container
image. `pqm attest` wraps the signature in a DSSE / in-toto envelope — the format in-toto
and SLSA tooling already read — except the signature is ML-DSA-87, not a classical one.

```console
# Grab a real package from another ecosystem
$ npm pack express
express-4.21.2.tgz

# Sign it; the envelope is a standalone DSSE / in-toto Statement
$ pqm attest express-4.21.2.tgz --name express@4.21.2
Attested express@4.21.2
  sha3-256   2126bb9787050312bcb73f9b3b9005251c9d150065f80b289a43f86a251b18ea
  key        1 (ML-DSA-87)
  keyid      f4eaabdaeb0957dd36b5a0e5cbb6fc510aa62698ff63820294282d436ec62769
  envelope   express-4.21.2.tgz.dsse.json (6752 bytes, DSSE / in-toto)

# Anyone with the envelope and the file can check both at once
$ pqm attest verify express-4.21.2.tgz.dsse.json express-4.21.2.tgz
Verified attestation for express@4.21.2
  sha3-256  2126bb9787050312bcb73f9b3b9005251c9d150065f80b289a43f86a251b18ea
  file       matches attested digest
  key        1 (ML-DSA-87, active)
```

A tampered file, a tampered signature, or an envelope signed by a key outside the trusted
log is rejected with a non-zero exit. PQM sits beside npm, cargo or pip — it doesn't
replace them, and it isn't a plugin for any of them; it signs the bytes they ship.

To attest release artifacts straight from CI, there's a GitHub Action:

```yaml
- uses: cleitonaugusto/pqm/.github/actions/pqm-attest@v0.9.0
  with:
    files: 'dist/*.tgz'
    passphrase: ${{ secrets.PQM_PASSPHRASE }}
```

Setup, key handling and how consumers verify are in [docs/github-action.md](docs/github-action.md);
a copy-paste workflow is in [examples/github/sign-release.yml](examples/github/sign-release.yml).

## Witnesses

A replayed old bundle is still validly signed, so on its own it can hide a revocation
(a *freeze attack*). Witnesses fix that. A witness is someone independent of the
publisher (another team, a partner, a CI job you don't control) with an ML-DSA-87 key.
On a schedule, it fetches the bundle, replays the log, refuses to sign if the log
doesn't extend the one it saw last time, and cosigns the current head with a timestamp.

```console
# Each witness, once
$ pqm witness keygen ./witness
  fingerprint 3f9c…

# Each witness, on a schedule (say, hourly)
$ pqm witness cosign --key witness/witness.key --trust trust.pqmtrust \
      --root fc28082f…5d62c2 --out trust.pqmcosig

# Installer: two pinned witnesses, cosignatures at most a day old
$ pqm verify app.tgz --trust trust.pqmtrust --root fc28082f…5d62c2 \
      --cosigs trust.pqmcosig --witness 3f9c… --witness 81ab… --max-age 1d
  witnesses  2 cosigned this head (quorum 2)
```

An old bundle can't collect fresh cosignatures, old cosignatures don't match a new
head, and an honest witness won't cosign a second history under the same root. The
cosignatures are ML-DSA-87 too, so this layer stays post-quantum.

## Performance

`cargo run --release --example timings` on an Intel Core i7-10750H, one core:

| Operation | Median | Output |
|---|---:|---:|
| ML-DSA-87 sign package statement | 0.53 ms | 4627 B signature |
| ML-DSA-87 verify | 0.23 ms | |
| ML-KEM-1024 encapsulate / decapsulate | 0.15 / 0.30 ms | 1568 B ciphertext |
| Hybrid X25519 + ML-KEM-1024 encapsulate / decapsulate | 0.22 / 0.37 ms | |
| SLH-DSA-SHAKE-256s root keygen | 170 ms | 64 B public key |
| Key log append (root signature) | 2.0 s | 29 792 B signature |
| Key log verify, 10 entries | 64 ms | 324 548 B log |

Packages are signed and verified in under a millisecond. The slow, large SLH-DSA
signature appears only on key events, which happen a handful of times per year.
That trade is why the root uses the "s" (small) parameter set.

## Library

```rust
use pqm::dsa::SigningKey;
use pqm::rotation::{KeyId, RotatingSigningKey};
use pqm::trust::{Event, KeyLog, RootKey};

let root = RootKey::generate();
let pinned = root.verifying_key().fingerprint();

let key = RotatingSigningKey::from_signing_key(KeyId(1), SigningKey::generate());
let mut log = KeyLog::new();
log.append(&root, Event::Add(KeyId(1), key.verifying_key()), 1_700_000_000)?;

// Installer side: only `pinned` is trusted a priori.
let state = log.verify(&root.verifying_key(), &pinned)?;
let packet = key.sign(b"express@4.18.2", 1);
assert!(state.registry().verify(&packet, 0).is_some());
```

| Module | Provides |
|---|---|
| `trust` | SLH-DSA root, hash-chained key log, replay into a trust state (feature `trust`) |
| `dsa` | ML-DSA-87 signing; packet = `magic ‖ version ‖ payload ‖ nonce ‖ signature`, signed over a domain-separated message |
| `rotation` | Key IDs, `KeyRegistry` with multiple active keys and revocation |
| `kem` | ML-KEM-1024 key pairs, encapsulation, key files |
| `hybrid` | X25519 + ML-KEM-1024 key establishment (feature `hybrid`) |
| `channel` | HMAC-SHA3-256 authenticated messages with per-domain keys |
| `nonce` | Monotonic nonce generators and replay trackers (lock-free variant) |
| `signer` | `Signer` trait, implemented by the in-memory and hardware signers |
| `cosign` | `CoSigningKey`: dual ML-DSA-87 + Ed25519 package co-signatures (feature `ed25519`) |
| `hsm` | `Pkcs11Signer` and `Tpm2Signer`: keep the ML-DSA-87 seed in hardware (features `pkcs11`, `tpm2`) |
| `keyenc` | `seal`/`open`: passphrase-encrypted secret keys at rest, Argon2id + XChaCha20-Poly1305 (feature `keyenc`) |
| `dsse` | `Envelope`: DSSE envelopes with ML-DSA-87 signatures, plus `in_toto_statement`, for in-toto / SLSA interop (feature `dsse`) |

| Feature | Default | Enables |
|---|---|---|
| `std` | ✓ | OS CSPRNG, key files on disk |
| `trust` | ✓ | `pqm::trust` (SLH-DSA via `slh-dsa`) |
| `hybrid` | ✓ | X25519 via `x25519-dalek` |
| `cli` | ✓ | The `pqm` binary (adds `serde`, `serde_json`) |
| `pkcs11` | ✗ | `pqm::hsm::Pkcs11Signer` (SoftHSM2, YubiHSM2, Luna, CloudHSM) via `cryptoki` |
| `tpm2` | ✗ | `pqm::hsm::Tpm2Signer` (RPi5, Jetson, any TPM2) via `tss-esapi` |
| `ed25519` | ✗ | `pqm::cosign` dual ML-DSA-87 + Ed25519 co-signatures via `ed25519-dalek` |
| `keyenc` | ✗ | `pqm::keyenc` passphrase-encrypted keys at rest via `argon2` + `chacha20poly1305` (folded into `cli`) |
| `dsse` | ✗ | `pqm::dsse` DSSE / in-toto envelopes with ML-DSA-87 signatures via `serde` + `base64` |

`--no-default-features` gives a `no_std + alloc` library (with or without `trust`).
The `pqm` CLI reads `PQM_PASSPHRASE`: set it and keys are encrypted at rest and
decrypted transparently; leave it unset and keys are stored as before (`0600`).
To keep the secret out of the process environment (which is readable through
`/proc/<pid>/environ`, inherited by child processes, and can land in a crash
dump), set `PQM_PASSPHRASE_FILE` to a file holding the passphrase instead — it
takes precedence, and a single trailing newline is stripped.
Supply a hardware RNG through the `*_from_rng` / `*_with_rng` functions.

## Dual co-signatures (Ed25519)

During the transition to post-quantum cryptography, when neither family is yet
trusted alone, the `cosign` module (`ed25519` feature) signs a package with
**both** ML-DSA-87 and Ed25519 over the same `[payload | nonce]`. Verification
requires both, so a forger must break both schemes at once: if a lattice attack
breaks ML-DSA, the Ed25519 half still holds; if a quantum computer breaks
Ed25519, the ML-DSA half still holds.

```rust,ignore
use pqm::cosign::CoSigningKey;

let sk = CoSigningKey::generate();          // ML-DSA-87 + Ed25519
let packet = sk.sign(b"express@4.18.2", 1); // [magic|ver|payload|nonce|ml_dsa_sig|ed25519_sig]
assert!(sk.verifying_key().verify(&packet, 0).is_some());
```

A co-signed packet is a plain ML-DSA packet with a 64-byte Ed25519 signature
appended, so stripping the suffix leaves a packet a pure ML-DSA verifier still
accepts — adopting co-signatures doesn't break existing verifiers.

## Hardware signers

For deployments that must keep the signing key out of process memory, the `hsm`
module stores the 32-byte ML-DSA-87 seed inside a PKCS#11 HSM (`pkcs11` feature)
or a TPM2 NV index (`tpm2` feature). At each `sign()` the seed is read over an
authenticated session into a `Zeroizing` buffer, used to reconstruct the key,
and zeroized immediately; between calls no key material lives in the process.

```rust,ignore
use pqm::hsm::{Tpm2Signer, Tpm2Config};
use pqm::signer::Signer;

let signer = Tpm2Signer::new(Tpm2Config::default())?;   // reads the seed from /dev/tpmrm0
let packet = signer.sign(b"express@4.18.2", 1)?;
assert!(signer.verifying_key().verify(&packet, 0).is_some());
```

Both backends implement the same `Signer` trait as the in-memory signer and
produce byte-identical packets, so an application moves a key into hardware
without changing how it verifies. The seed is imported once, offline, during the
[root key ceremony](docs/ROOT_KEY_CEREMONY.md). PKCS#11 and TPM2 are exercised in
CI against SoftHSM2 and the `swtpm` simulator.

## Design

- **Key log.** Each entry is `"pqm-keylog-v1" ‖ seq ‖ prev ‖ timestamp ‖ event`, signed by
  the root with the FIPS 205 context string `pqm-keylog-v1`. `prev` is the SHA3-256 of the
  previous entry and signature. The first `prev` commits to the root public key, so a log
  cannot be transplanted to another root. Replay enforces the rules: key IDs are never
  reused, and a revoked key stays revoked.
- **Signed statement.** `publish` signs `pqm-pkg-v1 \n name \n sha3-256 \n size`, not the
  raw file. Verification recomputes the digest, so a valid signature over other bytes is useless.
- **Retire vs. revoke.** Rotation retires the old key, so existing signatures still verify.
  Revocation rejects them outright, even when cryptographically valid.
- **Pinning.** The lockfile and installers pin the root fingerprint. A swapped `root.pub`
  is rejected before any signature is checked.
- **Secrets.** Root and signing seeds are created `0600` inside a `0700` directory with
  `create_new` (never overwritten). In-memory secrets use `Zeroizing`.
  The lockfile and key log are written atomically (write, then rename).

## Testing

```console
$ cargo test                                # 58 unit, 13 end-to-end CLI, 8 doctests
$ cargo test --lib --no-default-features    # no_std + alloc
$ cargo clippy --all-targets -- -D warnings
$ cargo +nightly fuzz run keylog            # also: signed_packet, channel, cosig_file
```

The end-to-end suite (`tests/cli.rs`) runs the real binary against tampered content,
tampered signatures, a foreign key with the same ID, revoked keys, a corrupted
content-addressed store, a forged key-log entry, a substituted root key and a wrong
pinned fingerprint. It also covers an installer that has nothing but the bundle and the
fingerprint. CI runs on stable and MSRV 1.87 across the feature matrix.

Three [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets feed arbitrary bytes to
the parsers that see attacker-controlled input: the key log, signed package packets and
channel packets. CI runs each one on every push.

## Security

PQM has **not** been independently audited. Read [SECURITY.md](SECURITY.md), and keep the root
offline with the [root key ceremony](docs/ROOT_KEY_CEREMONY.md). Known limitations:

- **Freshness needs witnesses.** A key log replayed from an old bundle is internally valid.
  Without `--cosigs`, an attacker who controls distribution can withhold a revocation.
  Require a quorum of fresh witness cosignatures (see [Witnesses](#witnesses)) to close that.
  Witnesses are only as independent as the people running them.
- **Hybrid KEM combiner.** It does not yet bind the ciphertext and public keys the way
  [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) does.
- **CNSA 2.0.** The parameter sets match CNSA 2.0 (ML-KEM-1024, ML-DSA-87), but CNSA 2.0
  specifies SHA-384/512 for hashing and PQM digests packages with SHA3-256.
- **No registry transport.** Packages and bundles are files. Distribution is up to you.

## Roadmap

See [ROADMAP.md](ROADMAP.md). Next: `pqm-hybrid-v2` with X-Wing-style binding, an optional Ed25519 co-signature for
classical defense in depth, a DSSE/in-toto envelope, and HSM-backed signers.

## Author

<img src="https://raw.githubusercontent.com/cleitonaugusto/pqm/main/docs/img/mascot.svg" alt="Tardi the tardigrade" width="110" align="right">

PQM is designed and built by **Cleiton Augusto Correa Bezerra**
([@cleitonaugusto](https://github.com/cleitonaugusto)), a Rust engineer working on
cryptography, compiler correctness and software supply-chain security.

- **Hire or consult:** post-quantum migration planning, PQC in Rust (`no_std` included),
  signing and key-management design, code review of cryptographic code.
  Email [augusto.cleiton@gmail.com](mailto:augusto.cleiton@gmail.com) or reach out through
  [GitHub](https://github.com/cleitonaugusto).
- **Sponsor:** if PQM is useful to you or your company, consider
  [sponsoring the work](https://github.com/sponsors/cleitonaugusto).
- **Related work:** [CleitonQ](https://github.com/cleitonaugusto/CleitonQ), post-quantum
  authenticated command and control for drones and robots (MAVLink, ROS 2), with
  PKCS#11 and TPM 2.0 signers. PQM's primitives started there.
- **Cite:** see [CITATION.cff](CITATION.cff), or use GitHub's "Cite this repository" button.

The mascot is **Tardi**, a tardigrade: the animal that survives vacuum, radiation and
boiling water, holding a hash-shaped shield, because PQM's root of trust rests on hashes alone.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.

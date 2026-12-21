# Security Policy

## Status

PQM is pre-1.0 and has **not** had an independent security audit. The lattice
arithmetic comes from the RustCrypto `ml-kem` and `ml-dsa` crates; PQM's own code
(wire formats, key handling, rotation, the CLI) has only been reviewed by its author.

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the maintainer, not in a
public issue. Include the affected version, a description and, if possible, a
reproducer. You should receive an acknowledgement within 7 days.

## Threat model

PQM aims to ensure that an installer only accepts package content that was
signed by a key it trusts and that has not been revoked, even against an
adversary who will later have a cryptographically relevant quantum computer.

Trust is anchored in one SLH-DSA-SHAKE-256s root key, identified by the SHA3-256
fingerprint of its public key. The root signs a hash-chained log of operational
ML-DSA-87 key events (see `src/trust.rs`).

In scope:

- Forged or altered package content and signatures.
- Use of a signature under a revoked key, once the installer has a log containing the revocation.
- Substitution of the root public key (rejected by fingerprint pinning).
- Forged, edited, reordered or transplanted key-log entries.
- A future break of ML-DSA: the root's security does not depend on lattices.
- Replay of authenticated channel messages (`channel`, `dsa` nonces).

Out of scope today:

- Compromise of the machine holding the root or signing seeds. Seeds are protected by
  file permissions only, not encrypted at rest. Keep `root.key` offline.
- Initial distribution of the registry's public key to installers.
- Side channels in the underlying `ml-kem` / `ml-dsa` / `x25519-dalek` implementations.

## Known limitations

- **Freshness depends on witnesses.** An old but authentic key log verifies on its own.
  An attacker who controls distribution can withhold a revocation (a freeze attack)
  unless installers require fresh witness cosignatures (`--cosigs`, `--witness`,
  `--max-age`). Witnesses are only as independent as the people running them, and a
  witness that never saw the real head can be shown a fork, which is why installers
  should require a quorum.
- **Witness clocks.** Cosignature freshness uses the witness's clock and the
  installer's clock, with 5 minutes of allowed skew.
- **Timestamps** in the key log are asserted by the root holder, not by a time authority.

- **Hybrid combiner.** `derive_hybrid_session_key` is `SHA3-256(x25519_ss ‖ ml_kem_ss ‖ label)`.
  It does not bind the ML-KEM ciphertext or the X25519 public keys. X-Wing does both.
  This is planned for `pqm-hybrid-v2`.
- **Static X25519.** The hybrid mode uses static X25519 keys, so it has post-quantum
  forward secrecy (ephemeral ML-KEM) but no classical forward secrecy.
- **Digest choice.** Packages are digested with SHA3-256. CNSA 2.0 specifies SHA-384/512.
- **Revocation is local.** Revocations are not yet distributed as signed notices.

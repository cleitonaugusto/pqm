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

In scope:

- Forged or altered package content and signatures.
- Use of a signature under a revoked key.
- Substitution of a pinned public key file (detected through its SHA3-256 fingerprint).
- Replay of authenticated channel messages (`channel`, `dsa` nonces).

Out of scope today:

- Compromise of the machine holding the signing seed (use an HSM-backed `Signer`; planned).
- Initial distribution of the registry's public key to installers.
- Side channels in the underlying `ml-kem` / `ml-dsa` / `x25519-dalek` implementations.

## Known limitations

- **Hybrid combiner.** `derive_hybrid_session_key` is `SHA3-256(x25519_ss ‖ ml_kem_ss ‖ label)`.
  It does not bind the ML-KEM ciphertext or the X25519 public keys. X-Wing does both.
  This is planned for `pqm-hybrid-v2`.
- **Static X25519.** The hybrid mode uses static X25519 keys, so it has post-quantum
  forward secrecy (ephemeral ML-KEM) but no classical forward secrecy.
- **Digest choice.** Packages are digested with SHA3-256. CNSA 2.0 specifies SHA-384/512.
- **Revocation is local.** Revocations are not yet distributed as signed notices.

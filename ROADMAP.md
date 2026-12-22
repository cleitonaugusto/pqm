# Roadmap

PQM's goal is a post-quantum software supply chain whose trust chain contains
no classical algorithm: packages signed with ML-DSA-87, signing keys
certified and revoked by an SLH-DSA (hash-based) root, and installers that
need nothing but the root's fingerprint.

## Done (0.7)

- Encrypted keys at rest (`keyenc` module, feature `keyenc`): secret key seeds are
  sealed with a passphrase (Argon2id + XChaCha20-Poly1305) instead of relying on file
  permissions alone. `dsa::SigningKey` and `kem::KemKeyPair` gain `save_encrypted` /
  `load_encrypted`; the CLI encrypts and transparently decrypts via `PQM_PASSPHRASE`.

## Done (0.6)

- Ed25519 co-signatures (`cosign` module, feature `ed25519`): `CoSigningKey` signs a
  package with both ML-DSA-87 and Ed25519; `CoVerifyingKey::verify` requires both.
  Defense in depth for the PQ transition.

## Done (0.5)

- Hardware signers (`hsm` module): `Pkcs11Signer` (feature `pkcs11`) and `Tpm2Signer`
  (feature `tpm2`) keep the ML-DSA-87 seed in an HSM or TPM2 NV index, reconstructing
  the key per `sign()` into a zeroizing buffer. CI against SoftHSM2 and `swtpm`.

## Done (0.4)

- Witness cosignatures on the key-log head (`pqm witness keygen|cosign`,
  `pqm verify --cosigs --witness --quorum --max-age`), with fork detection on the
  witness side. Closes freeze attacks for installers that require a quorum.

## Done (0.3)

- ML-DSA-87 package signatures, ML-KEM-1024 encapsulation, hybrid X25519 + ML-KEM-1024.
- SLH-DSA-SHAKE-256s root of trust and a hash-chained, root-signed key log
  (add / retire / revoke, no reused IDs, no un-revoke).
- Trust bundles: `pqm verify --trust <bundle> --root <fingerprint>` with no project or keys.
- CLI: `init`, `publish`, `verify`, `install`, `rotate-key`, `export-trust`,
  `keys`, `log`, `compliance-report`, `hybrid`.
- `no_std` core, MSRV 1.87, CI on Linux and macOS, 70 tests (79 in 0.4).

## Next

| Item | Why |
|---|---|
| `pqm-hybrid-v2` (X-Wing-style combiner) | Binds ciphertext and public keys into the shared secret. |
| DSSE / in-toto envelope | Interoperate with SLSA provenance tooling. |
| Key-age policies | Enforce maximum signing-key age and minimum release age. |

## Not planned

- Replacing a language package manager. PQM signs and verifies artifacts;
  it is meant to sit beside cargo, npm or pip, not replace them.

## Wanted

- Independent cryptographic review of `src/trust.rs` and the CLI formats.
- Early adopters publishing real artifacts with a pinned root fingerprint.

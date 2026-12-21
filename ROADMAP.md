# Roadmap

PQM's goal is a post-quantum software supply chain whose trust chain contains
no classical algorithm: packages signed with ML-DSA-87, signing keys
certified and revoked by an SLH-DSA (hash-based) root, and installers that
need nothing but the root's fingerprint.

## Done (0.3)

- ML-DSA-87 package signatures, ML-KEM-1024 encapsulation, hybrid X25519 + ML-KEM-1024.
- SLH-DSA-SHAKE-256s root of trust and a hash-chained, root-signed key log
  (add / retire / revoke, no reused IDs, no un-revoke).
- Trust bundles: `pqm verify --trust <bundle> --root <fingerprint>` with no project or keys.
- CLI: `init`, `publish`, `verify`, `install`, `rotate-key`, `export-trust`,
  `keys`, `log`, `compliance-report`, `hybrid`.
- `no_std` core, MSRV 1.87, CI on Linux and macOS, 70 tests.

## Next

| Item | Why |
|---|---|
| Witness cosignatures on the key-log head | Closes freeze attacks: an installer can require a fresh, independently cosigned head before trusting a bundle. |
| `pqm-hybrid-v2` (X-Wing-style combiner) | Binds ciphertext and public keys into the shared secret. |
| Optional Ed25519 co-signature | Classical defense in depth while ML-DSA implementations mature. |
| Encrypted keys at rest | Today secret keys are protected only by file permissions (0600). |
| DSSE / in-toto envelope | Interoperate with SLSA provenance tooling. |
| HSM / PKCS#11 and TPM signers | Keep the root and signing keys off disk. |
| Key-age policies | Enforce maximum signing-key age and minimum release age. |

## Not planned

- Replacing a language package manager. PQM signs and verifies artifacts;
  it is meant to sit beside cargo, npm or pip, not replace them.

## Wanted

- Independent cryptographic review of `src/trust.rs` and the CLI formats.
- Early adopters publishing real artifacts with a pinned root fingerprint.

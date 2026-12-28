# Signing release artifacts in GitHub Actions

The `pqm-attest` action signs any files you build — an npm tarball, a pip wheel,
a `.deb`, a container image, a binary — as DSSE / in-toto attestations with a
post-quantum **ML-DSA-87** signature, rooted in the same offline SLH-DSA key log
that protects a `pqm` project. Anyone can then verify an artifact against the key
log you published.

The action is at `.github/actions/pqm-attest` in this repository. Reference it as:

```yaml
- uses: cleitonaugusto/pqm/.github/actions/pqm-attest@v0.9.0
```

A ready-to-copy consumer workflow lives in
[`examples/github/sign-release.yml`](../examples/github/sign-release.yml).

## Inputs

| Input | Required | Description |
|---|---|---|
| `files` | yes | Space- or newline-separated files or globs to attest. |
| `name` | no | Subject name applied to every attestation (defaults to each file name). |
| `pqm-version` | no | Version to install from crates.io. Empty installs the latest. Ignored if `pqm` is already on `PATH`. |
| `passphrase` | no | Passphrase that unlocks the encrypted signing key; pass it from a secret. |

**Output** `envelopes`: the space-separated list of `.dsse.json` files produced.

The action needs `cargo` on the runner (add a Rust toolchain step, e.g.
`dtolnay/rust-toolchain@stable`) unless `pqm` is already installed, and it needs
an initialized `.pqm/` project in the working directory.

## One-time setup

The signing key must never be trusted on its own, and the **root key must stay
offline** — CI only ever sees the operational signing key.

1. **Initialise the project locally, with the signing key encrypted at rest.**
   Setting `PQM_PASSPHRASE` makes `pqm` store the key encrypted (Argon2id +
   XChaCha20-Poly1305):

   ```console
   $ PQM_PASSPHRASE='a long passphrase' pqm init
   ```

   To keep the passphrase out of the shell environment and `/proc/<pid>/environ`,
   point `PQM_PASSPHRASE_FILE` at a file instead (it takes precedence, and a
   trailing newline is stripped):

   ```console
   $ PQM_PASSPHRASE_FILE=/run/secrets/pqm-pass pqm init
   ```

   Then move `.pqm/keys/root.key` somewhere offline (a hardware token, an
   air-gapped disk). You only need it again to rotate or revoke keys.

2. **Store two repository secrets** (Settings → Secrets and variables → Actions):

   ```console
   $ base64 -w0 .pqm/keys/signing-1.key   # -> paste as secret PQM_SIGNING_KEY
   ```

   - `PQM_SIGNING_KEY` — the base64 above (the *encrypted* signing key file).
   - `PQM_PASSPHRASE` — the passphrase from step 1.

   Even though the file is encrypted, treat it as a secret: the passphrase is the
   only thing standing between it and a usable key.

3. **Commit the public trust material** so the key log travels with the repo:

   ```
   .pqm/pqm.lock
   .pqm/keylog
   .pqm/keys/root.pub
   ```

   Never commit `.pqm/keys/root.key` or `.pqm/keys/signing-*.key`.

## What the workflow does

On each published release the example workflow restores the signing key from the
secret, builds your artifacts, runs the action to produce `*.dsse.json`
envelopes, and attaches them to the release. See
[`examples/github/sign-release.yml`](../examples/github/sign-release.yml).

## How a consumer verifies

Publish your root fingerprint once (your README is a good place). A consumer
downloads the artifact and its `.dsse.json`, exports your trust bundle, and
checks both against the pinned root:

```console
$ pqm export-trust trust.pqmtrust        # you publish this, or they fetch it
$ pqm attest verify app.tgz.dsse.json app.tgz \
      --trust trust.pqmtrust --root <your-root-fingerprint>
```

A tampered file, a tampered signature, or an envelope signed by a key outside the
trusted log is rejected with a non-zero exit.

## Honest caveats

- The envelope is **format-compatible** with in-toto / SLSA tooling — those tools
  can parse and display it — but the signature is ML-DSA-87, which no mainstream
  verifier checks *yet*. Verification today is `pqm attest verify`. That gap is
  the reason `pqm` exists.
- `cargo install pqm` on a fresh runner takes a couple of minutes. Cache it, or
  install a prebuilt binary, if that matters for your pipeline.
- `pqm` has not had an independent cryptographic audit. The key-log and
  attestation formats are documented and stable within a 0.x minor, but review is
  welcome.

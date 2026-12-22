# pqm-attest action

Sign build artifacts as post-quantum DSSE / in-toto attestations (ML-DSA-87) with
[`pqm`](https://github.com/cleitonaugusto/pqm).

```yaml
- uses: dtolnay/rust-toolchain@stable
- uses: cleitonaugusto/pqm/.github/actions/pqm-attest@v0.9.0
  with:
    files: 'dist/*.tgz'
    passphrase: ${{ secrets.PQM_PASSPHRASE }}
```

It installs `pqm` (unless already on `PATH`), runs `pqm attest` over `files`, and
sets the `envelopes` output to the `.dsse.json` files produced. The working
directory must hold an initialized `.pqm/` project; the operational signing key
comes from a secret.

Full setup, inputs, and how consumers verify: see
[`docs/github-action.md`](../../../docs/github-action.md). Copy-paste workflow:
[`examples/github/sign-release.yml`](../../../examples/github/sign-release.yml).

# CFP submission kit — pqm / post-quantum supply-chain signing

Ready-to-adapt talk proposals for the future CFP targets in `cfp-tracker.md`.
Three versions, one per audience. Pick the venue, paste, trim to its word limits,
fill the few `[BRACKETS]`. English (these are international CFPs).

**Honesty rules baked in** (keep them): always say it is built on RustCrypto, that
the crate is not independently audited, and that the contribution is a *design +
working implementation*, not a new primitive or a security proof. Do not reference
the embargoed NASA/CryptoLib finding in any public proposal until the CVE is public.

Shared backing credential to cite in all three: the IACR ePrint
"A Hash-Based Root of Trust for Post-Quantum Software Supply-Chain Signing"
(add the `eprint.iacr.org/2026/NNNN` URL once it is live) and the `pqm` crate on
crates.io.

---

## 1. RustConf — engineering audience

**Track/format:** 25–30 min talk (conference talk).

**Title:** Signing That Outlives the Algorithm: A Post-Quantum Root of Trust in Rust

**Abstract (~150 words):**
A signature on a software package has to stay verifiable for years, which means it
has to survive the move to post-quantum cryptography. Swapping ML-DSA in for ECDSA is
the easy half. The hard half is key management: rotation, revocation, and recovery
that don't quietly reintroduce a classical assumption the moment a key is compromised.

This talk walks through `pqm`, a small Rust crate that signs packages with a two-tier
scheme: an offline SLH-DSA (FIPS 205) root that signs a hash-chained, append-only key
log, and online ML-DSA-87 (FIPS 204) keys that sign the artifacts. The whole trust
anchor is 32 bytes. I'll show the `no_std` + `alloc` core, how it's built directly on
the RustCrypto `ml-dsa` and `slh-dsa` crates, the design decisions that Rust's type
system made easy (and the ones it made hard), and what it took to make the thing
pleasant to actually use from a CLI and CI.

**What the audience leaves with:**
- A concrete mental model for "crypto-agility" that covers keys, not just algorithms.
- Practical notes on using the new RustCrypto PQ crates (`ml-dsa`, `slh-dsa`) in real code, including `no_std`, seed handling, and zeroization.
- An honest look at the gap between "FIPS-approved primitive exists" and "shippable signing tool".

**Outline:**
1. Why package signatures are a long-lived liability (2 min)
2. The two halves of PQ migration; why key management is the neglected half (4 min)
3. Design: SLH-DSA root → hash-chained key log → ML-DSA-87 operational keys (6 min)
4. Building it in Rust: `no_std` core, RustCrypto crates, the 32-byte anchor, zeroize (8 min)
5. Making it usable: CLI, DSSE/in-toto attestations, CI (4 min)
6. What's unproven, what's next, how to help (3 min + Q&A)

**Speaker bio (~60 words):**
[NAME] is a Rust developer and the author of `pqm`, an open-source post-quantum
package-signing crate, and of an IACR ePrint on hash-based roots of trust for the
software supply chain. [One factual line: current role / background — fill in.] Works
in the open; believes unaudited crypto should say so loudly.

---

## 2. NIST 7th PQC Standardization Conference — standards / cryptographer audience

**Format:** short talk / presentation (these are typically 15–20 min, selected from
submitted abstracts; confirm the exact format when the call opens).

**Title:** Key Management as the Second Half of PQC Migration: A Hash-Based Root of
Trust for Software Supply-Chain Signing

**Abstract (~200 words):**
Most discussion of post-quantum migration focuses on replacing the signature
primitive. For long-lived signatures — software packages, firmware, attestations —
primitive replacement is necessary but not sufficient. The operational layer around
the key (rotation, revocation, recovery, and the transparency of those operations)
must itself avoid reintroducing a classical hardness assumption, or the migration is
incomplete.

We present a two-tier design that keeps the entire trust chain post-quantum. An
offline SLH-DSA (FIPS 205) root key signs an append-only, hash-chained key log; the
log authorizes short-lived operational ML-DSA-87 (FIPS 204) keys that sign artifacts.
The published trust anchor is a single 32-byte value. Revocation and rotation are
entries in the log, themselves root-signed; a verifier needs only the anchor and the
log. Recovery survives a break of the lattice assumption because the root and the log
integrity rest only on hash functions and SLH-DSA.

We describe the construction, its verification procedure, its concrete sizes and
costs using the RustCrypto implementations of FIPS 204/205, and its packaging as
DSSE/in-toto attestations. The implementation is open source and not independently
audited; we are seeking review of the design and its assumptions.

**Key points / contribution:**
- Frames key-lifecycle management (not just the primitive) as a first-class part of PQC migration for long-lived signatures.
- A concrete, minimal construction with a 32-byte anchor and a hash-chained, root-signed key log.
- An honest report on building on standardized primitives (FIPS 204/205 via RustCrypto) in practice.

**Framing note:** humble and review-seeking. No claim of a new primitive or a formal
security proof; the contribution is the design and a working, open implementation.
Cite the ePrint as the written version.

**Speaker bio (~60 words):** as above, emphasizing the ePrint and the standards angle
(FIPS 204/205 in a real tool).

---

## 3. Open Source Summit NA / SupplyChainSecurityCon — DevSecOps / supply-chain audience

**Format:** 30–40 min conference session.

**Title:** Post-Quantum Attestations, Today: Signing Any Artifact with DSSE and a
Hash-Based Root of Trust

**Abstract (~150 words):**
SLSA, in-toto, and DSSE gave the supply-chain world a common language for "who built
this and can I verify it." Almost none of it is post-quantum yet, and the signatures
we generate now are meant to be verifiable for years. This session shows how to
produce post-quantum software attestations today, without waiting for your registry
or your CI provider to catch up.

We use `pqm`, an open-source tool that signs any artifact — a container, a wheel, a
tarball, an npm pack — as a DSSE/in-toto attestation, backed by a two-tier key scheme:
an offline SLH-DSA root that authorizes a hash-chained key log, and online ML-DSA-87
keys that sign. It sits beside npm/cargo/pip rather than inside them, so it works
across ecosystems. We'll run it in a GitHub Actions release workflow live, verify an
attestation, and reject a tampered one.

**What the audience leaves with:**
- A working pattern for PQ attestations that drops into existing CI with no registry support.
- How this maps onto DSSE / in-toto / SLSA concepts they already use.
- Honest limits: it's ecosystem-agnostic (not integrated), and the implementation is unaudited.

**Outline:**
1. The long-lived-signature problem in supply-chain security (4 min)
2. DSSE/in-toto/SLSA today, and where PQ fits (5 min)
3. The two-tier hash-based root of trust, briefly (6 min)
4. Live: sign a release artifact, attach the attestation, verify it, reject a tamper (10 min)
5. Key management in CI: encrypted keys, secrets, the 32-byte anchor (6 min)
6. Limits, roadmap, how to contribute (4 min + Q&A)

**Speaker bio (~60 words):** as above, emphasizing the supply-chain/DSSE angle and the
`pqm attest` tooling.

---

## Submission checklist (per venue, when the CFP opens)

- [ ] Reconfirm format, length, and word limits on the official page (this kit guesses).
- [ ] Paste the ePrint URL (`eprint.iacr.org/2026/NNNN`) once live — it's the credential.
- [ ] Trim the abstract to the venue's limit; keep the honesty lines (built on RustCrypto; not audited).
- [ ] Fill the bio `[BRACKETS]` with one factual line; match the venue's bio length.
- [ ] Do NOT mention the embargoed NASA/CryptoLib finding until its CVE is public.
- [ ] Submission is the user's action (account + final submit). Claude drafts and stages only.

// Copyright (c) 2026 Cleiton Augusto Correa Bezerra. Licensed under MIT OR Apache-2.0.

//! End-to-end tests for the `pqm` binary: every command runs for real in a
//! fresh temporary project, including the attacks it must reject.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pqm-cli-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn pqm(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_pqm"))
            .args(args)
            .current_dir(&self.0)
            .output()
            .expect("run pqm")
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.pqm(args);
        assert!(
            out.status.success(),
            "`pqm {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn fails(&self, args: &[&str]) -> String {
        let out = self.pqm(args);
        assert!(
            !out.status.success(),
            "`pqm {}` should have failed",
            args.join(" ")
        );
        String::from_utf8(out.stderr).unwrap()
    }

    fn write(&self, name: &str, data: &[u8]) {
        fs::write(self.0.join(name), data).unwrap();
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn init_and_publish(sb: &Sandbox) {
    sb.ok(&["init"]);
    sb.write("pkg.tgz", b"package contents v1");
    sb.ok(&["publish", "pkg.tgz", "--name", "pkg@1.0.0"]);
}

#[test]
fn publish_then_verify_and_install() {
    let sb = Sandbox::new("happy");
    init_and_publish(&sb);
    let out = sb.ok(&["verify", "pkg.tgz"]);
    assert!(out.contains("Verified pkg@1.0.0"), "{out}");

    sb.ok(&["install", "pkg.tgz"]);
    let cas: Vec<_> = fs::read_dir(sb.path(".pqm/cas")).unwrap().collect();
    assert_eq!(
        cas.len(),
        1,
        "package must land in the content-addressed store"
    );

    let audit = fs::read_to_string(sb.path(".pqm/audit.log")).unwrap();
    assert!(
        audit.contains("\tpublish\t") && audit.contains("\tinstall\t"),
        "{audit}"
    );
}

#[test]
fn tampered_content_is_rejected() {
    let sb = Sandbox::new("tamper-content");
    init_and_publish(&sb);
    sb.write("pkg.tgz", b"package contents v1 + backdoor");
    let err = sb.fails(&["verify", "pkg.tgz"]);
    assert!(err.contains("content does not match"), "{err}");
    let err = sb.fails(&["install", "pkg.tgz"]);
    assert!(err.contains("refusing to install"), "{err}");
    assert_eq!(fs::read_dir(sb.path(".pqm/cas")).unwrap().count(), 0);
}

#[test]
fn tampered_signature_is_rejected() {
    let sb = Sandbox::new("tamper-sig");
    init_and_publish(&sb);
    let sig = sb.path("pkg.tgz.pqmsig");
    let mut packet = fs::read(&sig).unwrap();
    let last = packet.len() - 1;
    packet[last] ^= 0x01;
    fs::write(&sig, packet).unwrap();
    let err = sb.fails(&["verify", "pkg.tgz"]);
    assert!(err.contains("signature is invalid"), "{err}");
}

#[test]
fn signature_from_another_project_is_rejected() {
    let attacker = Sandbox::new("attacker");
    init_and_publish(&attacker);

    let victim = Sandbox::new("victim");
    victim.ok(&["init"]);
    victim.write("pkg.tgz", b"package contents v1");
    fs::copy(
        attacker.path("pkg.tgz.pqmsig"),
        victim.path("pkg.tgz.pqmsig"),
    )
    .unwrap();
    // Same key id (1), different key material: the signature must not verify.
    let err = victim.fails(&["verify", "pkg.tgz"]);
    assert!(err.contains("signature is invalid"), "{err}");
}

#[test]
fn rotation_keeps_old_signatures_until_revoked() {
    let sb = Sandbox::new("rotate");
    init_and_publish(&sb);
    sb.ok(&["rotate-key"]);
    sb.ok(&["verify", "pkg.tgz"]);

    // The active key cannot be revoked.
    let err = sb.fails(&["rotate-key", "--revoke", "2"]);
    assert!(err.contains("active key"), "{err}");

    sb.ok(&["rotate-key", "--revoke", "1"]);
    let err = sb.fails(&["verify", "pkg.tgz"]);
    assert!(err.contains("revoked key 1"), "{err}");

    // Re-publishing signs with the new key and verifies again.
    sb.ok(&["publish", "pkg.tgz", "--name", "pkg@1.0.0"]);
    let out = sb.ok(&["verify", "pkg.tgz"]);
    assert!(out.contains("key        2"), "{out}");

    // Every event is in the root-signed log: add 1, add 2, retire 1, revoke 1.
    let log = sb.ok(&["log"]);
    for ev in ["add 1", "add 2", "retire 1", "revoke 1"] {
        assert!(log.contains(ev), "missing `{ev}` in:\n{log}");
    }
}

/// The root fingerprint printed by `pqm init`.
fn root_fingerprint(sb: &Sandbox) -> String {
    let lock: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(sb.path(".pqm/pqm.lock")).unwrap()).unwrap();
    lock["root_fingerprint"].as_str().unwrap().to_string()
}

#[test]
fn installer_verifies_with_only_bundle_and_root_fingerprint() {
    let publisher = Sandbox::new("pub");
    init_and_publish(&publisher);
    let root = root_fingerprint(&publisher);
    let bundle = publisher.path("trust.pqmtrust");
    publisher.ok(&["export-trust", bundle.to_str().unwrap()]);

    // The installer has no .pqm/ at all: just the files and the pinned root.
    let installer = Sandbox::new("inst");
    fs::copy(publisher.path("pkg.tgz"), installer.path("pkg.tgz")).unwrap();
    fs::copy(publisher.path("pkg.tgz.pqmsig"), installer.path("pkg.tgz.pqmsig")).unwrap();
    fs::copy(&bundle, installer.path("trust.pqmtrust")).unwrap();
    let out = installer.ok(&["verify", "pkg.tgz", "--trust", "trust.pqmtrust", "--root", &root]);
    assert!(out.contains("Verified pkg@1.0.0"), "{out}");

    // Pinning a different root rejects the bundle.
    let wrong = "00".repeat(32);
    let err = installer.fails(&["verify", "pkg.tgz", "--trust", "trust.pqmtrust", "--root", &wrong]);
    assert!(err.contains("pinned fingerprint"), "{err}");

    // A revocation reaches the installer through a fresh bundle.
    publisher.ok(&["rotate-key"]);
    publisher.ok(&["rotate-key", "--revoke", "1"]);
    publisher.ok(&["export-trust", bundle.to_str().unwrap()]);
    fs::copy(&bundle, installer.path("trust.pqmtrust")).unwrap();
    let err = installer.fails(&["verify", "pkg.tgz", "--trust", "trust.pqmtrust", "--root", &root]);
    assert!(err.contains("revoked key 1"), "{err}");
}

#[test]
fn forged_or_tampered_key_log_is_rejected() {
    let sb = Sandbox::new("forge");
    init_and_publish(&sb);
    let root = root_fingerprint(&sb);
    sb.ok(&["export-trust", "trust.pqmtrust"]);

    // Flip one byte inside the first log entry (its key id): the root signature breaks.
    let mut bundle = fs::read(sb.path("trust.pqmtrust")).unwrap();
    let key_id_byte = 8 + 64 + 8 + 4 + b"pqm-keylog-v1".len() + 8 + 32 + 8 + 1;
    bundle[key_id_byte] ^= 1;
    fs::write(sb.path("forged.pqmtrust"), &bundle).unwrap();
    let err = sb.fails(&["verify", "pkg.tgz", "--trust", "forged.pqmtrust", "--root", &root]);
    assert!(err.contains("invalid root signature"), "{err}");

    // An attacker who replaces the project's root.pub with their own key is caught
    // by the fingerprint pinned in pqm.lock.
    let attacker = Sandbox::new("forge-attacker");
    attacker.ok(&["init"]);
    fs::copy(attacker.path(".pqm/keys/root.pub"), sb.path(".pqm/keys/root.pub")).unwrap();
    let err = sb.fails(&["verify", "pkg.tgz"]);
    assert!(err.contains("pinned fingerprint"), "{err}");
}

#[test]
fn compliance_report_reverifies_installed_content() {
    let sb = Sandbox::new("report");
    init_and_publish(&sb);
    sb.ok(&["install", "pkg.tgz"]);

    let json = sb.ok(&["compliance-report", "--format", "json"]);
    let report: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(report["summary"]["verified"], 1);
    assert_eq!(report["summary"]["failed"], 0);
    assert_eq!(report["algorithms"]["signature"], "ML-DSA-87 (FIPS 204)");

    // Corrupt the installed copy: the report must catch it and exit non-zero.
    let cas = fs::read_dir(sb.path(".pqm/cas"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(&cas, b"corrupted").unwrap();
    sb.fails(&["compliance-report"]);
}

#[test]
fn hybrid_exchange_agrees() {
    let sb = Sandbox::new("hybrid");
    let out = sb.ok(&["hybrid"]);
    assert!(out.contains("both sides derived the same key"), "{out}");
}

#[cfg(unix)]
#[test]
fn secret_keys_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let sb = Sandbox::new("perms");
    sb.ok(&["init"]);
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&sb.path(".pqm/keys/signing-1.key")), 0o600);
    assert_eq!(mode(&sb.path(".pqm/keys/root.key")), 0o600);
    assert_eq!(mode(&sb.path(".pqm/keys")), 0o700);
}

#[test]
fn commands_require_a_project() {
    let sb = Sandbox::new("noproject");
    sb.write("pkg.tgz", b"x");
    let err = sb.fails(&["publish", "pkg.tgz"]);
    assert!(err.contains("pqm init"), "{err}");
}

fn witness_fingerprint(out: &str) -> String {
    out.lines()
        .find_map(|l| l.trim().strip_prefix("fingerprint "))
        .expect("keygen prints the fingerprint")
        .to_string()
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dst = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &dst);
        } else {
            fs::copy(e.path(), dst).unwrap();
        }
    }
}

#[test]
fn witnesses_block_frozen_bundles_and_forked_logs() {
    let publisher = Sandbox::new("wpub");
    init_and_publish(&publisher);
    let root = root_fingerprint(&publisher);
    publisher.ok(&["export-trust", "t1.pqmtrust"]);
    let keylog_v1 = fs::read(publisher.path(".pqm/keylog")).unwrap();

    // Two independent witnesses cosign the current head.
    let w = Sandbox::new("wit");
    let fp_a = witness_fingerprint(&w.ok(&["witness", "keygen", "a"]));
    let fp_b = witness_fingerprint(&w.ok(&["witness", "keygen", "b"]));
    let t1 = publisher.path("t1.pqmtrust");
    for key in ["a/witness.key", "b/witness.key"] {
        w.ok(&["witness", "cosign", "--key", key, "--trust", t1.to_str().unwrap(), "--root", &root, "--out", "c1.pqmcosig"]);
    }

    let inst = Sandbox::new("winst");
    for f in ["pkg.tgz", "pkg.tgz.pqmsig", "t1.pqmtrust"] {
        fs::copy(publisher.path(f), inst.path(f)).unwrap();
    }
    fs::copy(w.path("c1.pqmcosig"), inst.path("c1.pqmcosig")).unwrap();
    let verify = |bundle: &str, cosigs: &str, max_age: &str| {
        inst.pqm(&[
            "verify", "pkg.tgz", "--trust", bundle, "--root", &root, "--cosigs", cosigs,
            "--witness", &fp_a, "--witness", &fp_b, "--max-age", max_age,
        ])
    };
    let out = verify("t1.pqmtrust", "c1.pqmcosig", "1h");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("2 cosigned this head (quorum 2)"));

    // An attacker keeps serving the old bundle with its old cosignatures:
    // once they're older than --max-age, the installer refuses.
    std::thread::sleep(std::time::Duration::from_secs(2));
    let out = verify("t1.pqmtrust", "c1.pqmcosig", "1s");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("0 of 2 required witnesses"));

    // Old cosignatures don't vouch for a newer head either.
    publisher.ok(&["rotate-key"]);
    publisher.ok(&["rotate-key", "--revoke", "1"]);
    publisher.ok(&["export-trust", "t2.pqmtrust"]);
    fs::copy(publisher.path("t2.pqmtrust"), inst.path("t2.pqmtrust")).unwrap();
    let out = verify("t2.pqmtrust", "c1.pqmcosig", "1h");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("0 of 2"));

    // Witness A cosigns the real history...
    let t2 = publisher.path("t2.pqmtrust");
    w.ok(&["witness", "cosign", "--key", "a/witness.key", "--trust", t2.to_str().unwrap(), "--root", &root, "--out", "c2.pqmcosig"]);

    // ...so it refuses a second history the same root built from the first entry.
    let fork = Sandbox::new("wfork");
    copy_dir(&publisher.path(".pqm"), &fork.path(".pqm"));
    fs::write(fork.path(".pqm/keylog"), &keylog_v1).unwrap();
    for id in [2, 3] {
        let _ = fs::remove_file(fork.path(&format!(".pqm/keys/signing-{id}.key")));
    }
    fork.ok(&["rotate-key"]);
    fork.ok(&["export-trust", "forked.pqmtrust"]);
    let forked = fork.path("forked.pqmtrust");
    let err = w.fails(&["witness", "cosign", "--key", "a/witness.key", "--trust", forked.to_str().unwrap(), "--root", &root, "--out", "c3.pqmcosig"]);
    assert!(err.contains("forked"), "{err}");
    // Witness B never saw the real head, so it would cosign either branch:
    // that's why installers ask for a quorum of independent witnesses.
}

#[test]
fn witness_flags_are_checked() {
    let sb = Sandbox::new("wflags");
    init_and_publish(&sb);
    let err = sb.fails(&["verify", "pkg.tgz", "--witness", &"00".repeat(32)]);
    assert!(err.contains("need --cosigs"), "{err}");
    let err = sb.fails(&["verify", "pkg.tgz", "--cosigs", "x.pqmcosig", "--witness", &"00".repeat(32)]);
    assert!(err.contains("--trust and --root"), "{err}");
}

#[test]
fn attest_roundtrips_any_artifact() {
    // pqm attests an artifact from any ecosystem by digest — here a stand-in for
    // an `npm pack` tarball — as a DSSE / in-toto envelope, then verifies it.
    let sb = Sandbox::new("attest");
    sb.ok(&["init"]);
    sb.write("express-1.2.3.tgz", b"npm tarball bytes v1.2.3");
    let out = sb.ok(&["attest", "express-1.2.3.tgz", "--name", "express@1.2.3"]);
    assert!(out.contains("Attested express@1.2.3"), "{out}");
    assert!(sb.path("express-1.2.3.tgz.dsse.json").exists());

    let out = sb.ok(&["attest", "verify", "express-1.2.3.tgz.dsse.json", "express-1.2.3.tgz"]);
    assert!(out.contains("Verified attestation for express@1.2.3"), "{out}");
    assert!(out.contains("matches attested digest"), "{out}");
    assert!(out.contains("active"), "{out}");
}

#[test]
fn attest_rejects_a_tampered_artifact() {
    let sb = Sandbox::new("attest-tamper-file");
    sb.ok(&["init"]);
    sb.write("pkg.whl", b"pip wheel bytes v1");
    sb.ok(&["attest", "pkg.whl"]);
    sb.write("pkg.whl", b"pip wheel bytes v1 + backdoor");
    let err = sb.fails(&["attest", "verify", "pkg.whl.dsse.json", "pkg.whl"]);
    assert!(err.contains("does not match the attested digest"), "{err}");
}

#[test]
fn attest_rejects_a_tampered_signature() {
    let sb = Sandbox::new("attest-tamper-sig");
    sb.ok(&["init"]);
    sb.write("pkg.deb", b"debian package bytes v1");
    sb.ok(&["attest", "pkg.deb"]);
    // Flip the last base64 char of the signature field in the envelope JSON.
    let p = sb.path("pkg.deb.dsse.json");
    let json = fs::read_to_string(&p).unwrap();
    let marker = "\"sig\":\"";
    let start = json.find(marker).unwrap() + marker.len();
    let mut bytes = json.into_bytes();
    bytes[start] = if bytes[start] == b'A' { b'B' } else { b'A' };
    fs::write(&p, bytes).unwrap();
    let err = sb.fails(&["attest", "verify", "pkg.deb.dsse.json", "pkg.deb"]);
    assert!(err.contains("no trusted key signed"), "{err}");
}

#[test]
fn attestation_from_another_project_is_rejected() {
    let attacker = Sandbox::new("attest-attacker");
    attacker.ok(&["init"]);
    attacker.write("pkg.tgz", b"artifact bytes");
    attacker.ok(&["attest", "pkg.tgz", "--name", "pkg@1.0.0"]);

    let victim = Sandbox::new("attest-victim");
    victim.ok(&["init"]);
    victim.write("pkg.tgz", b"artifact bytes");
    fs::copy(attacker.path("pkg.tgz.dsse.json"), victim.path("pkg.tgz.dsse.json")).unwrap();
    let err = victim.fails(&["attest", "verify", "pkg.tgz.dsse.json", "pkg.tgz"]);
    assert!(err.contains("no trusted key signed"), "{err}");
}

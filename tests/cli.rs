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
    assert_eq!(mode(&sb.path(".pqm/keys")), 0o700);
}

#[test]
fn commands_require_a_project() {
    let sb = Sandbox::new("noproject");
    sb.write("pkg.tgz", b"x");
    let err = sb.fails(&["publish", "pkg.tgz"]);
    assert!(err.contains("pqm init"), "{err}");
}

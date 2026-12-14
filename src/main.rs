// Copyright (c) 2026 Cleiton Augusto Correa Bezerra. Licensed under MIT OR Apache-2.0.

//! `pqm` — post-quantum package signing, verification and installation.
//!
//! Every command operates on a project-local `.pqm/` directory:
//!
//! ```text
//! .pqm/
//! ├── pqm.lock            # keys, packages, nonces (JSON)
//! ├── audit.log           # append-only record of every publish/install/revoke
//! ├── keys/
//! │   ├── signing-<id>.key   # ML-DSA-87 seed, mode 0600
//! │   └── signing-<id>.pub   # ML-DSA-87 verifying key (2592 bytes)
//! ├── sigs/<sha3>.pqmsig  # signature for each package, by digest
//! └── cas/<sha3>          # installed packages, content-addressed
//! ```

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use pqm::dsa::{SigningKey, VerifyingKey};
use pqm::rotation::{KeyId, KeyRegistry, RotatingSigningKey, ID_OVERHEAD};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

const ROOT: &str = ".pqm";
const LOCKFILE_FORMAT: &str = "pqm.lock/v1";
/// Domain label at the start of every signed package statement.
const PAYLOAD_TAG: &str = "pqm-pkg-v1";

type Result<T> = std::result::Result<T, String>;

// ── Lockfile ──────────────────────────────────────────────────────────────────

#[derive(Serialize, Deserialize)]
struct Lockfile {
    format: String,
    algorithms: Algorithms,
    active_key: u32,
    next_nonce: u64,
    keys: Vec<KeyEntry>,
    packages: Vec<PackageEntry>,
}

#[derive(Serialize, Deserialize)]
struct Algorithms {
    signature: String,
    digest: String,
    key_establishment: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum KeyStatus {
    /// Used for new signatures.
    Active,
    /// No longer signs, but its past signatures still verify.
    Retired,
    /// Signatures under this key are rejected.
    Revoked,
}

#[derive(Serialize, Deserialize)]
struct KeyEntry {
    id: u32,
    /// SHA3-256 of the encoded verifying key.
    fingerprint: String,
    status: KeyStatus,
    created_at: u64,
}

#[derive(Serialize, Deserialize)]
struct PackageEntry {
    name: String,
    sha3_256: String,
    size: u64,
    key_id: u32,
    nonce: u64,
    signed_at: u64,
    installed: bool,
}

struct Project {
    root: PathBuf,
}

impl Project {
    fn open() -> Result<Self> {
        let root = PathBuf::from(ROOT);
        if !root.join("pqm.lock").exists() {
            return Err("no PQM project here: run `pqm init` first".into());
        }
        Ok(Self { root })
    }

    fn lock_path(&self) -> PathBuf {
        self.root.join("pqm.lock")
    }
    fn sk_path(&self, id: u32) -> PathBuf {
        self.root.join("keys").join(format!("signing-{id}.key"))
    }
    fn vk_path(&self, id: u32) -> PathBuf {
        self.root.join("keys").join(format!("signing-{id}.pub"))
    }
    fn sig_path(&self, digest: &str) -> PathBuf {
        self.root.join("sigs").join(format!("{digest}.pqmsig"))
    }
    fn cas_path(&self, digest: &str) -> PathBuf {
        self.root.join("cas").join(digest)
    }

    fn load(&self) -> Result<Lockfile> {
        let data =
            fs::read_to_string(self.lock_path()).map_err(|e| format!("reading pqm.lock: {e}"))?;
        let lock: Lockfile =
            serde_json::from_str(&data).map_err(|e| format!("parsing pqm.lock: {e}"))?;
        if lock.format != LOCKFILE_FORMAT {
            return Err(format!("unsupported lockfile format `{}`", lock.format));
        }
        Ok(lock)
    }

    fn save(&self, lock: &Lockfile) -> Result<()> {
        let json = serde_json::to_string_pretty(lock).map_err(|e| e.to_string())?;
        // Write-then-rename so a crash never leaves a truncated lockfile.
        let tmp = self.root.join("pqm.lock.tmp");
        fs::write(&tmp, json + "\n").map_err(|e| format!("writing pqm.lock: {e}"))?;
        fs::rename(&tmp, self.lock_path()).map_err(|e| format!("writing pqm.lock: {e}"))
    }

    fn audit(&self, event: &str, fields: &[(&str, String)]) -> Result<()> {
        let mut line = format!("{}\t{event}", now());
        for (k, v) in fields {
            line.push_str(&format!("\t{k}={v}"));
        }
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.join("audit.log"))
            .map_err(|e| format!("opening audit.log: {e}"))?;
        writeln!(f, "{line}").map_err(|e| format!("writing audit.log: {e}"))
    }

    fn signing_key(&self, id: u32) -> Result<RotatingSigningKey> {
        let sk = SigningKey::load(path_str(&self.sk_path(id))?)
            .map_err(|e| format!("loading signing key {id}: {e}"))?;
        Ok(RotatingSigningKey::from_signing_key(KeyId(id), sk))
    }

    /// Builds the verifier's view: every key whose public half is on disk,
    /// minus the revoked ones.
    fn registry(&self, lock: &Lockfile) -> Result<KeyRegistry> {
        let mut reg = KeyRegistry::new();
        for k in &lock.keys {
            if k.status == KeyStatus::Revoked {
                reg.revoke(KeyId(k.id));
                continue;
            }
            let vk = VerifyingKey::load(path_str(&self.vk_path(k.id))?)
                .map_err(|e| format!("loading verifying key {}: {e}", k.id))?;
            if fingerprint(&vk) != k.fingerprint {
                return Err(format!(
                    "verifying key {} does not match its pinned fingerprint",
                    k.id
                ));
            }
            reg.register(KeyId(k.id), vk);
        }
        Ok(reg)
    }

    /// Creates a new signing key, stores both halves and returns its entry.
    fn new_key(&self, id: u32) -> Result<KeyEntry> {
        let sk = SigningKey::generate();
        let vk = sk.verifying_key();
        sk.save(path_str(&self.sk_path(id))?)
            .map_err(|e| e.to_string())?;
        vk.save(path_str(&self.vk_path(id))?)
            .map_err(|e| e.to_string())?;
        Ok(KeyEntry {
            id,
            fingerprint: fingerprint(&vk),
            status: KeyStatus::Active,
            created_at: now(),
        })
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha3_hex(data: &[u8]) -> String {
    hex(&Sha3_256::digest(data))
}

fn fingerprint(vk: &VerifyingKey) -> String {
    sha3_hex(&vk.to_bytes())
}

fn path_str(p: &Path) -> Result<&str> {
    p.to_str()
        .ok_or_else(|| format!("non-UTF-8 path: {}", p.display()))
}

fn short(digest: &str) -> &str {
    &digest[..16.min(digest.len())]
}

fn package_statement(name: &str, digest: &str, size: u64) -> String {
    format!("{PAYLOAD_TAG}\n{name}\n{digest}\n{size}")
}

struct Statement {
    name: String,
    digest: String,
    size: u64,
}

fn parse_statement(payload: &[u8]) -> Option<Statement> {
    let text = std::str::from_utf8(payload).ok()?;
    let mut lines = text.split('\n');
    if lines.next()? != PAYLOAD_TAG {
        return None;
    }
    let name = lines.next()?.to_string();
    let digest = lines.next()?.to_string();
    let size = lines.next()?.parse().ok()?;
    if lines.next().is_some() {
        return None;
    }
    Some(Statement { name, digest, size })
}

/// Extracts the value of `--flag value` from `args`, removing both.
fn take_flag(args: &mut Vec<String>, flag: &str) -> Result<Option<String>> {
    match args.iter().position(|a| a == flag) {
        None => Ok(None),
        Some(i) if i + 1 < args.len() => {
            let v = args.remove(i + 1);
            args.remove(i);
            Ok(Some(v))
        }
        Some(_) => Err(format!("{flag} needs a value")),
    }
}

fn one_file(args: &[String], cmd: &str) -> Result<PathBuf> {
    match args {
        [f] => Ok(PathBuf::from(f)),
        _ => Err(format!("usage: pqm {cmd} <file>")),
    }
}

fn default_sig_path(file: &Path) -> PathBuf {
    let mut s = file.as_os_str().to_owned();
    s.push(".pqmsig");
    PathBuf::from(s)
}

// ── Verification core ─────────────────────────────────────────────────────────

struct Verified {
    name: String,
    digest: String,
    size: u64,
    key_id: u32,
    nonce: u64,
}

/// Verifies `data` against a signature packet. Every failure path returns a
/// reason; nothing is reported as verified unless the signature, the key
/// status and the content digest all check out.
fn verify_bytes(
    project: &Project,
    lock: &Lockfile,
    data: &[u8],
    packet: &[u8],
) -> Result<Verified> {
    if packet.len() < ID_OVERHEAD {
        return Err("signature file is truncated".into());
    }
    let key_id = u32::from_le_bytes(packet[..ID_OVERHEAD].try_into().expect("4 bytes"));
    match lock.keys.iter().find(|k| k.id == key_id) {
        None => return Err(format!("signed by unknown key {key_id}")),
        Some(k) if k.status == KeyStatus::Revoked => {
            return Err(format!("signed by revoked key {key_id}"))
        }
        Some(_) => {}
    }
    let registry = project.registry(lock)?;
    let (payload, nonce, _) = registry
        .verify(packet, 0)
        .ok_or("ML-DSA-87 signature is invalid")?;
    let st = parse_statement(payload).ok_or("signed payload is not a PQM package statement")?;
    let digest = sha3_hex(data);
    if st.digest != digest || st.size != data.len() as u64 {
        return Err(format!(
            "content does not match the signature (signed sha3-256 {}, file has {})",
            short(&st.digest),
            short(&digest)
        ));
    }
    Ok(Verified {
        name: st.name,
        digest,
        size: st.size,
        key_id,
        nonce,
    })
}

// ── Commands ──────────────────────────────────────────────────────────────────

fn cmd_init() -> Result<()> {
    let root = PathBuf::from(ROOT);
    if root.join("pqm.lock").exists() {
        return Err("already initialised (.pqm/pqm.lock exists)".into());
    }
    for dir in ["", "keys", "sigs", "cas"] {
        fs::create_dir_all(root.join(dir)).map_err(|e| format!("creating .pqm/{dir}: {e}"))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root.join("keys"), fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    let project = Project { root };
    let key = project.new_key(1)?;
    println!("Generated ML-DSA-87 signing key 1");
    println!("  fingerprint  {}", key.fingerprint);
    let lock = Lockfile {
        format: LOCKFILE_FORMAT.into(),
        algorithms: Algorithms {
            signature: "ML-DSA-87 (FIPS 204)".into(),
            digest: "SHA3-256 (FIPS 202)".into(),
            key_establishment: "ML-KEM-1024 (FIPS 203), optionally hybrid with X25519".into(),
        },
        active_key: 1,
        next_nonce: 1,
        keys: vec![key],
        packages: vec![],
    };
    project.save(&lock)?;
    project.audit("init", &[("key", "1".into())])?;
    println!("Initialised .pqm/ (lockfile, keys, signature store, content-addressed store)");
    Ok(())
}

fn cmd_publish(mut args: Vec<String>) -> Result<()> {
    let name = take_flag(&mut args, "--name")?;
    let file = one_file(&args, "publish [--name <name>]")?;
    let project = Project::open()?;
    let mut lock = project.load()?;
    let data = fs::read(&file).map_err(|e| format!("reading {}: {e}", file.display()))?;
    let name = name.unwrap_or_else(|| {
        file.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    });
    if name.is_empty() || name.contains('\n') {
        return Err("package name must be non-empty and on one line".into());
    }
    let digest = sha3_hex(&data);
    let size = data.len() as u64;
    let nonce = lock.next_nonce;
    let key = project.signing_key(lock.active_key)?;
    let packet = key.sign(package_statement(&name, &digest, size).as_bytes(), nonce);

    let sig_out = default_sig_path(&file);
    fs::write(&sig_out, &packet).map_err(|e| format!("writing {}: {e}", sig_out.display()))?;
    fs::write(project.sig_path(&digest), &packet).map_err(|e| e.to_string())?;

    lock.next_nonce += 1;
    lock.packages
        .retain(|p| !(p.name == name && p.sha3_256 == digest));
    lock.packages.push(PackageEntry {
        name: name.clone(),
        sha3_256: digest.clone(),
        size,
        key_id: lock.active_key,
        nonce,
        signed_at: now(),
        installed: false,
    });
    let key_id = lock.active_key;
    project.save(&lock)?;
    project.audit(
        "publish",
        &[
            ("name", name.clone()),
            ("sha3", digest.clone()),
            ("key", key_id.to_string()),
            ("nonce", nonce.to_string()),
        ],
    )?;

    println!("Signed {name}");
    println!("  sha3-256   {digest}");
    println!("  key        {key_id} (ML-DSA-87)");
    println!("  nonce      {nonce}");
    println!(
        "  signature  {} ({} bytes)",
        sig_out.display(),
        packet.len()
    );
    Ok(())
}

fn read_signed(args: &mut Vec<String>, cmd: &str) -> Result<(PathBuf, Vec<u8>, Vec<u8>)> {
    let sig = take_flag(args, "--sig")?;
    let file = one_file(args, &format!("{cmd} [--sig <file.pqmsig>]"))?;
    let sig = sig
        .map(PathBuf::from)
        .unwrap_or_else(|| default_sig_path(&file));
    let data = fs::read(&file).map_err(|e| format!("reading {}: {e}", file.display()))?;
    let packet = fs::read(&sig).map_err(|e| format!("reading {}: {e}", sig.display()))?;
    Ok((file, data, packet))
}

fn cmd_verify(mut args: Vec<String>) -> Result<()> {
    let (file, data, packet) = read_signed(&mut args, "verify")?;
    let project = Project::open()?;
    let lock = project.load()?;
    let v = verify_bytes(&project, &lock, &data, &packet)
        .map_err(|e| format!("verification FAILED for {}: {e}", file.display()))?;
    println!("Verified {}", v.name);
    println!("  sha3-256   {}", v.digest);
    println!("  size       {} bytes", v.size);
    println!("  key        {} (ML-DSA-87)", v.key_id);
    println!("  nonce      {}", v.nonce);
    Ok(())
}

fn cmd_install(mut args: Vec<String>) -> Result<()> {
    let (file, data, packet) = read_signed(&mut args, "install")?;
    let project = Project::open()?;
    let mut lock = project.load()?;
    let v = match verify_bytes(&project, &lock, &data, &packet) {
        Ok(v) => v,
        Err(e) => {
            project.audit(
                "install-rejected",
                &[("file", file.display().to_string()), ("reason", e.clone())],
            )?;
            return Err(format!("refusing to install {}: {e}", file.display()));
        }
    };
    let cas = project.cas_path(&v.digest);
    if !cas.exists() {
        fs::write(&cas, &data).map_err(|e| format!("writing {}: {e}", cas.display()))?;
    }
    fs::write(project.sig_path(&v.digest), &packet).map_err(|e| e.to_string())?;
    match lock
        .packages
        .iter_mut()
        .find(|p| p.sha3_256 == v.digest && p.name == v.name)
    {
        Some(p) => p.installed = true,
        None => lock.packages.push(PackageEntry {
            name: v.name.clone(),
            sha3_256: v.digest.clone(),
            size: v.size,
            key_id: v.key_id,
            nonce: v.nonce,
            signed_at: 0,
            installed: true,
        }),
    }
    project.save(&lock)?;
    project.audit(
        "install",
        &[
            ("name", v.name.clone()),
            ("sha3", v.digest.clone()),
            ("key", v.key_id.to_string()),
            ("nonce", v.nonce.to_string()),
        ],
    )?;
    println!("Installed {} -> {}", v.name, cas.display());
    println!(
        "  signature verified with key {} (ML-DSA-87), sha3-256 {}",
        v.key_id,
        short(&v.digest)
    );
    Ok(())
}

fn cmd_rotate_key(mut args: Vec<String>) -> Result<()> {
    let revoke = take_flag(&mut args, "--revoke")?;
    if !args.is_empty() {
        return Err("usage: pqm rotate-key [--revoke <key-id>]".into());
    }
    let project = Project::open()?;
    let mut lock = project.load()?;

    if let Some(id) = revoke {
        let id: u32 = id.parse().map_err(|_| format!("invalid key id `{id}`"))?;
        if id == lock.active_key {
            return Err(format!(
                "key {id} is the active key: run `pqm rotate-key` first, then revoke it"
            ));
        }
        let entry = lock
            .keys
            .iter_mut()
            .find(|k| k.id == id)
            .ok_or(format!("no key {id}"))?;
        entry.status = KeyStatus::Revoked;
        let affected = lock.packages.iter().filter(|p| p.key_id == id).count();
        project.save(&lock)?;
        project.audit("revoke", &[("key", id.to_string())])?;
        println!("Revoked key {id}. {affected} package(s) signed with it will no longer verify; re-publish them.");
        return Ok(());
    }

    let new_id = lock.keys.iter().map(|k| k.id).max().unwrap_or(0) + 1;
    let old_id = lock.active_key;
    let key = project.new_key(new_id)?;
    if let Some(old) = lock.keys.iter_mut().find(|k| k.id == old_id) {
        old.status = KeyStatus::Retired;
    }
    println!("Rotated signing key {old_id} -> {new_id}");
    println!("  new fingerprint  {}", key.fingerprint);
    println!("  key {old_id} is retired: its existing signatures still verify until you revoke it");
    lock.keys.push(key);
    lock.active_key = new_id;
    project.save(&lock)?;
    project.audit(
        "rotate",
        &[("from", old_id.to_string()), ("to", new_id.to_string())],
    )?;
    Ok(())
}

fn cmd_keys() -> Result<()> {
    let project = Project::open()?;
    let lock = project.load()?;
    println!(
        "{:<4} {:<8} {:<64}",
        "ID", "STATUS", "FINGERPRINT (SHA3-256 of ML-DSA-87 public key)"
    );
    for k in &lock.keys {
        let status = match k.status {
            KeyStatus::Active => "active",
            KeyStatus::Retired => "retired",
            KeyStatus::Revoked => "revoked",
        };
        println!("{:<4} {:<8} {}", k.id, status, k.fingerprint);
    }
    Ok(())
}

#[derive(Serialize)]
struct PackageCheck<'a> {
    name: &'a str,
    sha3_256: &'a str,
    key_id: u32,
    installed: bool,
    status: &'static str,
    detail: String,
}

#[derive(Serialize)]
struct Report<'a> {
    generated_at: u64,
    pqm_version: &'static str,
    algorithms: &'a Algorithms,
    keys: &'a [KeyEntry],
    packages: Vec<PackageCheck<'a>>,
    summary: Summary,
}

#[derive(Serialize)]
struct Summary {
    total: usize,
    verified: usize,
    failed: usize,
}

/// Re-verifies every package in the lockfile now, against current key status.
fn cmd_compliance_report(mut args: Vec<String>) -> Result<()> {
    let format = take_flag(&mut args, "--format")?.unwrap_or_else(|| "text".into());
    if !args.is_empty() || !matches!(format.as_str(), "text" | "json") {
        return Err("usage: pqm compliance-report [--format text|json]".into());
    }
    let project = Project::open()?;
    let lock = project.load()?;

    let mut checks = Vec::new();
    for p in &lock.packages {
        let sig = fs::read(project.sig_path(&p.sha3_256));
        let cas = fs::read(project.cas_path(&p.sha3_256));
        let (status, detail) = match (sig, p.installed) {
            (Err(_), _) => ("failed", "signature missing from .pqm/sigs".to_string()),
            (Ok(packet), true) => match cas {
                Err(_) => (
                    "failed",
                    "installed content missing from .pqm/cas".to_string(),
                ),
                Ok(data) => match verify_bytes(&project, &lock, &data, &packet) {
                    Ok(_) => (
                        "verified",
                        "signature and installed content verified".to_string(),
                    ),
                    Err(e) => ("failed", e),
                },
            },
            (Ok(packet), false) => {
                // Not installed: check the signature over the recorded statement.
                let registry = project.registry(&lock)?;
                match registry
                    .verify(&packet, 0)
                    .and_then(|(payload, _, _)| parse_statement(payload))
                {
                    Some(st) if st.digest == p.sha3_256 => {
                        ("verified", "signature verified (not installed)".to_string())
                    }
                    Some(_) => ("failed", "signature covers a different digest".to_string()),
                    None => ("failed", "signature invalid or key revoked".to_string()),
                }
            }
        };
        checks.push(PackageCheck {
            name: &p.name,
            sha3_256: &p.sha3_256,
            key_id: p.key_id,
            installed: p.installed,
            status,
            detail,
        });
    }
    let verified = checks.iter().filter(|c| c.status == "verified").count();
    let report = Report {
        generated_at: now(),
        pqm_version: pqm::VERSION,
        algorithms: &lock.algorithms,
        keys: &lock.keys,
        summary: Summary {
            total: checks.len(),
            verified,
            failed: checks.len() - verified,
        },
        packages: checks,
    };

    if format == "json" {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!("PQM compliance report (pqm {})", report.pqm_version);
        println!();
        println!("Algorithms");
        println!("  signature          {}", report.algorithms.signature);
        println!("  digest             {}", report.algorithms.digest);
        println!(
            "  key establishment  {}",
            report.algorithms.key_establishment
        );
        println!();
        println!("Keys");
        for k in report.keys {
            let s = match k.status {
                KeyStatus::Active => "active",
                KeyStatus::Retired => "retired",
                KeyStatus::Revoked => "revoked",
            };
            println!("  {:<3} {:<8} {}", k.id, s, short(&k.fingerprint));
        }
        println!();
        println!("Packages (re-verified now)");
        for c in &report.packages {
            println!(
                "  [{}] {} sha3:{} key {} - {}",
                c.status,
                c.name,
                short(c.sha3_256),
                c.key_id,
                c.detail
            );
        }
        println!();
        println!(
            "Summary: {} package(s), {} verified, {} failed",
            report.summary.total, report.summary.verified, report.summary.failed
        );
    }
    if report.summary.failed > 0 {
        return Err(format!(
            "{} package(s) failed verification",
            report.summary.failed
        ));
    }
    Ok(())
}

/// Runs a real X25519 + ML-KEM-1024 exchange with fresh keys.
fn cmd_hybrid() -> Result<()> {
    use pqm::hybrid::{x25519_public_key, HybridDecapsulator, HybridEncapsulator};
    use pqm::kem::KemKeyPair;

    let random32 = || -> Result<[u8; 32]> {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|e| format!("OS RNG: {e}"))?;
        Ok(b)
    };
    let registry_x = zeroize::Zeroizing::new(random32()?);
    let installer_x = zeroize::Zeroizing::new(random32()?);
    let installer_kem = KemKeyPair::generate();

    let enc = HybridEncapsulator::new(
        *registry_x,
        x25519_public_key(*installer_x),
        installer_kem.ek_bytes(),
    );
    let (ct, registry_key) = enc.encapsulate().map_err(|e| e.to_string())?;

    let dk_seed = installer_kem.dk_seed_bytes().map_err(|e| e.to_string())?;
    let dec = HybridDecapsulator::new(
        *installer_x,
        x25519_public_key(*registry_x),
        dk_seed.to_vec(),
    );
    let installer_key = dec.decapsulate(&ct).map_err(|e| e.to_string())?;

    println!("Hybrid key establishment: X25519 + ML-KEM-1024 (fresh keys)");
    println!(
        "  ML-KEM-1024 encapsulation key  {} bytes",
        installer_kem.ek_bytes().len()
    );
    println!("  ML-KEM-1024 ciphertext         {} bytes", ct.len());
    println!(
        "  session key                    {} bytes",
        registry_key.len()
    );
    println!(
        "  registry key fingerprint       {}",
        short(&sha3_hex(&*registry_key))
    );
    println!(
        "  installer key fingerprint      {}",
        short(&sha3_hex(&*installer_key))
    );
    if *registry_key != *installer_key {
        return Err("session keys differ".into());
    }
    println!("  both sides derived the same key: an attacker must break X25519 AND ML-KEM");
    Ok(())
}

fn print_help() {
    println!(
        "pqm {} - post-quantum package signing (ML-DSA-87, ML-KEM-1024)

USAGE:
    pqm <command> [args]

COMMANDS:
    init                                   Create .pqm/ and an ML-DSA-87 signing key
    publish <file> [--name <name>]         Sign a package; writes <file>.pqmsig
    verify <file> [--sig <file.pqmsig>]    Verify a package against its signature
    install <file> [--sig <file.pqmsig>]   Verify, then store in .pqm/cas/
    rotate-key [--revoke <id>]             Start a new signing key, or revoke an old one
    keys                                   List signing keys and their status
    compliance-report [--format json]      Re-verify every package and report
    hybrid                                 Run an X25519 + ML-KEM-1024 key exchange
    help                                   Show this message

Exit status is non-zero whenever a verification fails.",
        pqm::VERSION
    );
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_help();
        return ExitCode::SUCCESS;
    }
    let cmd = args.remove(0);
    let result = match cmd.as_str() {
        "init" => cmd_init(),
        "publish" => cmd_publish(args),
        "verify" => cmd_verify(args),
        "install" => cmd_install(args),
        "rotate-key" => cmd_rotate_key(args),
        "keys" => cmd_keys(),
        "compliance-report" => cmd_compliance_report(args),
        "hybrid" => cmd_hybrid(),
        "help" | "-h" | "--help" => {
            print_help();
            Ok(())
        }
        "-V" | "--version" => {
            println!("pqm {}", pqm::VERSION);
            Ok(())
        }
        other => Err(format!("unknown command `{other}` (see `pqm help`)")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

// Copyright (c) 2026 Cleiton Augusto Correa Bezerra. Licensed under MIT OR Apache-2.0.

//! `pqm` — post-quantum package signing, verification and installation.
//!
//! Every publisher command operates on a project-local `.pqm/` directory:
//!
//! ```text
//! .pqm/
//! ├── pqm.lock               # root fingerprint, packages, nonces (JSON)
//! ├── keylog                 # SLH-DSA-signed, hash-chained key events
//! ├── audit.log              # append-only record of every operation
//! ├── keys/
//! │   ├── root.key           # SLH-DSA-SHAKE-256s root, mode 0600 — move offline
//! │   ├── root.pub
//! │   └── signing-<id>.key   # ML-DSA-87 seeds, mode 0600
//! ├── sigs/<sha3>.pqmsig     # signature for each package, by digest
//! └── cas/<sha3>             # installed packages, content-addressed
//! ```
//!
//! Installers need none of this: `pqm verify --trust <bundle> --root <fp>`
//! checks a package with only the publisher's trust bundle and the root
//! fingerprint they pinned.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use pqm::dsa::SigningKey;
use pqm::dsse;
use pqm::rotation::{KeyId, RotatingSigningKey, ID_OVERHEAD};
use pqm::trust::{Event, KeyLog, KeyStatus, RootKey, RootVerifyingKey, TrustState, ROOT_VK_BYTES};
use pqm::witness::{self, Checkpoint, Policy};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

const ROOT: &str = ".pqm";
const LOCKFILE_FORMAT: &str = "pqm.lock/v1";
/// Domain label at the start of every signed package statement.
const PAYLOAD_TAG: &str = "pqm-pkg-v1";
/// Magic bytes of an exported trust bundle: root public key + key log.
const BUNDLE_MAGIC: &[u8; 8] = b"PQMTRST1";

type Result<T> = std::result::Result<T, String>;

// ── Lockfile ──────────────────────────────────────────────────────────────────

#[derive(Serialize, Deserialize)]
struct Lockfile {
    format: String,
    algorithms: Algorithms,
    /// SHA3-256 of the SLH-DSA root verifying key.
    root_fingerprint: String,
    next_nonce: u64,
    packages: Vec<PackageEntry>,
}

#[derive(Serialize, Deserialize)]
struct Algorithms {
    root: String,
    signature: String,
    digest: String,
    key_establishment: String,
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
    fn keylog_path(&self) -> PathBuf {
        self.root.join("keylog")
    }
    fn root_sk_path(&self) -> PathBuf {
        self.root.join("keys").join("root.key")
    }
    fn root_vk_path(&self) -> PathBuf {
        self.root.join("keys").join("root.pub")
    }
    fn sk_path(&self, id: u32) -> PathBuf {
        self.root.join("keys").join(format!("signing-{id}.key"))
    }
    fn sig_path(&self, digest: &str) -> PathBuf {
        self.root.join("sigs").join(format!("{digest}.pqmsig"))
    }
    fn cas_path(&self, digest: &str) -> PathBuf {
        self.root.join("cas").join(digest)
    }

    fn load(&self) -> Result<Lockfile> {
        let data = fs::read_to_string(self.lock_path()).map_err(|e| format!("reading pqm.lock: {e}"))?;
        let lock: Lockfile = serde_json::from_str(&data).map_err(|e| format!("parsing pqm.lock: {e}"))?;
        if lock.format != LOCKFILE_FORMAT {
            return Err(format!("unsupported lockfile format `{}`", lock.format));
        }
        Ok(lock)
    }

    fn save(&self, lock: &Lockfile) -> Result<()> {
        let json = serde_json::to_string_pretty(lock).map_err(|e| e.to_string())?;
        write_atomic(&self.lock_path(), (json + "\n").as_bytes())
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

    fn root_vk(&self) -> Result<RootVerifyingKey> {
        let bytes = fs::read(self.root_vk_path()).map_err(|e| format!("reading root.pub: {e}"))?;
        RootVerifyingKey::from_bytes(&bytes).map_err(|e| e.to_string())
    }

    fn root_sk(&self) -> Result<RootKey> {
        let bytes = zeroize::Zeroizing::new(
            fs::read(self.root_sk_path())
                .map_err(|e| format!("the root key is needed for this operation ({}): {e}", self.root_sk_path().display()))?,
        );
        RootKey::from_bytes(&bytes).map_err(|e| e.to_string())
    }

    fn keylog(&self) -> Result<KeyLog> {
        let bytes = fs::read(self.keylog_path()).map_err(|e| format!("reading keylog: {e}"))?;
        KeyLog::from_bytes(&bytes).map_err(|e| e.to_string())
    }

    /// Replays the key log against the root pinned in the lockfile.
    fn trust(&self, lock: &Lockfile) -> Result<TrustState> {
        let pinned = parse_fingerprint(&lock.root_fingerprint)?;
        self.keylog()?
            .verify(&self.root_vk()?, &pinned)
            .map_err(|e| format!("key log rejected: {e}"))
    }

    /// Appends root-signed events to the key log.
    fn log_events(&self, events: Vec<Event>) -> Result<()> {
        let root = self.root_sk()?;
        let mut log = self.keylog()?;
        for event in events {
            log.append(&root, event, now()).map_err(|e| e.to_string())?;
        }
        write_atomic(&self.keylog_path(), &log.to_bytes())
    }

    fn signing_key(&self, id: KeyId) -> Result<RotatingSigningKey> {
        let path = self.sk_path(id.0);
        let sk = load_signing_key(path_str(&path)?)
            .map_err(|e| format!("loading signing key {}: {e}", id.0))?;
        Ok(RotatingSigningKey::from_signing_key(id, sk))
    }

    /// Creates an ML-DSA-87 operational key and stores its seed. When
    /// `PQM_PASSPHRASE` (or `PQM_PASSPHRASE_FILE`) is set, the seed is encrypted at rest
    /// (see `load_signing_key`).
    fn new_operational_key(&self, id: u32) -> Result<pqm::dsa::VerifyingKey> {
        let sk = SigningKey::generate();
        let path = self.sk_path(id);
        let path = path_str(&path)?;
        match key_passphrase()? {
            Some(pass) => sk.save_encrypted(path, pass.as_slice()).map_err(|e| e.to_string())?,
            None => sk.save(path).map_err(|e| e.to_string())?,
        }
        Ok(sk.verifying_key())
    }
}

/// The passphrase used to encrypt signing-key seeds at rest.
///
/// Resolved in order:
/// 1. `PQM_PASSPHRASE_FILE` — a path to read the passphrase from. Preferred,
///    because the secret stays out of the process environment block, which is
///    readable through `/proc/<pid>/environ`, inherited by child processes, and
///    can land in a crash dump. A single trailing newline (and a preceding CR)
///    is stripped — the usual artifact of writing a passphrase to a file.
/// 2. `PQM_PASSPHRASE` — the passphrase directly in the environment.
///
/// Returns `Ok(None)` when neither is set, in which case keys are stored in the
/// clear (still `0600`), as before. The passphrase is returned in a `Zeroizing`
/// buffer so this copy is wiped on drop. Returns `Err` only when
/// `PQM_PASSPHRASE_FILE` is set but its file cannot be read or is empty.
fn key_passphrase() -> Result<Option<Zeroizing<Vec<u8>>>> {
    if let Ok(path) = std::env::var("PQM_PASSPHRASE_FILE") {
        if !path.is_empty() {
            let mut bytes = std::fs::read(&path)
                .map_err(|e| format!("reading PQM_PASSPHRASE_FILE {path}: {e}"))?;
            if bytes.last() == Some(&b'\n') {
                bytes.pop();
                if bytes.last() == Some(&b'\r') {
                    bytes.pop();
                }
            }
            if bytes.is_empty() {
                return Err(format!("PQM_PASSPHRASE_FILE {path} is empty"));
            }
            return Ok(Some(Zeroizing::new(bytes)));
        }
    }
    match std::env::var("PQM_PASSPHRASE") {
        Ok(p) if !p.is_empty() => Ok(Some(Zeroizing::new(p.into_bytes()))),
        _ => Ok(None),
    }
}

/// Loads a signing key, transparently decrypting it when the file is a `keyenc`
/// blob (magic `PQMK1`). An encrypted file needs `$PQM_PASSPHRASE` (or
/// `$PQM_PASSPHRASE_FILE`); a plain
/// `0600` seed file loads as before so existing projects keep working.
fn load_signing_key(path: &str) -> Result<SigningKey> {
    let head = std::fs::read(path).map_err(|e| e.to_string())?;
    if head.len() >= 5 && &head[0..5] == b"PQMK1" {
        let pass = key_passphrase()?
            .ok_or("signing key is encrypted; set PQM_PASSPHRASE or PQM_PASSPHRASE_FILE to unlock it")?;
        SigningKey::load_encrypted(path, pass.as_slice()).map_err(|e| e.to_string())
    } else {
        SigningKey::load(path).map_err(|e| e.to_string())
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

fn parse_fingerprint(s: &str) -> Result<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("`{s}` is not a 64-hex-digit fingerprint"));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("validated hex");
    }
    Ok(out)
}

fn sha3_hex(data: &[u8]) -> String {
    hex(&Sha3_256::digest(data))
}

fn path_str(p: &Path) -> Result<&str> {
    p.to_str().ok_or_else(|| format!("non-UTF-8 path: {}", p.display()))
}

fn short(digest: &str) -> &str {
    &digest[..16.min(digest.len())]
}

fn status_name(s: KeyStatus) -> &'static str {
    match s {
        KeyStatus::Active => "active",
        KeyStatus::Retired => "retired",
        KeyStatus::Revoked => "revoked",
    }
}

/// Write-then-rename so a crash never leaves a truncated file.
fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    fs::write(&tmp, data).map_err(|e| format!("writing {}: {e}", path.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("writing {}: {e}", path.display()))
}

#[cfg(unix)]
fn write_secret(path: &Path, data: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    f.write_all(data).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn write_secret(path: &Path, data: &[u8]) -> Result<()> {
    fs::write(path, data).map_err(|e| format!("writing {}: {e}", path.display()))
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

fn one_file(args: &[String], usage: &str) -> Result<PathBuf> {
    match args {
        [f] => Ok(PathBuf::from(f)),
        _ => Err(format!("usage: pqm {usage}")),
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

/// Verifies `data` against a signature packet under a replayed trust state.
/// Nothing is reported as verified unless the key is known and not revoked,
/// the ML-DSA-87 signature is valid and the content digest matches.
fn verify_bytes(state: &TrustState, data: &[u8], packet: &[u8]) -> Result<Verified> {
    if packet.len() < ID_OVERHEAD {
        return Err("signature file is truncated".into());
    }
    let key_id = u32::from_le_bytes(packet[..ID_OVERHEAD].try_into().expect("4 bytes"));
    match state.status(KeyId(key_id)) {
        None => return Err(format!("signed by key {key_id}, which the key log never added")),
        Some(KeyStatus::Revoked) => return Err(format!("signed by revoked key {key_id}")),
        Some(_) => {}
    }
    let (payload, nonce, _) = state
        .registry()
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
    Ok(Verified { name: st.name, digest, size: st.size, key_id, nonce })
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
        fs::set_permissions(root.join("keys"), fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    let project = Project { root };

    println!("Generating SLH-DSA-SHAKE-256s root key (hash-based, FIPS 205)...");
    let root_key = RootKey::generate();
    let root_vk = root_key.verifying_key();
    write_secret(&project.root_sk_path(), &root_key.to_bytes())?;
    fs::write(project.root_vk_path(), root_vk.to_bytes()).map_err(|e| e.to_string())?;

    let op_vk = project.new_operational_key(1)?;
    let mut log = KeyLog::new();
    log.append(&root_key, Event::Add(KeyId(1), op_vk), now()).map_err(|e| e.to_string())?;
    write_atomic(&project.keylog_path(), &log.to_bytes())?;

    let fingerprint = hex(&root_vk.fingerprint());
    let lock = Lockfile {
        format: LOCKFILE_FORMAT.into(),
        algorithms: Algorithms {
            root: "SLH-DSA-SHAKE-256s (FIPS 205)".into(),
            signature: "ML-DSA-87 (FIPS 204)".into(),
            digest: "SHA3-256 (FIPS 202)".into(),
            key_establishment: "ML-KEM-1024 (FIPS 203), optionally hybrid with X25519".into(),
        },
        root_fingerprint: fingerprint.clone(),
        next_nonce: 1,
        packages: vec![],
    };
    project.save(&lock)?;
    project.audit("init", &[("root", fingerprint.clone()), ("key", "1".into())])?;
    println!("Initialised .pqm/ with ML-DSA-87 signing key 1, added to the root-signed key log.");
    println!();
    println!("Root fingerprint (publish this; installers pin it):");
    println!("  {fingerprint}");
    println!();
    println!("Keep .pqm/keys/root.key offline: it is only needed for rotate-key.");
    Ok(())
}

fn cmd_publish(mut args: Vec<String>) -> Result<()> {
    let name = take_flag(&mut args, "--name")?;
    let file = one_file(&args, "publish <file> [--name <name>]")?;
    let project = Project::open()?;
    let mut lock = project.load()?;
    let state = project.trust(&lock)?;
    let key_id = state.active_key().ok_or("no active signing key: run `pqm rotate-key`")?;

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
    let key = project.signing_key(key_id)?;
    let packet = key.sign(package_statement(&name, &digest, size).as_bytes(), nonce);

    let sig_out = default_sig_path(&file);
    fs::write(&sig_out, &packet).map_err(|e| format!("writing {}: {e}", sig_out.display()))?;
    fs::write(project.sig_path(&digest), &packet).map_err(|e| e.to_string())?;

    lock.next_nonce += 1;
    lock.packages.retain(|p| !(p.name == name && p.sha3_256 == digest));
    lock.packages.push(PackageEntry {
        name: name.clone(),
        sha3_256: digest.clone(),
        size,
        key_id: key_id.0,
        nonce,
        signed_at: now(),
        installed: false,
    });
    project.save(&lock)?;
    project.audit(
        "publish",
        &[("name", name.clone()), ("sha3", digest.clone()), ("key", key_id.0.to_string()), ("nonce", nonce.to_string())],
    )?;

    println!("Signed {name}");
    println!("  sha3-256   {digest}");
    println!("  key        {} (ML-DSA-87)", key_id.0);
    println!("  nonce      {nonce}");
    println!("  signature  {} ({} bytes)", sig_out.display(), packet.len());
    Ok(())
}

fn read_signed(args: &mut Vec<String>, usage: &str) -> Result<(PathBuf, Vec<u8>, Vec<u8>)> {
    let sig = take_flag(args, "--sig")?;
    let file = one_file(args, usage)?;
    let sig = sig.map(PathBuf::from).unwrap_or_else(|| default_sig_path(&file));
    let data = fs::read(&file).map_err(|e| format!("reading {}: {e}", file.display()))?;
    let packet = fs::read(&sig).map_err(|e| format!("reading {}: {e}", sig.display()))?;
    Ok((file, data, packet))
}

/// Loads an exported trust bundle and verifies it against a pinned root.
fn bundle_trust(bundle: &Path, pinned: &str) -> Result<TrustState> {
    let bytes = fs::read(bundle).map_err(|e| format!("reading {}: {e}", bundle.display()))?;
    let body = bytes
        .strip_prefix(&BUNDLE_MAGIC[..])
        .filter(|b| b.len() >= ROOT_VK_BYTES)
        .ok_or("not a PQM trust bundle")?;
    let (vk, log) = body.split_at(ROOT_VK_BYTES);
    let root = RootVerifyingKey::from_bytes(vk).map_err(|e| e.to_string())?;
    let log = KeyLog::from_bytes(log).map_err(|e| e.to_string())?;
    log.verify(&root, &parse_fingerprint(pinned)?)
        .map_err(|e| format!("trust bundle rejected: {e}"))
}

fn cmd_verify(mut args: Vec<String>) -> Result<()> {
    let bundle = take_flag(&mut args, "--trust")?;
    let pinned = take_flag(&mut args, "--root")?;
    if bundle.is_none() && args.iter().any(|a| a == "--cosigs") {
        return Err("--cosigs needs --trust and --root".into());
    }
    let policy = witness_policy(&mut args)?;
    let (file, data, packet) = read_signed(
        &mut args,
        "verify <file> [--sig <file.pqmsig>] [--trust <bundle> --root <fingerprint> \
         [--cosigs <file.pqmcosig> --witness <fingerprint>... [--quorum N] [--max-age 7d]]]",
    )?;
    let mut witnessed = None;
    let state = match (bundle, pinned) {
        (Some(b), Some(r)) => {
            let state = bundle_trust(Path::new(&b), &r)?;
            if let Some((policy, cosigs)) = policy {
                let n = policy
                    .check(&parse_fingerprint(&r)?, &state, &cosigs, now())
                    .map_err(|e| format!("trust bundle rejected: {e}"))?;
                witnessed = Some((n, policy.quorum));
            }
            state
        }
        (None, None) => {
            let project = Project::open()?;
            project.trust(&project.load()?)?
        }
        _ => return Err("--trust and --root must be given together".into()),
    };
    let v = verify_bytes(&state, &data, &packet)
        .map_err(|e| format!("verification FAILED for {}: {e}", file.display()))?;
    println!("Verified {}", v.name);
    println!("  sha3-256   {}", v.digest);
    println!("  size       {} bytes", v.size);
    println!("  key        {} (ML-DSA-87, {})", v.key_id, status_name(state.status(KeyId(v.key_id)).expect("checked")));
    println!("  nonce      {}", v.nonce);
    println!("  key log    {} entries, head {}", state.entries().len(), short(&hex(&state.head())));
    if let Some((n, quorum)) = witnessed {
        println!("  witnesses  {n} cosigned this head (quorum {quorum})");
    }
    Ok(())
}

/// The in-toto predicate type stamped on every `pqm attest` statement.
const ATTEST_PREDICATE_TYPE: &str = "https://github.com/cleitonaugusto/pqm/attestation/v1";

fn default_dsse_path(file: &Path) -> PathBuf {
    let mut s = file.as_os_str().to_owned();
    s.push(".dsse.json");
    PathBuf::from(s)
}

/// `pqm attest <file>` — sign any artifact as a DSSE / in-toto attestation.
///
/// Emits a DSSE envelope (post-quantum ML-DSA-87 signature over an in-toto
/// Statement) for an arbitrary file, so the same two-tier key log that protects
/// pqm packages also covers artifacts from any other ecosystem: an npm tarball,
/// a pip wheel, a .deb, a container image. The envelope is format-compatible
/// with in-toto / SLSA tooling; the signatures are post-quantum.
fn cmd_attest(mut args: Vec<String>) -> Result<()> {
    if args.first().map(String::as_str) == Some("verify") {
        args.remove(0);
        return cmd_attest_verify(args);
    }
    let name = take_flag(&mut args, "--name")?;
    let out = take_flag(&mut args, "--out")?;
    let file = one_file(&args, "attest <file> [--name <name>] [--out <file.dsse.json>]")?;

    let project = Project::open()?;
    let lock = project.load()?;
    let state = project.trust(&lock)?;
    let key_id = state.active_key().ok_or("no active signing key: run `pqm rotate-key`")?;

    let data = fs::read(&file).map_err(|e| format!("reading {}: {e}", file.display()))?;
    let name = name.unwrap_or_else(|| {
        file.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    });
    if name.is_empty() || name.contains('\n') {
        return Err("subject name must be non-empty and on one line".into());
    }
    let digest = sha3_hex(&data);
    let size = data.len() as u64;

    let predicate = serde_json::json!({
        "builder": { "id": format!("pqm {}", pqm::VERSION) },
        "size": size,
        "signedAt": now(),
    });
    let statement =
        dsse::in_toto_statement(&name, "sha3-256", &digest, ATTEST_PREDICATE_TYPE, predicate);

    let key = project.signing_key(key_id)?;
    let envelope = dsse::Envelope::sign(dsse::INTOTO_PAYLOAD_TYPE, &statement, key.signing_key());
    let json = envelope.to_json();

    let out_path = out.map(PathBuf::from).unwrap_or_else(|| default_dsse_path(&file));
    fs::write(&out_path, json.as_bytes())
        .map_err(|e| format!("writing {}: {e}", out_path.display()))?;

    project.audit(
        "attest",
        &[("name", name.clone()), ("sha3", digest.clone()), ("key", key_id.0.to_string())],
    )?;

    println!("Attested {name}");
    println!("  sha3-256   {digest}");
    println!("  key        {} (ML-DSA-87)", key_id.0);
    println!("  keyid      {}", dsse::keyid(&key.verifying_key()));
    println!("  envelope   {} ({} bytes, DSSE / in-toto)", out_path.display(), json.len());
    Ok(())
}

/// `pqm attest verify <envelope.json> [<file>]` — check a DSSE attestation
/// against the trusted key log, and (if a file is given) against its digest.
fn cmd_attest_verify(mut args: Vec<String>) -> Result<()> {
    let bundle = take_flag(&mut args, "--trust")?;
    let pinned = take_flag(&mut args, "--root")?;
    let positional: Vec<PathBuf> =
        args.iter().filter(|a| !a.starts_with('-')).map(PathBuf::from).collect();
    let env_path = positional.first().ok_or(
        "usage: pqm attest verify <envelope.json> [<file>] \
         [--trust <bundle> --root <fingerprint>]",
    )?;
    let file = positional.get(1);

    let json = fs::read_to_string(env_path)
        .map_err(|e| format!("reading {}: {e}", env_path.display()))?;
    let envelope = dsse::Envelope::from_json(&json).map_err(|e| e.to_string())?;

    let state = match (bundle, pinned) {
        (Some(b), Some(r)) => bundle_trust(Path::new(&b), &r)?,
        (None, None) => {
            let project = Project::open()?;
            project.trust(&project.load()?)?
        }
        _ => return Err("--trust and --root must be given together".into()),
    };

    let matched = state
        .keys()
        .find(|(id, _)| state.verifying_key(*id).is_some_and(|vk| envelope.verify(vk)));
    let (key_id, status) =
        matched.ok_or("attestation REJECTED: no trusted key signed this envelope")?;
    if matches!(status, KeyStatus::Revoked) {
        return Err(format!("attestation REJECTED: signed by revoked key {}", key_id.0));
    }

    let stmt: serde_json::Value = serde_json::from_slice(&envelope.payload)
        .map_err(|_| "envelope payload is not a JSON in-toto statement")?;
    let subject = &stmt["subject"][0];
    let name = subject["name"].as_str().unwrap_or("(unnamed)");
    let (alg, claimed) = subject["digest"]
        .as_object()
        .and_then(|m| m.iter().next())
        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
        .ok_or("statement subject has no digest")?;

    if let Some(f) = file {
        let data = fs::read(f).map_err(|e| format!("reading {}: {e}", f.display()))?;
        let actual = match alg.as_str() {
            "sha3-256" => sha3_hex(&data),
            other => return Err(format!("cannot recompute digest alg `{other}` (only sha3-256)")),
        };
        if actual != claimed {
            return Err(format!(
                "attestation REJECTED: {} does not match the attested digest",
                f.display()
            ));
        }
    }

    println!("Verified attestation for {name}");
    println!("  {alg}  {claimed}");
    if file.is_some() {
        println!("  file       matches attested digest");
    }
    println!("  key        {} (ML-DSA-87, {})", key_id.0, status_name(status));
    println!("  key log    {} entries, head {}", state.entries().len(), short(&hex(&state.head())));
    Ok(())
}

fn cmd_install(mut args: Vec<String>) -> Result<()> {
    let (file, data, packet) = read_signed(&mut args, "install <file> [--sig <file.pqmsig>]")?;
    let project = Project::open()?;
    let mut lock = project.load()?;
    let state = project.trust(&lock)?;
    let v = match verify_bytes(&state, &data, &packet) {
        Ok(v) => v,
        Err(e) => {
            project.audit("install-rejected", &[("file", file.display().to_string()), ("reason", e.clone())])?;
            return Err(format!("refusing to install {}: {e}", file.display()));
        }
    };
    let cas = project.cas_path(&v.digest);
    if !cas.exists() {
        fs::write(&cas, &data).map_err(|e| format!("writing {}: {e}", cas.display()))?;
    }
    fs::write(project.sig_path(&v.digest), &packet).map_err(|e| e.to_string())?;
    match lock.packages.iter_mut().find(|p| p.sha3_256 == v.digest && p.name == v.name) {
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
        &[("name", v.name.clone()), ("sha3", v.digest.clone()), ("key", v.key_id.to_string()), ("nonce", v.nonce.to_string())],
    )?;
    println!("Installed {} -> {}", v.name, cas.display());
    println!("  signature verified with key {} (ML-DSA-87), sha3-256 {}", v.key_id, short(&v.digest));
    Ok(())
}

fn cmd_rotate_key(mut args: Vec<String>) -> Result<()> {
    let revoke = take_flag(&mut args, "--revoke")?;
    if !args.is_empty() {
        return Err("usage: pqm rotate-key [--revoke <key-id>]".into());
    }
    let project = Project::open()?;
    let lock = project.load()?;
    let state = project.trust(&lock)?;

    if let Some(id) = revoke {
        let id: u32 = id.parse().map_err(|_| format!("invalid key id `{id}`"))?;
        if state.active_key() == Some(KeyId(id)) {
            return Err(format!("key {id} is the active key: run `pqm rotate-key` first, then revoke it"));
        }
        println!("Signing revocation of key {id} with the SLH-DSA root...");
        project.log_events(vec![Event::Revoke(KeyId(id))])?;
        let affected = lock.packages.iter().filter(|p| p.key_id == id).count();
        project.audit("revoke", &[("key", id.to_string())])?;
        println!("Revoked key {id}. {affected} package(s) signed with it will no longer verify; re-publish them.");
        println!("Run `pqm export-trust` and redistribute the bundle so installers see the revocation.");
        return Ok(());
    }

    let new_id = state.keys().map(|(id, _)| id.0).max().unwrap_or(0) + 1;
    let old = state.active_key();
    let vk = project.new_operational_key(new_id)?;
    let mut events = vec![Event::Add(KeyId(new_id), vk)];
    if let Some(old) = old {
        events.push(Event::Retire(old));
    }
    println!("Signing key rotation with the SLH-DSA root...");
    project.log_events(events)?;
    project.audit("rotate", &[("to", new_id.to_string())])?;
    match old {
        Some(old) => {
            println!("Rotated signing key {} -> {new_id}", old.0);
            println!("  key {} is retired: its existing signatures still verify until you revoke it", old.0);
        }
        None => println!("Added signing key {new_id}"),
    }
    Ok(())
}

fn cmd_keys() -> Result<()> {
    let project = Project::open()?;
    let state = project.trust(&project.load()?)?;
    println!("{:<4} {:<8} FINGERPRINT (SHA3-256 of ML-DSA-87 public key)", "ID", "STATUS");
    for (id, status) in state.keys() {
        let vk = state.verifying_key(id).expect("listed");
        println!("{:<4} {:<8} {}", id.0, status_name(status), sha3_hex(&vk.to_bytes()));
    }
    Ok(())
}

fn cmd_log() -> Result<()> {
    let project = Project::open()?;
    let lock = project.load()?;
    let state = project.trust(&lock)?;
    println!("Key log: {} entries, every one signed by root {}", state.entries().len(), short(&lock.root_fingerprint));
    println!();
    println!("{:<4} {:<11} {:<8} {:<17} PREV", "SEQ", "TIME", "EVENT", "HASH");
    for e in state.entries() {
        let (kind, id) = match &e.event {
            Event::Add(id, _) => ("add", id),
            Event::Retire(id) => ("retire", id),
            Event::Revoke(id) => ("revoke", id),
        };
        println!(
            "{:<4} {:<11} {:<8} {:<17} {}",
            e.seq,
            e.timestamp,
            format!("{kind} {}", id.0),
            short(&hex(&e.hash)),
            short(&hex(&e.prev))
        );
    }
    println!();
    println!("Head: {}", hex(&state.head()));
    Ok(())
}

// ── Witnesses ─────────────────────────────────────────────────────────────────

/// Parses `7d`, `24h`, `30m`, `90s` or a plain number of seconds.
fn parse_duration(s: &str) -> Result<u64> {
    let (num, unit) = match s.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => (&s[..i], c),
        _ => (s, 's'),
    };
    let n: u64 = num.parse().map_err(|_| format!("`{s}` is not a duration such as 7d or 3600"))?;
    let mult = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3_600,
        'd' => 86_400,
        _ => return Err(format!("`{s}`: use s, m, h or d")),
    };
    n.checked_mul(mult).ok_or_else(|| format!("`{s}` is too long"))
}

fn read_cosigs(path: &Path) -> Result<Vec<(pqm::dsa::VerifyingKey, Vec<u8>)>> {
    let bytes = fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    witness::decode_file(&bytes).ok_or_else(|| format!("{} is not a PQM cosignature file", path.display()))
}

/// Builds the installer's witness policy from `--cosigs`, `--witness`,
/// `--quorum` and `--max-age`, or `None` when no witness flag is given.
fn witness_policy(args: &mut Vec<String>) -> Result<Option<(Policy, Vec<Vec<u8>>)>> {
    let cosigs = take_flag(args, "--cosigs")?;
    let mut pins = Vec::new();
    while let Some(fp) = take_flag(args, "--witness")? {
        pins.push(parse_fingerprint(&fp)?);
    }
    let quorum = take_flag(args, "--quorum")?;
    let max_age = take_flag(args, "--max-age")?;
    let Some(cosigs) = cosigs else {
        if pins.is_empty() && quorum.is_none() && max_age.is_none() {
            return Ok(None);
        }
        return Err("--witness, --quorum and --max-age need --cosigs <file.pqmcosig>".into());
    };
    if pins.is_empty() {
        return Err("--cosigs needs at least one --witness <fingerprint>".into());
    }
    let records = read_cosigs(Path::new(&cosigs))?;
    let mut witnesses = Vec::new();
    for pin in &pins {
        let vk = records
            .iter()
            .map(|(vk, _)| vk)
            .find(|vk| &witness::fingerprint(vk) == pin)
            .ok_or_else(|| format!("no cosignature from pinned witness {}", short(&hex(pin))))?;
        witnesses.push(vk.clone());
    }
    let quorum = match quorum {
        Some(q) => q.parse().map_err(|_| format!("--quorum `{q}` is not a number"))?,
        None => witnesses.len(),
    };
    let max_age = parse_duration(max_age.as_deref().unwrap_or("7d"))?;
    let sigs = records.into_iter().map(|(_, s)| s).collect();
    Ok(Some((Policy { witnesses, quorum, max_age }, sigs)))
}

fn cmd_witness(mut args: Vec<String>) -> Result<()> {
    let sub = if args.is_empty() { String::new() } else { args.remove(0) };
    match sub.as_str() {
        "keygen" => witness_keygen(args),
        "cosign" => witness_cosign(args),
        _ => Err("usage: pqm witness keygen <dir> | pqm witness cosign --key <witness.key> \
                  --trust <bundle> --root <fingerprint> --out <file.pqmcosig> [--state <file>]"
            .into()),
    }
}

fn witness_keygen(args: Vec<String>) -> Result<()> {
    let dir = one_file(&args, "witness keygen <dir>")?;
    fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    let sk = SigningKey::generate();
    let vk = sk.verifying_key();
    let seed = sk.to_seed_bytes();
    match key_passphrase()? {
        Some(pass) => {
            let blob = pqm::keyenc::seal(&seed, pass.as_slice()).map_err(|e| e.to_string())?;
            write_secret(&dir.join("witness.key"), &blob)?;
        }
        None => write_secret(&dir.join("witness.key"), &seed)?,
    }
    write_atomic(&dir.join("witness.pub"), &vk.to_bytes())?;
    println!("Created ML-DSA-87 witness key in {}", dir.display());
    println!("  fingerprint {}", hex(&witness::fingerprint(&vk)));
    println!("Installers pin it with --witness <fingerprint>.");
    Ok(())
}

/// The last checkpoint this witness cosigned for each root, one per line:
/// `<root fingerprint> <size> <head>`.
fn read_witness_state(path: &Path) -> Result<Vec<(String, u64, String)>> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("reading {}: {e}", path.display())),
    };
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            match f[..] {
                [root, size, head] => Ok((root.to_string(), size.parse().map_err(|_| "bad size")?, head.to_string())),
                _ => Err(format!("{} is corrupt", path.display())),
            }
        })
        .collect()
}

fn witness_cosign(mut args: Vec<String>) -> Result<()> {
    let usage = "witness cosign --key <witness.key> --trust <bundle> --root <fingerprint> \
                 --out <file.pqmcosig> [--state <file>]";
    let key = take_flag(&mut args, "--key")?.ok_or_else(|| format!("usage: pqm {usage}"))?;
    let bundle = take_flag(&mut args, "--trust")?.ok_or_else(|| format!("usage: pqm {usage}"))?;
    let root = take_flag(&mut args, "--root")?.ok_or_else(|| format!("usage: pqm {usage}"))?;
    let out = PathBuf::from(take_flag(&mut args, "--out")?.ok_or_else(|| format!("usage: pqm {usage}"))?);
    let state_path = take_flag(&mut args, "--state")?
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("{key}.state")));
    if !args.is_empty() {
        return Err(format!("usage: pqm {usage}"));
    }

    let raw = fs::read(&key).map_err(|e| format!("reading {key}: {e}"))?;
    let sk = if raw.len() >= 5 && &raw[0..5] == b"PQMK1" {
        let pass = key_passphrase()?
            .ok_or_else(|| format!("{key} is encrypted; set PQM_PASSPHRASE or PQM_PASSPHRASE_FILE to unlock it"))?;
        let seed = pqm::keyenc::open(&raw, pass.as_slice())
            .map_err(|_| format!("{key} could not be decrypted (wrong passphrase?)"))?;
        SigningKey::from_seed_bytes(&seed).map_err(|_| format!("{key} is not a witness key"))?
    } else {
        SigningKey::from_seed_bytes(&raw).map_err(|_| format!("{key} is not a witness key"))?
    };
    let fp = parse_fingerprint(&root)?;
    let state = bundle_trust(Path::new(&bundle), &root)?;
    let size = state.entries().len() as u64;
    let head = hex(&state.head());
    let root_hex = hex(&fp);

    // Never cosign a log that doesn't extend the last one cosigned for this root:
    // two different histories under one root means the root holder forked the log.
    let mut seen = read_witness_state(&state_path)?;
    if let Some((_, last_size, last_head)) = seen.iter().find(|(r, _, _)| *r == root_hex) {
        let extends = *last_size <= size
            && (*last_size == 0 || hex(&state.entries()[*last_size as usize - 1].hash) == *last_head);
        if !extends {
            return Err(format!(
                "refusing to cosign: this log does not extend the one cosigned earlier \
                 ({last_size} entries, head {}). The root may have forked its history.",
                short(last_head)
            ));
        }
    }

    let cp = Checkpoint::new(&fp, &state, now());
    let cosig = witness::cosign(&sk, &cp);
    let vk = sk.verifying_key();
    let me = witness::fingerprint(&vk);
    let mut records = if out.exists() { read_cosigs(&out)? } else { Vec::new() };
    records.retain(|(w, _)| witness::fingerprint(w) != me);
    records.push((vk, cosig));
    write_atomic(&out, &witness::encode_file(&records))?;

    seen.retain(|(r, _, _)| *r != root_hex);
    seen.push((root_hex, size, head.clone()));
    let text: String = seen.iter().map(|(r, n, h)| format!("{r} {n} {h}\n")).collect();
    write_atomic(&state_path, text.as_bytes())?;

    println!("Cosigned key log head {} ({size} entries) as witness {}", short(&head), short(&hex(&me)));
    println!("  wrote {} ({} cosignature(s))", out.display(), records.len());
    Ok(())
}

fn cmd_export_trust(args: Vec<String>) -> Result<()> {
    let out = one_file(&args, "export-trust <out.pqmtrust>")?;
    let project = Project::open()?;
    let lock = project.load()?;
    let state = project.trust(&lock)?;
    let mut bundle = Vec::from(&BUNDLE_MAGIC[..]);
    bundle.extend_from_slice(&project.root_vk()?.to_bytes());
    bundle.extend_from_slice(&project.keylog()?.to_bytes());
    fs::write(&out, &bundle).map_err(|e| format!("writing {}: {e}", out.display()))?;
    println!(
        "Wrote trust bundle {} ({} bytes, {} key log entries)",
        out.display(),
        bundle.len(),
        state.entries().len()
    );
    println!("Installers verify with:");
    println!("  pqm verify <file> --trust {} --root {}", out.display(), lock.root_fingerprint);
    Ok(())
}

#[derive(Serialize)]
struct KeyReport {
    id: u32,
    status: &'static str,
    fingerprint: String,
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
    root_fingerprint: &'a str,
    key_log_entries: usize,
    key_log_head: String,
    keys: Vec<KeyReport>,
    packages: Vec<PackageCheck<'a>>,
    summary: Summary,
}

#[derive(Serialize)]
struct Summary {
    total: usize,
    verified: usize,
    failed: usize,
}

/// Re-verifies the key log and every package in the lockfile, now.
fn cmd_compliance_report(mut args: Vec<String>) -> Result<()> {
    let format = take_flag(&mut args, "--format")?.unwrap_or_else(|| "text".into());
    if !args.is_empty() || !matches!(format.as_str(), "text" | "json") {
        return Err("usage: pqm compliance-report [--format text|json]".into());
    }
    let project = Project::open()?;
    let lock = project.load()?;
    let state = project.trust(&lock)?;

    let mut checks = Vec::new();
    for p in &lock.packages {
        let sig = fs::read(project.sig_path(&p.sha3_256));
        let (status, detail) = match (sig, p.installed) {
            (Err(_), _) => ("failed", "signature missing from .pqm/sigs".to_string()),
            (Ok(packet), true) => match fs::read(project.cas_path(&p.sha3_256)) {
                Err(_) => ("failed", "installed content missing from .pqm/cas".to_string()),
                Ok(data) => match verify_bytes(&state, &data, &packet) {
                    Ok(_) => ("verified", "signature and installed content verified".to_string()),
                    Err(e) => ("failed", e),
                },
            },
            (Ok(packet), false) => {
                let key_id = packet.get(..ID_OVERHEAD).map(|b| u32::from_le_bytes(b.try_into().expect("4 bytes")));
                match state
                    .registry()
                    .verify(&packet, 0)
                    .and_then(|(payload, _, _)| parse_statement(payload))
                {
                    Some(st) if st.digest == p.sha3_256 => ("verified", "signature verified (not installed)".to_string()),
                    Some(_) => ("failed", "signature covers a different digest".to_string()),
                    None if key_id.and_then(|id| state.status(KeyId(id))) == Some(KeyStatus::Revoked) => {
                        ("failed", format!("signed by revoked key {}", key_id.unwrap_or(0)))
                    }
                    None => ("failed", "signature invalid".to_string()),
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
        root_fingerprint: &lock.root_fingerprint,
        key_log_entries: state.entries().len(),
        key_log_head: hex(&state.head()),
        keys: state
            .keys()
            .map(|(id, s)| KeyReport {
                id: id.0,
                status: status_name(s),
                fingerprint: sha3_hex(&state.verifying_key(id).expect("listed").to_bytes()),
            })
            .collect(),
        summary: Summary { total: checks.len(), verified, failed: checks.len() - verified },
        packages: checks,
    };

    if format == "json" {
        println!("{}", serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?);
    } else {
        println!("PQM compliance report (pqm {})", report.pqm_version);
        println!();
        println!("Algorithms");
        println!("  root of trust      {}", report.algorithms.root);
        println!("  package signature  {}", report.algorithms.signature);
        println!("  digest             {}", report.algorithms.digest);
        println!("  key establishment  {}", report.algorithms.key_establishment);
        println!();
        println!("Root {} — key log verified: {} entries, head {}", short(report.root_fingerprint), report.key_log_entries, short(&report.key_log_head));
        println!();
        println!("Keys");
        for k in &report.keys {
            println!("  {:<3} {:<8} {}", k.id, k.status, short(&k.fingerprint));
        }
        println!();
        println!("Packages (re-verified now)");
        for c in &report.packages {
            println!("  [{}] {} sha3:{} key {} - {}", c.status, c.name, short(c.sha3_256), c.key_id, c.detail);
        }
        println!();
        println!(
            "Summary: {} package(s), {} verified, {} failed",
            report.summary.total, report.summary.verified, report.summary.failed
        );
    }
    if report.summary.failed > 0 {
        return Err(format!("{} package(s) failed verification", report.summary.failed));
    }
    Ok(())
}

/// Runs a real X25519 + ML-KEM-1024 exchange with fresh keys.
fn cmd_hybrid() -> Result<()> {
    use pqm::hybrid::{x25519_public_key, HybridDecapsulator, HybridEncapsulator};
    use pqm::kem::KemKeyPair;

    let random32 = || -> Result<zeroize::Zeroizing<[u8; 32]>> {
        let mut b = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *b).map_err(|e| format!("OS RNG: {e}"))?;
        Ok(b)
    };
    let registry_x = random32()?;
    let installer_x = random32()?;
    let installer_kem = KemKeyPair::generate();

    let enc = HybridEncapsulator::new(*registry_x, x25519_public_key(*installer_x), installer_kem.ek_bytes());
    let (ct, registry_key) = enc.encapsulate().map_err(|e| e.to_string())?;

    let dk_seed = installer_kem.dk_seed_bytes().map_err(|e| e.to_string())?;
    let dec = HybridDecapsulator::new(*installer_x, x25519_public_key(*registry_x), dk_seed.to_vec());
    let installer_key = dec.decapsulate(&ct).map_err(|e| e.to_string())?;

    println!("Hybrid key establishment: X25519 + ML-KEM-1024 (fresh keys)");
    println!("  ML-KEM-1024 encapsulation key  {} bytes", installer_kem.ek_bytes().len());
    println!("  ML-KEM-1024 ciphertext         {} bytes", ct.len());
    println!("  session key                    {} bytes", registry_key.len());
    println!("  registry key fingerprint       {}", short(&sha3_hex(&*registry_key)));
    println!("  installer key fingerprint      {}", short(&sha3_hex(&*installer_key)));
    if *registry_key != *installer_key {
        return Err("session keys differ".into());
    }
    println!("  both sides derived the same key: an attacker must break X25519 AND ML-KEM");
    Ok(())
}

fn print_help() {
    println!(
        "pqm {} - post-quantum package signing (SLH-DSA root, ML-DSA-87 keys, ML-KEM-1024)

USAGE:
    pqm <command> [args]

PUBLISHER:
    init                                   Create .pqm/, an SLH-DSA root and an ML-DSA-87 key
    publish <file> [--name <name>]         Sign a package; writes <file>.pqmsig
    rotate-key [--revoke <id>]             Root-sign a new key, or revoke an old one
    export-trust <out.pqmtrust>            Write root public key + key log for installers
    keys                                   List keys and their status (from the key log)
    log                                    Show the root-signed, hash-chained key history
    compliance-report [--format json]      Re-verify the key log and every package

INSTALLER:
    verify <file> [--sig S]                Verify inside a project
    verify <file> --trust <bundle> --root <fingerprint>
                                           Verify anywhere, pinning only the root
    install <file> [--sig S]               Verify, then store in .pqm/cas/
    verify ... --cosigs <C> --witness <fp> [--witness <fp>...] [--quorum N] [--max-age 7d]
                                           Also require fresh witness cosignatures
                                           on the current key log head

ATTEST (any ecosystem: npm, pip, .deb, containers):
    attest <file> [--name <name>] [--out <file.dsse.json>]
                                           Sign any artifact as a DSSE / in-toto
                                           attestation (post-quantum ML-DSA-87)
    attest verify <envelope.json> [<file>] [--trust <bundle> --root <fp>]
                                           Check the attestation against the key log,
                                           and the file against its attested digest

WITNESS:
    witness keygen <dir>                   Create an ML-DSA-87 witness key
    witness cosign --key K --trust B --root FP --out C [--state S]
                                           Check the log extends the last one seen,
                                           then cosign its head

OTHER:
    hybrid                                 Run an X25519 + ML-KEM-1024 key exchange
    help                                   Show this message

Exit status is non-zero whenever a verification fails.

By Cleiton Augusto Correa Bezerra <augusto.cleiton@gmail.com>
https://github.com/cleitonaugusto/pqm",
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
        "attest" => cmd_attest(args),
        "install" => cmd_install(args),
        "rotate-key" => cmd_rotate_key(args),
        "export-trust" => cmd_export_trust(args),
        "keys" => cmd_keys(),
        "log" => cmd_log(),
        "compliance-report" => cmd_compliance_report(args),
        "hybrid" => cmd_hybrid(),
        "witness" => cmd_witness(args),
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

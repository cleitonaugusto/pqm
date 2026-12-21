#![no_main]
//! Untrusted key logs arrive inside trust bundles. Parsing and replaying any
//! byte string must return an error, never panic or allocate without bound.

use libfuzzer_sys::fuzz_target;
use pqm::trust::{KeyLog, RootVerifyingKey};
use std::sync::OnceLock;

fn root() -> &'static (RootVerifyingKey, [u8; 32]) {
    static ROOT: OnceLock<(RootVerifyingKey, [u8; 32])> = OnceLock::new();
    ROOT.get_or_init(|| {
        let vk = RootVerifyingKey::from_bytes(&[0x42; 64]).expect("any 64 bytes are a root key");
        let fp = vk.fingerprint();
        (vk, fp)
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(log) = KeyLog::from_bytes(data) {
        let (vk, fp) = root();
        let _ = log.verify(vk, fp);
        let _ = log.to_bytes();
    }
});

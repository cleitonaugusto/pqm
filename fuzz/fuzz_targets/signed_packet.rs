#![no_main]
//! Package signatures (`.pqmsig`) are attacker-controlled. Verifying any byte
//! string against a registry must reject it cleanly.

use libfuzzer_sys::fuzz_target;
use pqm::dsa::SigningKey;
use pqm::rotation::{KeyId, KeyRegistry};
use std::sync::OnceLock;

fn registry() -> &'static KeyRegistry {
    static REG: OnceLock<KeyRegistry> = OnceLock::new();
    REG.get_or_init(|| {
        let sk = SigningKey::from_seed_bytes(&[7; 32]).expect("32-byte seed");
        let mut reg = KeyRegistry::new();
        reg.register(KeyId(1), sk.verifying_key());
        reg.register(KeyId(2), sk.verifying_key());
        reg.revoke(KeyId(2));
        reg
    })
}

fuzz_target!(|data: &[u8]| {
    let _ = registry().verify(data, 0);
});

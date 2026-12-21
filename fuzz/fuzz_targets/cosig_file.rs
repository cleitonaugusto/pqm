#![no_main]
//! Cosignature files come from whoever serves the trust bundle.

use libfuzzer_sys::fuzz_target;
use pqm::witness::{decode_file, encode_file};

fuzz_target!(|data: &[u8]| {
    if let Some(records) = decode_file(data) {
        let _ = encode_file(&records);
    }
});

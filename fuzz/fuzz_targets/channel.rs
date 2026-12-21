#![no_main]
//! Authenticated-channel packets come off the network.

use libfuzzer_sys::fuzz_target;
use pqm::channel::AuthChannel;

fuzz_target!(|data: &[u8]| {
    let ch = AuthChannel::from_raw_key([0x42; 32]);
    let _ = ch.verify(data, 0);
});

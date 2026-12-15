#![no_main]

use libfuzzer_sys::fuzz_target;
use runtime_host::{HostRequest, decode_frame};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = decode_frame::<HostRequest>(text);
    }
});

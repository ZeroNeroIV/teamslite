#![no_main]

use libfuzzer_sys::fuzz_target;
use runtime_host::OriginPolicy;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = OriginPolicy.is_allowed(text, None);
    }
});

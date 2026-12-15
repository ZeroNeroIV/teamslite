#![no_main]

use libfuzzer_sys::fuzz_target;
use runtime::{DomDocument, compute_auth_layout};

fuzz_target!(|data: &[u8]| {
    if let Ok(html) = std::str::from_utf8(data) {
        let dom = DomDocument::parse(html);
        let _ = compute_auth_layout(&dom, 800.0);
    }
});

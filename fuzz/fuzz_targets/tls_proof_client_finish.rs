//! `ClientFinish::decode` (crypt_guard_tls proof message) must never panic, and
//! every message it accepts must re-encode to the same bytes (the encoding
//! is canonical: no trailing bytes, no alternative length forms).
#![no_main]

use crypt_guard_tls::proof::messages::ClientFinish;
use crypt_guard_tls::Limits;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = Limits::default();
    if let Ok(message) = ClientFinish::decode(data, &limits) {
        assert_eq!(message.encode(&limits).ok().as_deref(), Some(data));
    }
});

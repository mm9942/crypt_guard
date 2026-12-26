//! `ServerAccept::decode` (crypt_guard_tls proof message 0x04) must never
//! panic, and it accepts exactly the one-byte message.
#![no_main]

use crypt_guard_tls::proof::messages::ServerAccept;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let decoded = ServerAccept::decode(data);
    assert_eq!(decoded.is_ok(), data == [0x04]);
    if let Ok(message) = decoded {
        assert_eq!(message.encode(), data);
    }
});

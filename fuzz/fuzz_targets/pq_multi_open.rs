//! `open_multi` and `open_multi_cascade` must reject arbitrary and tampered
//! wraps, bodies and recipient-set hashes with an error: never a panic and
//! never a plaintext. An untouched ciphertext must still open.
#![no_main]

use crypt_guard::error::CryptError;
use crypt_guard::pq_cascade::{Scheme, MAXIMAL_SUITE};
use crypt_guard::pq_hpke::{generate_recipient_key_pair, RecipientKeyPair, DEFAULT_SUITE};
use crypt_guard::pq_multi::{
    open_multi, open_multi_cascade, seal_multi, seal_multi_cascade, MultiRecipientCiphertext,
};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const HEADER: &[u8] = b"fuzz/header";
const INFO: &[u8] = b"fuzz/info";
const PAYLOAD: &[u8] = b"fuzz payload";

struct Fixture {
    keys: RecipientKeyPair,
    fingerprint: [u8; 32],
    plain: MultiRecipientCiphertext,
    cascade: MultiRecipientCiphertext,
}

// `DEFAULT_SUITE` and `MAXIMAL_SUITE` share the KEM, so one key serves both.
fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        assert_eq!(DEFAULT_SUITE.kem(), MAXIMAL_SUITE.kem());
        let keys = generate_recipient_key_pair(DEFAULT_SUITE.kem()).expect("key generation");
        let fingerprint = keys.public_key().fingerprint();
        let plain = seal_multi(DEFAULT_SUITE, &[keys.public_key()], HEADER, INFO, PAYLOAD)
            .expect("seal_multi");
        let cascade = seal_multi_cascade(
            MAXIMAL_SUITE,
            Scheme::Cascade,
            &[keys.public_key()],
            HEADER,
            INFO,
            PAYLOAD,
        )
        .expect("seal_multi_cascade");
        Fixture {
            keys,
            fingerprint,
            plain,
            cascade,
        }
    })
}

/// Open `ct` through both families; `Some(payload)` only if one accepted it.
fn open_both(fx: &Fixture, ct: &MultiRecipientCiphertext, index: usize) -> [Option<Vec<u8>>; 2] {
    let plain = open_multi(
        DEFAULT_SUITE,
        fx.keys.private_key(),
        &fx.fingerprint,
        ct,
        index,
        HEADER,
        INFO,
    );
    let cascade = open_multi_cascade(
        MAXIMAL_SUITE,
        fx.keys.private_key(),
        &fx.fingerprint,
        ct,
        index,
        HEADER,
        INFO,
        &|_| true,
    );
    // The cascade family has exactly one error.
    assert!(matches!(
        cascade,
        Ok(_) | Err(CryptError::AuthenticationFailed)
    ));
    [
        plain.ok().map(|p| p.to_vec()),
        cascade.ok().map(|(_, p)| p.to_vec()),
    ]
}

/// XOR `(offset, mask)` patches into `target`; returns whether it changed.
fn patch(target: &mut [u8], patches: &[u8]) -> bool {
    let before = target.to_vec();
    for triple in patches.chunks_exact(3) {
        if let [hi, lo, mask] = *triple {
            let offset = usize::from(u16::from_be_bytes([hi, lo]));
            if let Some(len) = core::num::NonZeroUsize::new(target.len()) {
                if let Some(byte) = target.get_mut(offset % len) {
                    *byte ^= mask;
                }
            }
        }
    }
    before != target
}

fuzz_target!(|data: &[u8]| {
    let fx = fixture();
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };

    match mode % 4 {
        // Fully arbitrary ciphertext: set hash, wrap index, length-prefixed
        // wraps, and whatever is left as the body.
        0 => {
            let Some((set_hash, rest)) = rest.split_first_chunk::<32>() else {
                return;
            };
            let Some((&index, mut rest)) = rest.split_first() else {
                return;
            };
            let mut wraps = Vec::new();
            while wraps.len() < 4 {
                let Some((len, tail)) = rest.split_first_chunk::<2>() else {
                    break;
                };
                let len = usize::from(u16::from_be_bytes(*len));
                let Some((wrap, tail)) = tail.split_at_checked(len) else {
                    break;
                };
                wraps.push(wrap.to_vec());
                rest = tail;
            }
            let ct = MultiRecipientCiphertext {
                body: rest.to_vec(),
                wraps,
                recipient_set_hash: *set_hash,
            };
            assert_eq!(open_both(fx, &ct, usize::from(index)), [None, None]);
        }
        // A valid ciphertext of either family with a patched wrap, body or
        // set hash: it opens only if the patches cancelled out, and only
        // through its own family.
        variant => {
            let cascade_family = rest.first().is_some_and(|b| b & 1 == 1);
            let patches = rest.get(1..).unwrap_or_default();
            let mut ct = if cascade_family {
                fx.cascade.clone()
            } else {
                fx.plain.clone()
            };
            let changed = match variant {
                1 => ct
                    .wraps
                    .first_mut()
                    .is_some_and(|wrap| patch(wrap, patches)),
                2 => patch(&mut ct.body, patches),
                _ => patch(&mut ct.recipient_set_hash, patches),
            };
            let expected = if changed {
                None
            } else {
                Some(PAYLOAD.to_vec())
            };
            let [plain, cascade] = open_both(fx, &ct, 0);
            if cascade_family {
                assert_eq!(plain, None);
                assert_eq!(cascade, expected);
            } else {
                assert_eq!(plain, expected);
                assert_eq!(cascade, None);
            }
            // A wrap index past the end never opens.
            assert_eq!(open_both(fx, &ct, ct.wraps.len()), [None, None]);
        }
    }
});

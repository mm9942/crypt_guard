//! Every open path of `pq_cascade` must reject arbitrary bytes with an error:
//! never a panic and never a plaintext. Covers `open_random`, `open_once`,
//! `open` (counter and stream nonces), the in-place variants and
//! `open_envelope` on arbitrary `CGH3` envelopes.
#![no_main]

use crypt_guard::error::CryptError;
use crypt_guard::pq_cascade::{
    open_envelope, open_random, Cascade, CascadeNonce, Scheme, MAXIMAL_SUITE,
};
use crypt_guard::pq_hpke::{generate_recipient_key_pair, HpkeEnvelope, RecipientKeyPair};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const ROOT: [u8; 32] = [0x42; 32];
const DOMAIN: &[u8] = b"fuzz/pq_cascade";

fn auth_failed<T>(result: Result<T, CryptError>) -> bool {
    matches!(result, Err(CryptError::AuthenticationFailed))
}

fuzz_target!(|data: &[u8]| {
    // Layout: scheme selector, nonce selector, 12 bytes of nonce material,
    // one byte splitting the remainder into AAD and ciphertext.
    let Some((header, rest)) = data.split_first_chunk::<15>() else {
        return;
    };
    let [selector, nonce_kind, n0, n1, n2, n3, n4, n5, n6, n7, n8, n9, n10, n11, split] = *header;
    // Ids 1..=4 are the defined schemes; every other id must stay undefined.
    let id = selector % 6;
    let Some(scheme) = Scheme::from_id(id) else {
        assert!(!(1..=4).contains(&id));
        return;
    };
    assert_eq!(scheme.id(), id);
    let cut = usize::from(split).min(rest.len());
    let (aad, sealed) = rest.split_at(cut);

    // A forgery under a fixed key is out of reach of a fuzzer, so every open
    // must fail, and always with the single opaque error.
    assert!(auth_failed(open_random(scheme, &ROOT, DOMAIN, aad, sealed)));

    let Ok(cascade) = Cascade::new(scheme, &ROOT, DOMAIN) else {
        panic!("a non-zero root key and a non-empty domain must be accepted");
    };
    assert!(auth_failed(cascade.open_once(aad, sealed)));
    let mut buf = sealed.to_vec();
    assert!(auth_failed(cascade.open_once_in_place(aad, &mut buf)));

    let nonce = if nonce_kind & 1 == 0 {
        CascadeNonce::Counter {
            domain: n0,
            n: u64::from_be_bytes([n1, n2, n3, n4, n5, n6, n7, n8]),
        }
    } else {
        CascadeNonce::Stream {
            prefix: [n0, n1, n2, n3, n4, n5, n6],
            index: u32::from_be_bytes([n7, n8, n9, n10]),
            last: n11 & 1 == 1,
        }
    };
    let zero_prefix = matches!(nonce, CascadeNonce::Stream { prefix, .. } if prefix == [0u8; 7]);
    let opened = cascade.open(&nonce, aad, sealed);
    let mut buf = sealed.to_vec();
    let opened_in_place = cascade.open_in_place(&nonce, aad, &mut buf).map(|_| ());
    if zero_prefix {
        assert!(matches!(opened, Err(CryptError::InvalidParameters)));
        assert!(matches!(
            opened_in_place,
            Err(CryptError::InvalidParameters)
        ));
    } else {
        assert!(auth_failed(opened));
        assert!(auth_failed(opened_in_place));
    }

    // The same bytes as a serialized envelope for the two-layer HPKE variant.
    if let Ok(envelope) = HpkeEnvelope::from_bytes(rest) {
        static KEYS: OnceLock<RecipientKeyPair> = OnceLock::new();
        let keys = KEYS.get_or_init(|| {
            generate_recipient_key_pair(MAXIMAL_SUITE.kem()).expect("key generation")
        });
        assert!(auth_failed(open_envelope(
            MAXIMAL_SUITE,
            &envelope,
            keys.private_key(),
            b"fuzz/info",
            aad,
        )));
    }
});

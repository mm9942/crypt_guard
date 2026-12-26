//! `StreamDecryptor` must reject arbitrary chunks with an error (never a
//! panic, never a plaintext) and stay poisoned afterwards; a stream sealed
//! from fuzz-chosen chunks must round-trip and must fail once a byte changes.
#![no_main]

use crypt_guard::error::CryptError;
use crypt_guard::pq_stream::{StreamDecryptor, StreamEncryptor, STREAM_TAG_LEN};
use libfuzzer_sys::fuzz_target;

/// Cut `data` into at most eight chunks, each prefixed by a one-byte length.
fn chunks(mut data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while out.len() < 8 {
        let Some((&len, tail)) = data.split_first() else {
            break;
        };
        let cut = usize::from(len).min(tail.len());
        let (chunk, tail) = tail.split_at(cut);
        out.push(chunk);
        data = tail;
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((key, rest)) = data.split_first_chunk::<32>() else {
        return;
    };
    let Some((prefix, rest)) = rest.split_first_chunk::<7>() else {
        return;
    };
    let Some((&flip, rest)) = rest.split_first() else {
        return;
    };
    let aad = b"fuzz/aad";
    let parts = chunks(rest);

    // An all-zero prefix is refused by both sides.
    if *prefix == [0u8; 7] {
        assert!(matches!(
            StreamDecryptor::new(key, *prefix),
            Err(CryptError::InvalidNonce)
        ));
        assert!(StreamEncryptor::new(key, *prefix).is_err());
        return;
    }

    // 1. Arbitrary chunks: the first one fails authentication, everything
    //    after it hits the poisoned state.
    let Ok(mut decryptor) = StreamDecryptor::new(key, *prefix) else {
        panic!("a non-zero prefix must be accepted");
    };
    for (position, chunk) in parts.iter().enumerate() {
        let result = decryptor.decrypt_next(chunk, aad);
        if position == 0 {
            assert!(matches!(result, Err(CryptError::AuthenticationFailed)));
        } else {
            assert!(matches!(result, Err(CryptError::UnsupportedOperation)));
        }
    }
    assert_eq!(decryptor.chunks_opened(), 0);
    let last = decryptor.decrypt_last(rest, aad);
    if parts.is_empty() {
        assert!(matches!(last, Err(CryptError::AuthenticationFailed)));
    } else {
        assert!(matches!(last, Err(CryptError::UnsupportedOperation)));
    }

    // 2. Seal the same chunks as plaintext and open them again.
    let Some((final_part, body_parts)) = parts.split_last() else {
        return;
    };
    let Ok(mut encryptor) = StreamEncryptor::new(key, *prefix) else {
        panic!("a non-zero prefix must be accepted");
    };
    let mut sealed: Vec<Vec<u8>> = Vec::new();
    for part in body_parts {
        let Ok(chunk) = encryptor.encrypt_next(part, aad) else {
            panic!("sealing a short chunk must succeed");
        };
        assert_eq!(chunk.len(), part.len() + STREAM_TAG_LEN);
        sealed.push(chunk);
    }
    let Ok(chunk) = encryptor.encrypt_last(final_part, aad) else {
        panic!("sealing the final chunk must succeed");
    };
    sealed.push(chunk);

    let open_all = |sealed: &[Vec<u8>]| -> Result<Vec<Vec<u8>>, CryptError> {
        let mut decryptor = StreamDecryptor::new(key, *prefix)?;
        let mut out = Vec::new();
        let Some((last, body)) = sealed.split_last() else {
            return Ok(out);
        };
        for chunk in body {
            out.push(decryptor.decrypt_next(chunk, aad)?.to_vec());
        }
        out.push(decryptor.decrypt_last(last, aad)?.to_vec());
        Ok(out)
    };
    let opened = open_all(&sealed);
    let expected: Vec<Vec<u8>> = parts.iter().map(|p| p.to_vec()).collect();
    assert_eq!(opened.ok(), Some(expected));

    // 3. One flipped bit anywhere, a dropped final chunk or swapped chunks
    //    must all fail.
    let total: usize = sealed.iter().map(Vec::len).sum();
    let mut target = usize::from(flip) % total;
    let mut tampered = sealed.clone();
    for chunk in &mut tampered {
        if let Some(byte) = chunk.get_mut(target) {
            *byte ^= 1 << (flip % 8);
            break;
        }
        target -= chunk.len();
    }
    assert!(matches!(
        open_all(&tampered),
        Err(CryptError::AuthenticationFailed)
    ));
    if sealed.len() >= 2 {
        let truncated = sealed.get(..sealed.len() - 1).unwrap_or_default();
        assert!(open_all(truncated).is_err());
        let mut swapped = sealed.clone();
        swapped.swap(0, 1);
        assert!(open_all(&swapped).is_err());
    }
});

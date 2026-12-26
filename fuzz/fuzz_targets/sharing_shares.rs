//! `Share::from_bytes` must never panic and must round-trip every share it
//! accepts; `combine` must reject or reconstruct arbitrary share sets without
//! panicking, and share commitments must be self-consistent.
#![no_main]

use crypt_guard::sharing::{combine, commitment, verify_commitment, Share, MAX_SECRET_LEN};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The whole input as one encoded share.
    if let Ok(share) = Share::from_bytes(data) {
        assert_eq!(share.to_bytes().as_slice(), data);
        assert_ne!(share.index(), 0);
        assert!(!share.value().is_empty() && share.value().len() <= MAX_SECRET_LEN);
        let tag = commitment(&share, b"fuzz");
        assert!(verify_commitment(&share, b"fuzz", &tag));
        assert!(!verify_commitment(&share, b"other", &tag));
    }

    // The input as a list of encoded shares: the first byte picks the encoded
    // share length (1..=64 bytes), the rest is cut into shares of that length.
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let encoded_len = usize::from(selector % 64) + 1;
    let shares: Vec<Share> = rest
        .chunks(encoded_len)
        .filter_map(|chunk| Share::from_bytes(chunk).ok())
        .collect();
    if let Ok(secret) = combine(&shares) {
        // Accepted sets have 2..=255 shares with distinct indices and one length.
        assert!((2..=255).contains(&shares.len()));
        let len = shares.first().map(|s| s.value().len());
        assert_eq!(Some(secret.len()), len);
        assert!(shares.iter().all(|s| Some(s.value().len()) == len));
        let mut seen = [false; 256];
        for share in &shares {
            let slot = &mut seen[usize::from(share.index())];
            assert!(!*slot);
            *slot = true;
        }
        // Interpolation does not depend on the order of the shares.
        let mut reversed = shares.clone();
        reversed.reverse();
        assert_eq!(combine(&reversed).ok().as_deref(), Some(&*secret));
    }
});

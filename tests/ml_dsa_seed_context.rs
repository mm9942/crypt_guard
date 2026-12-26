//! Seed-derived ML-DSA keys, FIPS 204 context signing and key fingerprints (3.2.0).
//!
//! # Responsibility scope
//! Integration tests for the additive 3.2.0 API on `MlDsa{44,65,87}Impl` and
//! `RecipientPublicKey::fingerprint`:
//! - Known-answer tests against the LAMPS / RFC 9881 example keys (seed `00..1f`).
//! - Independent fingerprint KATs computed with Python `hashlib.sha3_256`.
//! - Hedged vs. deterministic signing, context binding and length limits.
//!
//! # Examples
//! ```text
//! cargo test -p crypt_guard --test ml_dsa_seed_context
//! ```

// The whole file needs ML-DSA; the `legacy-pqclean` lane builds without it.
#![cfg(feature = "ml-dsa-backend")]

use crypt_guard::error::CryptError;
use crypt_guard::pq_hpke::{
    derive_recipient_key_pair, Kem, RecipientPrivateKey, RecipientPublicKey, DEFAULT_SUITE,
};
use crypt_guard::sign::ml_dsa::{
    MlDsa44Impl, MlDsa65Impl, MlDsa87Impl, MlDsaSignature, MlDsaSigningKey, ML_DSA_SEED_LEN,
};
use crypt_guard::sign::SignAlgorithm;
use sha3::{Digest, Sha3_256};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const VECTORS: &str = include_str!("../crates/core/tests/vectors/ml-dsa-lamps-example-keys.json");

/// Fingerprints of the LAMPS example keys, computed independently in Python:
/// `sha3_256(b"crypt_guard/v3/fingerprint/ml-dsa" + b"\0" + id_be16 + len_be32 + pk)`.
const FP_44: &str = "2950eb4f6a741f228cf54daab5adbdf5362dc5a0abd78817ce856c2d06f653be";
const FP_65: &str = "f84c7bf60586286f94089fcf7bb5e24e43f36adf614f8df7e51c5f8204d792e7";
const FP_87: &str = "6a272a2da6395d538441c1ded8da8ad0687c9457ad23119f18919b7981f8d379";

const HPKE_PQ_VECTORS: &str =
    include_str!("../crates/core/tests/vectors/hpke-pq-draft-05-test-vectors.json");

/// Known answers for `RecipientPublicKey::fingerprint`, one per PQ HPKE KEM.
///
/// Input: the recipient public key `pkRm` of the first vector with that
/// `kem_id` in the pinned `hpke-pq-draft-05-test-vectors.json` (the file is
/// listed in `SHA256SUMS`). Expected value: computed outside this crate with
/// CPython's `hashlib`, never by the code under test:
///
/// ```text
/// import hashlib, json, struct
/// for v in json.load(open("hpke-pq-draft-05-test-vectors.json")):
///     pk = bytes.fromhex(v["pkRm"])
///     print(hex(v["kem_id"]), hashlib.sha3_256(
///         b"crypt_guard/v3/fingerprint/pq-hpke" + b"\0"
///         + struct.pack(">HI", v["kem_id"], len(pk)) + pk).hexdigest())
/// ```
///
/// Columns: KEM, public key length, whether the vector's `skRm` is the seed
/// form that `RecipientPrivateKey::public_key` can expand (hybrids only),
/// fingerprint.
const PQ_HPKE_FINGERPRINTS: [(Kem, usize, bool, &str); 6] = [
    (
        Kem::MlKem512,
        800,
        false,
        "d277d0644acf02b45980b6c568ea934e56bf613a581ddbb04533182d4dfeb345",
    ),
    (
        Kem::MlKem768,
        1184,
        false,
        "fcfa736ca0e5d7b626e9d54762be471e9292179f62b83f5c092295af77d24164",
    ),
    (
        Kem::MlKem1024,
        1568,
        false,
        "ef8d27fdade1e1fdc6bce21adff9ca7c961308de8c6bc2dec763c42a56054986",
    ),
    (
        Kem::MlKem768P256,
        1249,
        true,
        "3e359e4e5b07bc71bc87d525a49c3a24fb48e3e01827cd932be52478943e01db",
    ),
    (
        Kem::MlKem768X25519,
        1216,
        true,
        "6d60bbf04878bac0b97eddf21b30b714614856fb5d2d769065f72a82315634b3",
    ),
    (
        Kem::MlKem1024P384,
        1665,
        true,
        "484d614b3213d510dfd1fc1ecb8dabaa81f782d02abb5c7bc9c609b62581ff2e",
    ),
];

struct Lamps {
    seed: Vec<u8>,
    pk44: Vec<u8>,
    pk65: Vec<u8>,
    pk87: Vec<u8>,
}

fn lamps() -> Result<Lamps, Box<dyn std::error::Error>> {
    let v: serde_json::Value = serde_json::from_str(VECTORS)?;
    let field = |path: &[&str]| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut node = &v;
        for key in path {
            node = node.get(key).ok_or("missing vector field")?;
        }
        let text = node.as_str().ok_or("vector field is not a string")?;
        Ok(hex::decode(text)?)
    };
    Ok(Lamps {
        seed: field(&["seed"])?,
        pk44: field(&["public_keys", "ML-DSA-44"])?,
        pk65: field(&["public_keys", "ML-DSA-65"])?,
        pk87: field(&["public_keys", "ML-DSA-87"])?,
    })
}

#[test]
fn lamps_seed_derives_the_published_public_keys() -> TestResult {
    let l = lamps()?;
    assert_eq!(l.seed.len(), ML_DSA_SEED_LEN);

    let (_, vk44) = MlDsa44Impl::keypair_from_seed(&l.seed)?;
    let (_, vk65) = MlDsa65Impl::keypair_from_seed(&l.seed)?;
    let (_, vk87) = MlDsa87Impl::keypair_from_seed(&l.seed)?;

    assert_eq!(vk44.as_bytes(), l.pk44.as_slice());
    assert_eq!(vk65.as_bytes(), l.pk65.as_slice());
    assert_eq!(vk87.as_bytes(), l.pk87.as_slice());
    assert_eq!(vk44.as_bytes().len(), MlDsa44Impl::VERIFYING_KEY_LEN);
    assert_eq!(vk65.as_bytes().len(), MlDsa65Impl::VERIFYING_KEY_LEN);
    assert_eq!(vk87.as_bytes().len(), MlDsa87Impl::VERIFYING_KEY_LEN);
    Ok(())
}

#[test]
fn fingerprints_match_independent_python_kats() -> TestResult {
    let l = lamps()?;
    let (_, vk44) = MlDsa44Impl::keypair_from_seed(&l.seed)?;
    let (_, vk65) = MlDsa65Impl::keypair_from_seed(&l.seed)?;
    let (_, vk87) = MlDsa87Impl::keypair_from_seed(&l.seed)?;

    assert_eq!(hex::encode(MlDsa44Impl::fingerprint(&vk44)?), FP_44);
    assert_eq!(hex::encode(MlDsa65Impl::fingerprint(&vk65)?), FP_65);
    assert_eq!(hex::encode(MlDsa87Impl::fingerprint(&vk87)?), FP_87);
    Ok(())
}

#[test]
fn fingerprint_rejects_a_key_of_another_parameter_set() -> TestResult {
    let l = lamps()?;
    let (_, vk44) = MlDsa44Impl::keypair_from_seed(&l.seed)?;
    assert!(matches!(
        MlDsa87Impl::fingerprint(&vk44),
        Err(CryptError::InvalidDataLength)
    ));
    Ok(())
}

#[test]
fn keypair_from_seed_is_deterministic_and_length_checked() -> TestResult {
    let seed = [0x42u8; ML_DSA_SEED_LEN];
    let (sk_a, vk_a) = MlDsa87Impl::keypair_from_seed(&seed)?;
    let (sk_b, vk_b) = MlDsa87Impl::keypair_from_seed(&seed)?;
    assert_eq!(sk_a.as_bytes(), sk_b.as_bytes());
    assert_eq!(vk_a.as_bytes(), vk_b.as_bytes());
    assert_eq!(sk_a.as_bytes(), seed.as_slice());

    for bad in [&seed[..31], &[0u8; 33][..], &[][..]] {
        assert!(matches!(
            MlDsa87Impl::keypair_from_seed(bad),
            Err(CryptError::InvalidDataLength)
        ));
    }
    Ok(())
}

#[test]
fn verifying_key_from_seed_recovers_the_public_half() -> TestResult {
    let (sk, vk) = MlDsa65Impl::try_keypair()?;
    let recovered = MlDsa65Impl::verifying_key_from_seed(&sk)?;
    assert_eq!(recovered.as_bytes(), vk.as_bytes());

    let broken = MlDsaSigningKey::from_bytes(vec![1, 2, 3]);
    assert!(matches!(
        MlDsa65Impl::verifying_key_from_seed(&broken),
        Err(CryptError::InvalidDataLength)
    ));
    Ok(())
}

#[test]
fn generate_seed_yields_distinct_seeds() -> TestResult {
    let a = MlDsa87Impl::generate_seed()?;
    let b = MlDsa87Impl::generate_seed()?;
    assert_ne!(a.as_slice(), b.as_slice());
    Ok(())
}

#[test]
fn context_signatures_round_trip_and_bind_the_context() -> TestResult {
    let (sk, vk) = MlDsa87Impl::try_keypair()?;
    let msg = b"comnet:msg:v1 transcript";
    let sig = MlDsa87Impl::sign_with_context(&sk, msg, b"comnet:msg:v1")?;
    assert_eq!(sig.as_ref().len(), MlDsa87Impl::SIGNATURE_LEN);

    MlDsa87Impl::verify_with_context(&vk, msg, b"comnet:msg:v1", &sig)?;
    assert!(MlDsa87Impl::verify_with_context(&vk, msg, b"comnet:batch:v1", &sig).is_err());
    assert!(MlDsa87Impl::verify_with_context(&vk, msg, b"", &sig).is_err());
    assert!(MlDsa87Impl::verify_with_context(&vk, b"other", b"comnet:msg:v1", &sig).is_err());
    // The plain trait API signs with the empty context; it must not accept a
    // context-bound signature.
    assert!(MlDsa87Impl::verify(&vk, msg, &sig).is_err());
    Ok(())
}

#[test]
fn empty_context_interoperates_with_the_trait_api() -> TestResult {
    let (sk, vk) = MlDsa44Impl::try_keypair()?;
    let msg = b"interop";
    let trait_sig = MlDsa44Impl::sign(&sk, msg)?;
    MlDsa44Impl::verify_with_context(&vk, msg, b"", &trait_sig)?;

    let ctx_sig = MlDsa44Impl::sign_with_context(&sk, msg, b"")?;
    MlDsa44Impl::verify(&vk, msg, &ctx_sig)?;
    Ok(())
}

#[test]
fn hedged_signing_is_randomized_and_deterministic_signing_is_stable() -> TestResult {
    let (sk, vk) = MlDsa65Impl::keypair_from_seed(&[7u8; ML_DSA_SEED_LEN])?;
    let msg = b"same message";
    let ctx = b"ctx";

    let h1 = MlDsa65Impl::sign_with_context(&sk, msg, ctx)?;
    let h2 = MlDsa65Impl::sign_with_context(&sk, msg, ctx)?;
    assert_ne!(h1.as_ref(), h2.as_ref(), "hedged signatures must differ");
    MlDsa65Impl::verify_with_context(&vk, msg, ctx, &h1)?;
    MlDsa65Impl::verify_with_context(&vk, msg, ctx, &h2)?;

    let d1 = MlDsa65Impl::sign_with_context_deterministic(&sk, msg, ctx)?;
    let d2 = MlDsa65Impl::sign_with_context_deterministic(&sk, msg, ctx)?;
    assert_eq!(d1.as_ref(), d2.as_ref());
    MlDsa65Impl::verify_with_context(&vk, msg, ctx, &d1)?;
    Ok(())
}

#[test]
fn oversized_contexts_are_rejected() -> TestResult {
    let (sk, vk) = MlDsa87Impl::try_keypair()?;
    let long = [0u8; 256];
    let ok = [0u8; 255];

    assert!(matches!(
        MlDsa87Impl::sign_with_context(&sk, b"m", &long),
        Err(CryptError::InvalidParameters)
    ));
    assert!(matches!(
        MlDsa87Impl::sign_with_context_deterministic(&sk, b"m", &long),
        Err(CryptError::InvalidParameters)
    ));
    let sig = MlDsa87Impl::sign_with_context(&sk, b"m", &ok)?;
    MlDsa87Impl::verify_with_context(&vk, b"m", &ok, &sig)?;
    assert!(matches!(
        MlDsa87Impl::verify_with_context(&vk, b"m", &long, &sig),
        Err(CryptError::SignatureVerificationFailed)
    ));
    Ok(())
}

#[test]
fn malformed_signatures_are_rejected_without_panicking() -> TestResult {
    let (_, vk) = MlDsa87Impl::try_keypair()?;
    for bytes in [vec![], vec![0u8; 10], vec![0u8; MlDsa87Impl::SIGNATURE_LEN]] {
        let sig = MlDsaSignature::from_bytes(bytes);
        assert!(MlDsa87Impl::verify_with_context(&vk, b"m", b"c", &sig).is_err());
    }
    Ok(())
}

#[test]
fn recipient_public_key_fingerprint_binds_kem_and_bytes() -> TestResult {
    let seed = [9u8; 32];
    let keys = derive_recipient_key_pair(DEFAULT_SUITE.kem(), &seed)?;
    let pk = keys.public_key();

    // Recompute the documented construction independently.
    let bytes = pk.as_bytes();
    let mut h = Sha3_256::new();
    h.update(b"crypt_guard/v3/fingerprint/pq-hpke");
    h.update([0u8]);
    h.update(DEFAULT_SUITE.kem().id().to_be_bytes());
    h.update(u32::try_from(bytes.len())?.to_be_bytes());
    h.update(bytes);
    let expected: [u8; 32] = h.finalize().into();
    assert_eq!(pk.fingerprint(), expected);

    // Stable across re-derivation, distinct across KEMs and seeds.
    let again = derive_recipient_key_pair(DEFAULT_SUITE.kem(), &seed)?;
    assert_eq!(again.public_key().fingerprint(), pk.fingerprint());
    let other_kem = derive_recipient_key_pair(Kem::MlKem768X25519, &seed)?;
    assert_ne!(other_kem.public_key().fingerprint(), pk.fingerprint());
    let other_seed = derive_recipient_key_pair(DEFAULT_SUITE.kem(), &[10u8; 32])?;
    assert_ne!(other_seed.public_key().fingerprint(), pk.fingerprint());
    Ok(())
}

#[test]
fn recipient_public_key_fingerprint_matches_independent_python_kats() -> TestResult {
    let vectors: serde_json::Value = serde_json::from_str(HPKE_PQ_VECTORS)?;
    let vectors = vectors.as_array().ok_or("vector file is not an array")?;
    assert_eq!(DEFAULT_SUITE.kem(), Kem::MlKem1024P384);

    for (kem, pk_len, seed_expands, expected) in PQ_HPKE_FINGERPRINTS {
        let vector = vectors
            .iter()
            .find(|v| v.get("kem_id").and_then(serde_json::Value::as_u64) == Some(kem.id().into()))
            .ok_or("no vector for this KEM")?;
        let field = |name: &str| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let text = vector
                .get(name)
                .and_then(serde_json::Value::as_str)
                .ok_or("missing vector field")?;
            Ok(hex::decode(text)?)
        };

        // The published public key bytes, parsed.
        let pk_bytes = field("pkRm")?;
        assert_eq!(pk_bytes.len(), pk_len);
        let pk = RecipientPublicKey::from_bytes(kem, &pk_bytes)?;
        assert_eq!(hex::encode(pk.fingerprint()), expected, "{kem:?}");

        // The same key expanded from the vector's seed (hybrid KEMs).
        if seed_expands {
            let sk = RecipientPrivateKey::from_seed_bytes(kem, &field("skRm")?)?;
            let derived = sk.public_key()?;
            assert_eq!(derived.as_bytes(), pk_bytes.as_slice());
            assert_eq!(hex::encode(derived.fingerprint()), expected, "{kem:?}");
        }
    }
    Ok(())
}

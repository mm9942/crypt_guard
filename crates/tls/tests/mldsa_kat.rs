//! ML-DSA-65 known answers and a cross-check against a second
//! implementation.
//!
//! `SeedSigner` and `PinnedPeers` use aws-lc-rs. Whether a key derived from
//! a seed, and a signature over a transcript, are what another FIPS 204
//! implementation produces and accepts was so far a matter of
//! documentation. These tests check it against the pure-Rust `ml-dsa` crate
//! (a development dependency only; the library does not use it):
//!
//! * the public key derived from a seed is the same in both, and for three
//!   fixed seeds it has a fixed SHA-256 (the digests below were computed
//!   with the `ml-dsa` crate, not with aws-lc-rs);
//! * a signature made by `SeedSigner` verifies in the other implementation
//!   under the **empty** context string and under no other;
//! * a signature made by the other implementation (empty context) is
//!   accepted by `PinnedPeers`, one made under another context is refused.
//!
//! This shows agreement of two implementations for these inputs. It is not
//! a test against a running deployment and not a statement about the
//! security of either implementation.

#[macro_use]
mod common;

use common::{TestError, TestResult};
use crypt_guard_tls::proof::{ClientProof, ServerProof, ServerSignRequest};
use crypt_guard_tls::{
    Error, PeerId, PinnedPeers, Profile, ProofSigner, ReplayCache, SeedSigner,
    ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
};
use ml_dsa::{ExpandedSigningKey, KeyExport, Keypair, MlDsa65, Seed, Signature, SigningKey};

type OtherVerifyingKey = ml_dsa::VerifyingKey<MlDsa65>;

const NOW_MS: u64 = 1_700_000_000_000;

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    to_hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes).as_ref())
}

fn counting_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    for (value, byte) in (0u8..).zip(seed.iter_mut()) {
        *byte = value;
    }
    seed
}

fn other_seed(seed: &[u8; 32]) -> Result<Seed, TestError> {
    Seed::try_from(seed.as_slice()).map_err(|_| TestError::from("seed length"))
}

/// The verifying key the other implementation derives from `seed`.
fn other_verifying_key(seed: &[u8; 32]) -> Result<OtherVerifyingKey, TestError> {
    let signing_key = SigningKey::<MlDsa65>::from_seed(&other_seed(seed)?);
    Ok(Keypair::verifying_key(&signing_key))
}

/// The raw public key the other implementation derives from `seed`.
fn other_public_key(seed: &[u8; 32]) -> Result<Vec<u8>, TestError> {
    Ok(KeyExport::to_bytes(&other_verifying_key(seed)?)
        .as_slice()
        .to_vec())
}

/// A signature of the other implementation (deterministic variant) over
/// `message` under `context`.
fn other_signature(seed: &[u8; 32], message: &[u8], context: &[u8]) -> Result<Vec<u8>, TestError> {
    let key = ExpandedSigningKey::<MlDsa65>::from_seed(&other_seed(seed)?);
    let signature = key
        .sign_deterministic(message, context)
        .map_err(|_| TestError::from("the other implementation failed to sign"))?;
    Ok(signature.encode().as_slice().to_vec())
}

fn other_verifies(
    key: &OtherVerifyingKey,
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<bool, TestError> {
    let signature = Signature::<MlDsa65>::try_from(signature)
        .map_err(|_| TestError::from("the other implementation cannot parse the signature"))?;
    Ok(key.verify_with_context(message, context, &signature))
}

#[test]
fn fixed_seeds_give_the_fixed_public_keys() -> TestResult {
    // SHA-256 of the 1952-byte public key, computed with the `ml-dsa` crate.
    let known = [
        (
            counting_seed(),
            "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9",
        ),
        (
            [0x00; 32],
            "085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911",
        ),
        (
            [0xff; 32],
            "accc50ec0bce614855e62e04741f54367add7a6ec074db7369f7484e6067e224",
        ),
    ];
    for (seed, expected) in known {
        let ours = SeedSigner::from_seed(&seed)?.public_key();
        ensure!(
            ours.len() == ML_DSA_65_PUBLIC_KEY_LEN,
            "public key of {} bytes",
            ours.len()
        );
        ensure!(
            sha256_hex(&ours) == expected,
            "seed {:02x}..: SeedSigner derives a public key with digest {}, expected {expected}",
            seed[0],
            sha256_hex(&ours)
        );
        ensure!(
            sha256_hex(&other_public_key(&seed)?) == expected,
            "seed {:02x}..: the other implementation no longer gives the recorded digest",
            seed[0]
        );
    }
    Ok(())
}

#[test]
fn seed_derivation_agrees_with_a_second_implementation() -> TestResult {
    // Includes [1; 32] and [2; 32], the seeds every other test here uses.
    for fill in [1u8, 2, 3, 7, 0x5a, 0x80, 0xa5, 0xfe] {
        let seed = [fill; 32];
        let ours = SeedSigner::from_seed(&seed)?.public_key();
        ensure!(
            ours == other_public_key(&seed)?,
            "seed {fill:#04x} x 32: the two implementations derive different public keys"
        );
    }
    Ok(())
}

struct Scene {
    profile: Profile,
    client: PeerId,
    server: PeerId,
    client_seed: [u8; 32],
    server_seed: [u8; 32],
}

impl Scene {
    fn new() -> Result<Self, TestError> {
        Ok(Self {
            profile: common::test_profile()?,
            client: PeerId::new("kat-client")?,
            server: PeerId::new("kat-server")?,
            client_seed: [0x31; 32],
            server_seed: [0x32; 32],
        })
    }

    /// A client waiting for the ServerHello and the server's request for
    /// its signature over the transcript of that same exchange.
    fn until_server_signs(&self) -> Result<(ClientProof, ServerSignRequest), TestError> {
        let binding = [7u8; 32];
        let (client_proof, hello) = ClientProof::start(
            &self.profile,
            &self.client,
            &self.server,
            binding,
            [3u8; 32],
            NOW_MS,
        )?;
        let known_clients = PinnedPeers::new();
        known_clients.pin(
            self.client.clone(),
            &SeedSigner::from_seed(&self.client_seed)?.public_key(),
        )?;
        let request = ServerProof::on_client_hello(
            &self.profile,
            &self.server,
            binding,
            &hello,
            [4u8; 32],
            NOW_MS,
            &known_clients,
            &ReplayCache::for_profile(&self.profile),
            None,
        )?;
        Ok((client_proof, request))
    }
}

#[test]
fn a_seed_signer_signature_verifies_in_a_second_implementation() -> TestResult {
    let scene = Scene::new()?;
    let (_, request) = scene.until_server_signs()?;
    let message = request.transcript().as_bytes();
    let signature = SeedSigner::from_seed(&scene.server_seed)?.sign(request.transcript())?;
    ensure!(
        signature.len() == ML_DSA_65_SIGNATURE_LEN,
        "signature of {} bytes",
        signature.len()
    );
    let key = other_verifying_key(&scene.server_seed)?;
    ensure!(
        other_verifies(&key, message, b"", &signature)?,
        "the other implementation refuses a SeedSigner signature under the empty context"
    );
    // The context really is the empty one, and the checks are not vacuous.
    ensure!(
        !other_verifies(&key, message, b"crypt_guard", &signature)?,
        "the signature also verifies under a non-empty context"
    );
    let mut altered = message.to_vec();
    if let Some(last) = altered.last_mut() {
        *last ^= 1;
    }
    ensure!(
        !other_verifies(&key, &altered, b"", &signature)?,
        "the signature verifies over other bytes"
    );
    ensure!(
        !other_verifies(
            &other_verifying_key(&scene.client_seed)?,
            message,
            b"",
            &signature
        )?,
        "the signature verifies under another key"
    );
    Ok(())
}

#[test]
fn a_signature_of_a_second_implementation_is_accepted_by_pinned_peers() -> TestResult {
    let scene = Scene::new()?;
    // The client pins the public key as the other implementation derives it.
    let known_servers = PinnedPeers::new();
    known_servers.pin(scene.server.clone(), &other_public_key(&scene.server_seed)?)?;

    // Empty context: accepted, the proof goes on.
    let (client_proof, request) = scene.until_server_signs()?;
    let signature = other_signature(&scene.server_seed, request.transcript().as_bytes(), b"")?;
    ensure!(
        signature.len() == ML_DSA_65_SIGNATURE_LEN,
        "signature of {} bytes",
        signature.len()
    );
    let (_, server_hello) = request.finish(signature)?;
    client_proof
        .on_server_hello(&server_hello, &known_servers, NOW_MS)
        .map_err(|error| {
            TestError(format!(
                "a valid signature of the other implementation was refused: {error}"
            ))
        })?;

    // Another context, and another key: refused.
    for (seed, context) in [
        (scene.server_seed, b"crypt_guard".as_slice()),
        (scene.client_seed, b"".as_slice()),
    ] {
        let (client_proof, request) = scene.until_server_signs()?;
        let signature = other_signature(&seed, request.transcript().as_bytes(), context)?;
        let (_, server_hello) = request.finish(signature)?;
        let outcome = client_proof.on_server_hello(&server_hello, &known_servers, NOW_MS);
        ensure!(
            matches!(outcome, Err(Error::PeerRejected)),
            "a signature under context {context:?} or another key was not refused: {:?}",
            outcome.map(|_| "accepted")
        );
    }
    Ok(())
}

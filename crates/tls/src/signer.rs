//! Signing and verification of the proof: traits and the ready-made
//! ML-DSA-65 implementations.

use std::collections::HashMap;
use std::fmt;
use std::sync::{PoisonError, RwLock};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use zeroize::Zeroizing;

use crate::error::{Error, Result, SignError, VerifyError};
use crate::peer::PeerId;
use crate::profile::{ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN, ML_DSA_SEED_LEN};
use crate::proof::Transcript;

/// Signs the local side of the proof.
///
/// The expected signature is pure ML-DSA-65 (FIPS 204) with the **empty**
/// context string over [`Transcript::as_bytes`], 3309 bytes long. A
/// deployment may also wrap the transcript before signing (both sides then
/// need a matching [`PeerVerifier`]).
///
/// # Key-usage rule
///
/// The empty ML-DSA context is the one a general "sign this message"
/// function uses. A key that proves transport identity must therefore
/// **never** sign caller-chosen bytes under the empty context, or an
/// attacker could have a ready-made transcript signed. An implementation
/// that forwards to a key service must make that service check that the
/// input starts with the configured transcript domain
/// ([`Transcript::domain`]).
pub trait ProofSigner: Send + Sync {
    /// Signs the transcript.
    ///
    /// # Errors
    /// [`SignError`] if no signature can be produced.
    fn sign(&self, transcript: &Transcript) -> core::result::Result<Vec<u8>, SignError>;
}

/// Decides whether a peer's signature over a transcript is acceptable.
pub trait PeerVerifier: Send + Sync {
    /// Verifies `signature` over `transcript` for `peer`.
    ///
    /// # Errors
    /// [`VerifyError`] if the peer is unknown or the signature is invalid.
    /// The two cases must not be distinguished.
    fn verify(
        &self,
        peer: &PeerId,
        transcript: &Transcript,
        signature: &[u8],
    ) -> core::result::Result<(), VerifyError>;

    /// Whether `peer` could verify at all. The server asks this before it
    /// spends a signature on an unauthenticated client. The default says
    /// yes to everyone, which is correct but makes the server sign for
    /// every name; implement it when the set of peers is known.
    fn is_known(&self, peer: &PeerId) -> bool {
        let _ = peer;
        true
    }
}

/// Adapter that turns a closure into a [`ProofSigner`].
///
/// For keys that live elsewhere (a key service, a hardware token, the
/// device identity of another crate):
///
/// ```
/// use crypt_guard_tls::{SignError, SignerFn, Transcript};
///
/// let signer = SignerFn::new(|transcript: &Transcript| {
///     // Send `transcript.as_bytes()` to the key holder. It must check
///     // that the bytes start with the transcript domain it serves.
///     let _ = transcript.domain();
///     Err(SignError::new("key service not reachable"))
/// });
/// # let _ = signer;
/// ```
pub struct SignerFn<F>(F);

impl<F> SignerFn<F>
where
    F: Fn(&Transcript) -> core::result::Result<Vec<u8>, SignError> + Send + Sync,
{
    /// Wraps the closure.
    pub fn new(sign: F) -> Self {
        Self(sign)
    }
}

impl<F> ProofSigner for SignerFn<F>
where
    F: Fn(&Transcript) -> core::result::Result<Vec<u8>, SignError> + Send + Sync,
{
    fn sign(&self, transcript: &Transcript) -> core::result::Result<Vec<u8>, SignError> {
        (self.0)(transcript)
    }
}

impl<F> fmt::Debug for SignerFn<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignerFn").finish_non_exhaustive()
    }
}

/// ML-DSA-65 signer built from a 32-byte seed (FIPS 204 key generation
/// seed), using aws-lc-rs.
///
/// It signs only [`Transcript`] values, which only this crate can build, so
/// it cannot be used to sign caller-chosen bytes (see the key-usage rule on
/// [`ProofSigner`]). Do not use the same seed with a general-purpose
/// empty-context signing function elsewhere.
///
/// The type is not `Clone` and its `Debug` output contains no key material.
/// It keeps no copy of the seed; the expanded private key lives inside
/// aws-lc and is released by it when the signer is dropped. Storing the
/// seed safely is the caller's job.
pub struct SeedSigner {
    key: PqdsaKeyPair,
}

impl SeedSigner {
    /// Builds the signer from a seed. The same seed always gives the same
    /// key pair.
    ///
    /// # Errors
    /// [`Error::InvalidKey`] if the key cannot be derived.
    pub fn from_seed(seed: &[u8; ML_DSA_SEED_LEN]) -> Result<Self> {
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
            .map_err(|_| Error::InvalidKey("ml-dsa-65 key derivation failed"))?;
        Ok(Self { key })
    }

    /// Draws a fresh random seed from the system random number generator.
    /// Store it where secrets belong; it is wiped when dropped.
    ///
    /// # Errors
    /// [`Error::Random`] if the generator fails.
    pub fn generate_seed() -> Result<Zeroizing<[u8; ML_DSA_SEED_LEN]>> {
        let mut seed = Zeroizing::new([0u8; ML_DSA_SEED_LEN]);
        SystemRandom::new()
            .fill(seed.as_mut())
            .map_err(|_| Error::Random)?;
        Ok(seed)
    }

    /// The raw ML-DSA-65 public key (1952 bytes): what the peer pins.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.key.public_key().as_ref().to_vec()
    }
}

impl ProofSigner for SeedSigner {
    fn sign(&self, transcript: &Transcript) -> core::result::Result<Vec<u8>, SignError> {
        let mut signature = vec![0u8; ML_DSA_65_SIGNATURE_LEN];
        let written = self
            .key
            .sign(transcript.as_bytes(), &mut signature)
            .map_err(|_| SignError::new("ml-dsa-65 signing failed"))?;
        signature.truncate(written);
        Ok(signature)
    }
}

impl fmt::Debug for SeedSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SeedSigner { key: [redacted] }")
    }
}

/// Explicit pins: peer identifier to raw ML-DSA-65 public key.
///
/// There is no certificate authority and no trust on first use: a peer is
/// accepted only if its identifier was pinned to its key by an explicit
/// call. First contact therefore needs an authentic channel (pairing code,
/// QR code, comparing fingerprints).
///
/// Rules: a key must be exactly 1952 bytes and not all zero; an identifier
/// that is already pinned is never replaced silently; the same key cannot be
/// pinned under two identifiers (keys are not part of the signed
/// transcript, so that would allow one identity to pass as the other).
///
/// Pins can be changed through a shared reference, so an
/// `Arc<PinnedPeers>` handed to an [`Endpoint`](crate::Endpoint) can still
/// be updated. Removing a pin does not close channels that already exist.
#[derive(Default)]
pub struct PinnedPeers {
    pins: RwLock<HashMap<PeerId, Box<[u8]>>>,
}

impl PinnedPeers {
    /// An empty pin set: nobody is accepted.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pins `public_key` (raw ML-DSA-65, 1952 bytes) for `peer`.
    ///
    /// # Errors
    /// [`Error::InvalidKey`] if the key has the wrong length or is all
    /// zero, if `peer` is already pinned (even to the same key), or if the
    /// key is already pinned under another identifier.
    pub fn pin(&self, peer: PeerId, public_key: &[u8]) -> Result<()> {
        if public_key.len() != ML_DSA_65_PUBLIC_KEY_LEN {
            return Err(Error::InvalidKey("public key must be 1952 bytes"));
        }
        if public_key.iter().all(|byte| *byte == 0) {
            return Err(Error::InvalidKey("public key is all zero"));
        }
        let mut pins = self.pins.write().unwrap_or_else(PoisonError::into_inner);
        if pins.contains_key(&peer) {
            return Err(Error::InvalidKey("peer is already pinned"));
        }
        if pins.values().any(|pinned| &**pinned == public_key) {
            return Err(Error::InvalidKey(
                "key is already pinned under another identifier",
            ));
        }
        pins.insert(peer, public_key.into());
        Ok(())
    }

    /// Removes the pin of `peer`. Returns whether there was one.
    pub fn unpin(&self, peer: &PeerId) -> bool {
        self.pins
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(peer)
            .is_some()
    }

    /// The key pinned for `peer`, if any.
    #[must_use]
    pub fn pinned_key(&self, peer: &PeerId) -> Option<Vec<u8>> {
        self.pins
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(peer)
            .map(|key| key.to_vec())
    }

    /// Number of pinned peers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pins
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Whether nobody is pinned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl PeerVerifier for PinnedPeers {
    fn verify(
        &self,
        peer: &PeerId,
        transcript: &Transcript,
        signature: &[u8],
    ) -> core::result::Result<(), VerifyError> {
        // The wire accepts any length up to the signature cap; a valid
        // ML-DSA-65 signature is exactly 3309 bytes.
        if signature.len() != ML_DSA_65_SIGNATURE_LEN {
            return Err(VerifyError::rejected());
        }
        let key = self.pinned_key(peer).ok_or(VerifyError::rejected())?;
        UnparsedPublicKey::new(&ML_DSA_65, key)
            .verify(transcript.as_bytes(), signature)
            .map_err(|_| VerifyError::rejected())
    }

    fn is_known(&self, peer: &PeerId) -> bool {
        self.pins
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(peer)
    }
}

impl fmt::Debug for PinnedPeers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedPeers")
            .field("peers", &self.len())
            .finish()
    }
}

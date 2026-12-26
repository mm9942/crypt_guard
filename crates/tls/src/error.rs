//! The one error type of this crate.
//!
//! No rustls, aws-lc-rs or tokio-rustls type appears here: a failure inside
//! the TLS stack is carried as text in [`TlsError`], so a major update of
//! those crates is not a breaking change of this one.

use std::fmt;

/// Result alias used throughout the crate.
pub type Result<T> = core::result::Result<T, Error>;

/// A failure reported by the TLS stack, as text only.
///
/// The underlying library error is deliberately not reachable (no `source`,
/// no downcast), so no foreign type leaks into this crate's public API.
#[derive(Clone, PartialEq, Eq)]
pub struct TlsError {
    message: String,
}

impl TlsError {
    pub(crate) fn new(message: impl fmt::Display) -> Self {
        Self {
            message: message.to_string(),
        }
    }

    /// Human-readable description from the TLS stack. Not stable; do not
    /// match on it.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl fmt::Debug for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Lets a `TlsError` travel inside a `std::io::Error` (the errors of
/// [`Channel`](crate::Channel) reads and writes); it has no `source`.
impl std::error::Error for TlsError {}

/// Failure of a [`ProofSigner`](crate::ProofSigner).
#[derive(Clone, PartialEq, Eq)]
pub struct SignError {
    reason: String,
}

impl SignError {
    /// A signing failure with a short, non-secret reason.
    #[must_use]
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }

    /// The reason given by the signer.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "signing failed: {}", self.reason)
    }
}

impl fmt::Debug for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for SignError {}

/// Refusal of a [`PeerVerifier`](crate::PeerVerifier).
///
/// Deliberately carries no detail: an unknown peer and a bad signature are
/// the same failure.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct VerifyError;

impl VerifyError {
    /// The peer is not accepted.
    #[must_use]
    pub const fn rejected() -> Self {
        Self
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("peer not accepted")
    }
}

impl fmt::Debug for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for VerifyError {}

/// Everything that can go wrong in this crate.
///
/// Nothing of this is ever sent to the peer: on any failure the connection
/// is closed and the reason stays local.
#[non_exhaustive]
pub enum Error {
    /// A [`Profile`](crate::Profile) value violates a rule of the library.
    InvalidProfile(&'static str),
    /// A peer identifier violates the identifier grammar or the profile cap.
    InvalidPeerId(&'static str),
    /// A key or seed has the wrong form (length, all zero, already pinned).
    InvalidKey(&'static str),
    /// An argument of a call is not acceptable (for example an exporter
    /// label that is reserved for the proof).
    InvalidArgument(&'static str),
    /// The carrier failed.
    Io(std::io::Error),
    /// The handshake deadline or timeout passed, or the carrier reported a
    /// timeout while the handshake was still running.
    ///
    /// A carrier error of kind `WouldBlock` is reported as this variant
    /// too: on Unix that is what an expired socket read or write timeout
    /// looks like. A socket in non-blocking mode produces the same error
    /// kind, so handing one to the blocking functions also ends here; they
    /// need a blocking carrier.
    TimedOut,
    /// The TLS handshake failed inside the TLS stack.
    Tls(TlsError),
    /// The TLS handshake completed, but not with the pinned parameters
    /// (group, version, cipher suite, handshake kind or ALPN).
    Negotiation(&'static str),
    /// A proof frame is larger than the frame cap (value: announced length).
    FrameTooLarge(usize),
    /// A proof message does not decode strictly.
    Malformed(&'static str),
    /// The peer closed the connection cleanly where a proof message was
    /// expected. Peers give no reason.
    RejectedByPeer,
    /// The peer speaks another proof version (value: the peer's version).
    UnsupportedVersion(u16),
    /// The client asked for another server identifier than the local one.
    WrongRecipient,
    /// The server answered with another identifier than the dialled one.
    PeerMismatch,
    /// The peer is unknown to the verifier or its signature does not verify.
    /// The two cases are deliberately not distinguished.
    PeerRejected,
    /// The peer's timestamp is outside the allowed clock skew.
    Stale,
    /// The same client nonce was already used inside the replay window.
    Replay,
    /// The replay cache (or the client's quota in it) is full.
    ReplayCacheFull,
    /// The admission hook or the pending-handshake cap refused the peer.
    AdmissionDenied,
    /// The local signer failed.
    Sign(SignError),
    /// The system random number generator failed.
    Random,
    /// An internal invariant did not hold. This is a bug in this crate. A
    /// misbehaving carrier or peer never produces this variant.
    Internal(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProfile(why) => write!(f, "invalid profile: {why}"),
            Self::InvalidPeerId(why) => write!(f, "invalid peer identifier: {why}"),
            Self::InvalidKey(why) => write!(f, "invalid key: {why}"),
            Self::InvalidArgument(why) => write!(f, "invalid argument: {why}"),
            Self::Io(error) => write!(f, "carrier i/o failed: {error}"),
            Self::TimedOut => f.write_str("handshake timed out"),
            Self::Tls(error) => write!(f, "tls handshake failed: {error}"),
            Self::Negotiation(why) => write!(f, "tls parameters not as pinned: {why}"),
            Self::FrameTooLarge(len) => write!(f, "proof frame of {len} bytes exceeds the cap"),
            Self::Malformed(why) => write!(f, "malformed proof message: {why}"),
            Self::RejectedByPeer => f.write_str("peer closed the connection during the proof"),
            Self::UnsupportedVersion(version) => {
                write!(f, "peer speaks proof version {version}")
            }
            Self::WrongRecipient => f.write_str("client addressed another server"),
            Self::PeerMismatch => f.write_str("server answered with another identifier"),
            Self::PeerRejected => f.write_str("peer unknown or signature invalid"),
            Self::Stale => f.write_str("peer timestamp outside the allowed clock skew"),
            Self::Replay => f.write_str("client nonce replayed"),
            Self::ReplayCacheFull => f.write_str("replay cache full"),
            Self::AdmissionDenied => f.write_str("peer not admitted"),
            Self::Sign(error) => fmt::Display::fmt(error, f),
            Self::Random => f.write_str("system random number generator failed"),
            Self::Internal(why) => write!(f, "internal error: {why}"),
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Sign(error) => Some(error),
            _ => None,
        }
    }
}

impl From<SignError> for Error {
    fn from(error: SignError) -> Self {
        Self::Sign(error)
    }
}

impl From<VerifyError> for Error {
    fn from(_: VerifyError) -> Self {
        Self::PeerRejected
    }
}

impl From<std::io::Error> for Error {
    /// Wraps an I/O error of the carrier. Timeouts keep their own variant
    /// ([`Error::TimedOut`]), and a failure of the TLS stack that travels
    /// inside the I/O error becomes [`Error::Tls`], so the result never
    /// carries a type of the TLS library.
    fn from(error: std::io::Error) -> Self {
        crate::tls::io_error(error)
    }
}

//! [`Endpoint`]: configuration of one local identity, and the blocking
//! `connect` / `accept` drivers.

use std::fmt;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned};
use zeroize::Zeroizing;

use crate::channel::{read_frame, write_frame, Channel, DeadlineIo, Tls};
use crate::error::{Error, Result};
use crate::peer::PeerId;
use crate::profile::{Profile, BINDING_LEN, NONCE_LEN};
use crate::proof::{ClientProof, ReplayCache, ServerProof};
use crate::signer::{PeerVerifier, ProofSigner};
use crate::tls;

/// Admission hook: called with the claimed (not yet authenticated) client
/// identifier after every other check of the ClientHello passed and
/// immediately before the server would sign. Return `false` to refuse.
pub type AdmissionHook = dyn Fn(&PeerId) -> bool + Send + Sync;

/// Current wall-clock time in Unix milliseconds (0 before the epoch).
pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// A fresh random nonce from the system random number generator.
pub(crate) fn fresh_nonce() -> Result<[u8; NONCE_LEN]> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| Error::Random)?;
    Ok(nonce)
}

/// State shared by all clones of an endpoint.
pub(crate) struct Shared {
    pub(crate) profile: Profile,
    pub(crate) local: PeerId,
    pub(crate) client_config: Arc<ClientConfig>,
    pub(crate) server_config: Arc<ServerConfig>,
    pub(crate) replay: ReplayCache,
    pending_accepts: AtomicUsize,
}

/// Releases one pending-accept slot when dropped.
pub(crate) struct AcceptSlot<'a>(&'a AtomicUsize);

impl Drop for AcceptSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One local identity with its profile, signer and accepted peers.
///
/// An endpoint can dial ([`connect`](Self::connect)) and answer
/// ([`accept`](Self::accept)); it never opens sockets itself. Cloning is
/// cheap, and clones share the server's replay cache and the
/// pending-accept counter.
///
/// The TLS configuration is built inside the crate from the profile; the
/// server side gets a fresh throwaway Ed25519 TLS key per `Endpoint::new`.
#[derive(Clone)]
pub struct Endpoint {
    pub(crate) shared: Arc<Shared>,
    pub(crate) signer: Arc<dyn ProofSigner>,
    pub(crate) verifier: Arc<dyn PeerVerifier>,
    pub(crate) admission: Option<Arc<AdmissionHook>>,
    max_pending_accepts: Option<usize>,
    #[cfg(feature = "tokio")]
    pub(crate) async_signer: Option<Arc<dyn crate::tokio_io::AsyncProofSigner>>,
}

impl Endpoint {
    /// Configures an endpoint.
    ///
    /// `local` is this endpoint's identifier, `signer` signs for it, and
    /// `verifier` decides which peers are accepted (normally a
    /// [`PinnedPeers`](crate::PinnedPeers)).
    ///
    /// # Errors
    /// [`Error::InvalidPeerId`] if `local` exceeds the profile's identifier
    /// cap; [`Error::Random`] or [`Error::Tls`] if the TLS configuration
    /// cannot be built.
    pub fn new(
        profile: Profile,
        local: PeerId,
        signer: Arc<dyn ProofSigner>,
        verifier: Arc<dyn PeerVerifier>,
    ) -> Result<Self> {
        local.check_cap(profile.limits().max_peer_id_len())?;
        let client_config = tls::client_config(&profile)?;
        let server_config = tls::server_config(&profile)?;
        let replay = ReplayCache::for_profile(&profile);
        Ok(Self {
            shared: Arc::new(Shared {
                profile,
                local,
                client_config,
                server_config,
                replay,
                pending_accepts: AtomicUsize::new(0),
            }),
            signer,
            verifier,
            admission: None,
            max_pending_accepts: None,
            #[cfg(feature = "tokio")]
            async_signer: None,
        })
    }

    /// Sets the admission hook of the server side (see [`AdmissionHook`]).
    /// Use it for rate limits per claimed client: the server signs for
    /// peers that have proven nothing yet.
    #[must_use]
    pub fn with_admission(mut self, hook: Arc<AdmissionHook>) -> Self {
        self.admission = Some(hook);
        self
    }

    /// Caps the number of `accept` calls that are in their handshake at the
    /// same time (over all clones). Further calls fail at once with
    /// [`Error::AdmissionDenied`]. Default: no cap.
    #[must_use]
    pub fn with_max_pending_accepts(mut self, max: usize) -> Self {
        self.max_pending_accepts = Some(max);
        self
    }

    /// This endpoint's identifier.
    #[must_use]
    pub fn local(&self) -> &PeerId {
        &self.shared.local
    }

    /// This endpoint's profile.
    #[must_use]
    pub fn profile(&self) -> &Profile {
        &self.shared.profile
    }

    pub(crate) fn accept_slot(&self) -> Result<AcceptSlot<'_>> {
        let counter = &self.shared.pending_accepts;
        // The counter only ever counts handshakes that hold a slot: a
        // refused call never touches it, so a burst of refused calls
        // cannot push it above the cap and turn away a later call that
        // has room.
        let max = self.max_pending_accepts.unwrap_or(usize::MAX);
        let mut pending = counter.load(Ordering::Acquire);
        loop {
            if pending >= max {
                return Err(Error::AdmissionDenied);
            }
            let next = pending.checked_add(1).ok_or(Error::AdmissionDenied)?;
            match counter.compare_exchange_weak(pending, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(AcceptSlot(counter)),
                Err(current) => pending = current,
            }
        }
    }

    /// Number of accepts that hold a slot right now (tests only).
    #[cfg(test)]
    pub(crate) fn pending_accepts(&self) -> usize {
        self.shared.pending_accepts.load(Ordering::Acquire)
    }

    /// Checks made before any byte is sent to a server.
    pub(crate) fn check_dial(&self, server: &PeerId) -> Result<()> {
        server.check_cap(self.shared.profile.limits().max_peer_id_len())?;
        if !self.verifier.is_known(server) {
            return Err(Error::PeerRejected);
        }
        Ok(())
    }

    /// Dials `server` over `io`: TLS 1.3 handshake, parameter checks, then
    /// the mutual proof. Returns the channel only if all of it succeeded.
    ///
    /// `io` is any connected **blocking** byte stream. `deadline` bounds
    /// TLS handshake and proof together; it is checked before every read
    /// and write, so **also set read and write timeouts on the socket** — a
    /// call that is already blocked cannot be interrupted by the library.
    /// Any I/O error before the channel exists is fatal, including a socket
    /// timeout ([`Error::TimedOut`]). Once the channel is returned the
    /// deadline no longer applies.
    ///
    /// A carrier in non-blocking mode is not supported here: its
    /// `WouldBlock` cannot be told apart from an expired socket timeout and
    /// is reported as [`Error::TimedOut`]. Use the async functions (feature
    /// `tokio`) for non-blocking I/O.
    ///
    /// On failure the connection is closed; the peer is told nothing.
    ///
    /// # Errors
    /// Any [`Error`]; see the variants.
    pub fn connect<S: Read + Write>(
        &self,
        io: S,
        server: &PeerId,
        deadline: Option<Instant>,
    ) -> Result<Channel<S>> {
        self.check_dial(server)?;
        let (stream, binding) = client_handshake(
            &self.shared.client_config,
            &self.shared.profile,
            DeadlineIo::new(io, deadline),
        )?;
        let mut tls = Tls::Client(stream);
        match self.client_proof(&mut tls, server, &binding) {
            Ok(peer) => Ok(Channel::new(tls, peer, self.shared.profile.clone())),
            Err(error) => {
                tls.close_quietly();
                Err(error)
            }
        }
    }

    fn client_proof<S: Read + Write>(
        &self,
        tls: &mut Tls<S>,
        server: &PeerId,
        binding: &[u8; BINDING_LEN],
    ) -> Result<PeerId> {
        let profile = &self.shared.profile;
        let cap = profile.limits().max_frame_len();
        let (proof, hello) = ClientProof::start(
            profile,
            &self.shared.local,
            server,
            *binding,
            fresh_nonce()?,
            now_unix_ms(),
        )?;
        write_frame(tls, &hello, cap)?;
        let server_hello = read_frame(tls, cap)?;
        let request = proof.on_server_hello(&server_hello, &*self.verifier, now_unix_ms())?;
        let signature = self.signer.sign(request.transcript())?;
        let (awaiting, finish) = request.finish(signature)?;
        write_frame(tls, &finish, cap)?;
        let accept = read_frame(tls, cap)?;
        awaiting.on_server_accept(&accept)
    }

    /// Answers one connection on `io`: TLS 1.3 handshake, parameter checks,
    /// then the mutual proof. Returns the channel only if all of it
    /// succeeded; [`Channel::peer`] is the authenticated client.
    ///
    /// `deadline` and socket timeouts: as for [`connect`](Self::connect).
    /// A server should always pass a deadline: anyone who can reach it and
    /// names a known client makes it sign once.
    ///
    /// # Errors
    /// Any [`Error`]; see the variants.
    pub fn accept<S: Read + Write>(&self, io: S, deadline: Option<Instant>) -> Result<Channel<S>> {
        let _slot = self.accept_slot()?;
        let (stream, binding) = server_handshake(
            &self.shared.server_config,
            &self.shared.profile,
            DeadlineIo::new(io, deadline),
        )?;
        let mut tls = Tls::Server(stream);
        match self.server_proof(&mut tls, &binding) {
            Ok(peer) => Ok(Channel::new(tls, peer, self.shared.profile.clone())),
            Err(error) => {
                tls.close_quietly();
                Err(error)
            }
        }
    }

    fn server_proof<S: Read + Write>(
        &self,
        tls: &mut Tls<S>,
        binding: &[u8; BINDING_LEN],
    ) -> Result<PeerId> {
        let profile = &self.shared.profile;
        let cap = profile.limits().max_frame_len();
        let hello = read_frame(tls, cap)?;
        let request = ServerProof::on_client_hello(
            profile,
            &self.shared.local,
            *binding,
            &hello,
            fresh_nonce()?,
            now_unix_ms(),
            &*self.verifier,
            &self.shared.replay,
            self.admission.as_deref(),
        )?;
        let signature = self.signer.sign(request.transcript())?;
        let (awaiting, server_hello) = request.finish(signature)?;
        write_frame(tls, &server_hello, cap)?;
        let finish = read_frame(tls, cap)?;
        let (peer, accept) = awaiting.on_client_finish(
            &finish,
            &*self.verifier,
            &self.shared.replay,
            now_unix_ms(),
        )?;
        write_frame(tls, &accept, cap)?;
        Ok(peer)
    }
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint")
            .field("local", &self.shared.local)
            .field("profile", &self.shared.profile)
            .finish_non_exhaustive()
    }
}

/// How many reads are attempted to find a pending alert after a write to
/// a closed carrier failed during the handshake.
const PENDING_ALERT_READS: usize = 16;

/// Runs the TLS handshake to completion, tries to tell the peer when the
/// negotiated parameters are not the pinned ones, and returns the binding.
macro_rules! finish_handshake {
    ($conn:ident, $io:ident, $profile:ident) => {{
        while $conn.is_handshaking() {
            let progress = match $conn.complete_io(&mut $io) {
                Ok(progress) => progress,
                Err(error) => {
                    // A peer that refuses the handshake sends an alert and
                    // closes. If our next write hits the closed carrier
                    // first, the alert is still waiting to be read, and it
                    // is the more useful error to report.
                    if matches!(
                        error.kind(),
                        io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                    ) {
                        for _ in 0..PENDING_ALERT_READS {
                            match $conn.read_tls(&mut $io) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {
                                    $conn.process_new_packets().map_err(tls::tls_error)?;
                                }
                            }
                        }
                    }
                    // rustls already tried once to send its alert. Carriers
                    // without vectored writes may have taken only part of
                    // what was queued, so try a few more times, quietly.
                    for _ in 0..PENDING_ALERT_READS {
                        if !$conn.wants_write() || $conn.write_tls(&mut $io).is_err() {
                            break;
                        }
                    }
                    let _ = $io.flush();
                    return Err(tls::io_error(error));
                }
            };
            if progress == (0, 0) && $conn.is_handshaking() {
                // rustls neither read nor wrote a byte and reported no
                // error. That is the carrier's doing, not a broken
                // invariant of this crate: a `write` that returns `Ok(0)`
                // for a non-empty buffer ends the write loop of rustls
                // without an error.
                return Err(Error::Io(if $conn.wants_write() {
                    io::Error::new(
                        io::ErrorKind::WriteZero,
                        "carrier accepted no bytes during the tls handshake",
                    )
                } else {
                    io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "carrier made no progress during the tls handshake",
                    )
                }));
            }
        }
        match tls::checked_binding(&*$conn, $profile) {
            Ok(binding) => binding,
            Err(error) => {
                $conn.send_close_notify();
                let _ = $conn.complete_io(&mut $io);
                return Err(error);
            }
        }
    }};
}

/// A TLS stream whose handshake is complete and checked, with its exporter
/// value. Crate-private: no application I/O happens on it before the proof.
pub(crate) type Handshaken<C, S> = (StreamOwned<C, DeadlineIo<S>>, Zeroizing<[u8; BINDING_LEN]>);

/// Client side TLS handshake over a blocking carrier. No application byte
/// can flow through the result: it is crate-private and only becomes a
/// [`Channel`] after the proof.
pub(crate) fn client_handshake<S: Read + Write>(
    config: &Arc<ClientConfig>,
    profile: &Profile,
    mut io: DeadlineIo<S>,
) -> Result<Handshaken<ClientConnection, S>> {
    let mut conn =
        ClientConnection::new(config.clone(), tls::server_name()?).map_err(tls::tls_error)?;
    let binding = finish_handshake!(conn, io, profile);
    Ok((StreamOwned::new(conn, io), binding))
}

/// Server side twin of [`client_handshake`].
pub(crate) fn server_handshake<S: Read + Write>(
    config: &Arc<ServerConfig>,
    profile: &Profile,
    mut io: DeadlineIo<S>,
) -> Result<Handshaken<ServerConnection, S>> {
    let mut conn = ServerConnection::new(config.clone()).map_err(tls::tls_error)?;
    let binding = finish_handshake!(conn, io, profile);
    Ok((StreamOwned::new(conn, io), binding))
}

//! The async driver (feature `tokio`): the same proof state machine over
//! any `tokio::io::AsyncRead + AsyncWrite + Unpin`.

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

use crate::endpoint::{fresh_nonce, now_unix_ms, Endpoint};
use crate::error::{Error, Result, SignError};
use crate::peer::PeerId;
use crate::profile::{Profile, BINDING_LEN};
use crate::proof::{ClientProof, ServerProof, Transcript};
use crate::tls;

/// How long a handshake that already failed may spend on sending the TLS
/// closing message. It runs after the handshake timeout was evaluated, so a
/// peer that does not take the message cannot turn the real error into
/// [`Error::TimedOut`]; it can only delay the error by this long.
const CLOSE_GRACE: Duration = Duration::from_secs(1);

/// A failed async handshake: the reason and, if TLS was established, the
/// stream that still has to be closed.
struct Failed<S> {
    error: Error,
    stream: Option<Box<TlsStream<S>>>,
}

impl<S> From<Error> for Failed<S> {
    fn from(error: Error) -> Self {
        Self {
            error,
            stream: None,
        }
    }
}

impl<S> Failed<S> {
    fn after_tls(error: Error, stream: TlsStream<S>) -> Self {
        Self {
            error,
            stream: Some(Box::new(stream)),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Failed<S> {
    /// Sends the closing message within [`CLOSE_GRACE`] and returns the
    /// error the handshake failed with.
    async fn close(self) -> Error {
        if let Some(mut stream) = self.stream {
            let _ = tokio::time::timeout(CLOSE_GRACE, stream.shutdown()).await;
        }
        self.error
    }
}

/// Boxed future returned by [`AsyncProofSigner::sign`].
pub type SignFuture<'a> =
    Pin<Box<dyn Future<Output = core::result::Result<Vec<u8>, SignError>> + Send + 'a>>;

/// A signer that can be awaited, for keys in a remote key service.
///
/// The server signs for peers that have proven nothing yet, so a signer
/// that blocks would stall a runtime thread per unauthenticated connection.
/// The key-usage rule of [`ProofSigner`](crate::ProofSigner) applies
/// unchanged.
pub trait AsyncProofSigner: Send + Sync {
    /// Signs the transcript.
    fn sign<'a>(&'a self, transcript: &'a Transcript) -> SignFuture<'a>;
}

impl Endpoint {
    /// Uses `signer` on the async paths instead of the blocking signer
    /// given to [`Endpoint::new`] (which the blocking paths keep using).
    /// Without this call the async paths call the blocking signer inline,
    /// which is fine for an in-process key such as
    /// [`SeedSigner`](crate::SeedSigner).
    #[must_use]
    pub fn with_async_signer(mut self, signer: Arc<dyn AsyncProofSigner>) -> Self {
        self.async_signer = Some(signer);
        self
    }

    async fn sign_async(&self, transcript: &Transcript) -> Result<Vec<u8>> {
        match &self.async_signer {
            Some(signer) => Ok(signer.sign(transcript).await?),
            None => Ok(self.signer.sign(transcript)?),
        }
    }

    /// Async twin of [`Endpoint::connect`]. `timeout` is required and
    /// bounds TLS handshake and proof together; when it passes the
    /// connection is dropped and [`Error::TimedOut`] is returned.
    ///
    /// If the handshake fails for another reason after TLS was established,
    /// the TLS closing message is sent before the error is returned; that
    /// step has its own bound of one second and never changes the error.
    ///
    /// [`PeerVerifier::verify`](crate::PeerVerifier::verify) and
    /// [`PeerVerifier::is_known`](crate::PeerVerifier::is_known) are called
    /// inline on the runtime thread, as is the blocking signer when no
    /// async signer is set. The bundled implementations compute for well
    /// under a millisecond to a few milliseconds and never block; a custom
    /// verifier that does I/O must not block there (answer from memory, or
    /// run the whole call on a blocking thread).
    ///
    /// # Panics
    /// Panics inside tokio if the current runtime was built without the
    /// time driver (`tokio::runtime::Builder::enable_time` or
    /// `enable_all`; `#[tokio::main]` enables it). The timeout is not
    /// optional, so the time driver is required.
    ///
    /// # Errors
    /// Any [`Error`]; see the variants.
    pub async fn connect_async<S>(
        &self,
        io: S,
        server: &PeerId,
        timeout: Duration,
    ) -> Result<AsyncChannel<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.check_dial(server)?;
        match tokio::time::timeout(timeout, self.connect_inner(io, server)).await {
            Ok(Ok(channel)) => Ok(channel),
            Ok(Err(failed)) => Err(failed.close().await),
            Err(_) => Err(Error::TimedOut),
        }
    }

    async fn connect_inner<S>(
        &self,
        io: S,
        server: &PeerId,
    ) -> core::result::Result<AsyncChannel<S>, Failed<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let profile = &self.shared.profile;
        let connector = TlsConnector::from(self.shared.client_config.clone());
        let stream = connector
            .connect(tls::server_name()?, io)
            .await
            .map_err(tls::io_error)?;
        let checked = tls::checked_binding(&**stream.get_ref().1, profile);
        let mut stream = TlsStream::Client(stream);
        let binding = match checked {
            Ok(binding) => binding,
            Err(error) => return Err(Failed::after_tls(error, stream)),
        };
        match self.client_proof_async(&mut stream, server, &binding).await {
            Ok(peer) => Ok(AsyncChannel {
                stream,
                peer,
                profile: profile.clone(),
            }),
            Err(error) => Err(Failed::after_tls(error, stream)),
        }
    }

    async fn client_proof_async<S>(
        &self,
        stream: &mut TlsStream<S>,
        server: &PeerId,
        binding: &[u8; BINDING_LEN],
    ) -> Result<PeerId>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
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
        write_frame(stream, &hello, cap).await?;
        let server_hello = read_frame(stream, cap).await?;
        let request = proof.on_server_hello(&server_hello, &*self.verifier, now_unix_ms())?;
        let signature = self.sign_async(request.transcript()).await?;
        let (awaiting, finish) = request.finish(signature)?;
        write_frame(stream, &finish, cap).await?;
        let accept = read_frame(stream, cap).await?;
        awaiting.on_server_accept(&accept)
    }

    /// Async twin of [`Endpoint::accept`]. `timeout` is required and bounds
    /// TLS handshake and proof together. Closing after a failure, inline
    /// verification and the time driver: as for
    /// [`connect_async`](Self::connect_async).
    ///
    /// # Panics
    /// Panics inside tokio if the current runtime was built without the
    /// time driver.
    ///
    /// # Errors
    /// Any [`Error`]; see the variants.
    pub async fn accept_async<S>(&self, io: S, timeout: Duration) -> Result<AsyncChannel<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let _slot = self.accept_slot()?;
        match tokio::time::timeout(timeout, self.accept_inner(io)).await {
            Ok(Ok(channel)) => Ok(channel),
            Ok(Err(failed)) => Err(failed.close().await),
            Err(_) => Err(Error::TimedOut),
        }
    }

    async fn accept_inner<S>(&self, io: S) -> core::result::Result<AsyncChannel<S>, Failed<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let profile = &self.shared.profile;
        let acceptor = TlsAcceptor::from(self.shared.server_config.clone());
        let stream = acceptor.accept(io).await.map_err(tls::io_error)?;
        let checked = tls::checked_binding(&**stream.get_ref().1, profile);
        let mut stream = TlsStream::Server(stream);
        let binding = match checked {
            Ok(binding) => binding,
            Err(error) => return Err(Failed::after_tls(error, stream)),
        };
        match self.server_proof_async(&mut stream, &binding).await {
            Ok(peer) => Ok(AsyncChannel {
                stream,
                peer,
                profile: profile.clone(),
            }),
            Err(error) => Err(Failed::after_tls(error, stream)),
        }
    }

    async fn server_proof_async<S>(
        &self,
        stream: &mut TlsStream<S>,
        binding: &[u8; BINDING_LEN],
    ) -> Result<PeerId>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let profile = &self.shared.profile;
        let cap = profile.limits().max_frame_len();
        let hello = read_frame(stream, cap).await?;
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
        let signature = self.sign_async(request.transcript()).await?;
        let (awaiting, server_hello) = request.finish(signature)?;
        write_frame(stream, &server_hello, cap).await?;
        let finish = read_frame(stream, cap).await?;
        let (peer, accept) = awaiting.on_client_finish(
            &finish,
            &*self.verifier,
            &self.shared.replay,
            now_unix_ms(),
        )?;
        write_frame(stream, &accept, cap).await?;
        Ok(peer)
    }
}

/// Async twin of the blocking frame writer: length prefix, payload, flush.
pub(crate) async fn write_frame<W>(io: &mut W, payload: &[u8], cap: usize) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    if payload.len() > cap {
        return Err(Error::FrameTooLarge(payload.len()));
    }
    let len = u32::try_from(payload.len()).map_err(|_| Error::FrameTooLarge(payload.len()))?;
    io.write_all(&len.to_be_bytes())
        .await
        .map_err(tls::io_error)?;
    io.write_all(payload).await.map_err(tls::io_error)?;
    io.flush().await.map_err(tls::io_error)
}

/// Async twin of the blocking frame reader: exactly one frame, never a byte
/// beyond it, cap checked before allocation.
pub(crate) async fn read_frame<R>(io: &mut R, cap: usize) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    const IO_CHUNK: usize = 4 * 1024;
    let mut first = [0u8; 1];
    if io.read(&mut first).await.map_err(tls::io_error)? == 0 {
        return Err(Error::RejectedByPeer);
    }
    let mut rest = [0u8; 3];
    io.read_exact(&mut rest).await.map_err(tls::io_error)?;
    let [b0] = first;
    let [b1, b2, b3] = rest;
    let wire_len = u32::from_be_bytes([b0, b1, b2, b3]);
    let len = usize::try_from(wire_len).unwrap_or(usize::MAX);
    if len > cap {
        return Err(Error::FrameTooLarge(len));
    }
    let mut payload = Vec::with_capacity(len.min(IO_CHUNK));
    let mut chunk = [0u8; IO_CHUNK];
    while payload.len() < len {
        let want = len.saturating_sub(payload.len()).min(IO_CHUNK);
        let buf = chunk
            .get_mut(..want)
            .ok_or(Error::Internal("frame chunk out of range"))?;
        io.read_exact(buf).await.map_err(tls::io_error)?;
        payload.extend_from_slice(buf);
    }
    Ok(payload)
}

/// An authenticated, encrypted async byte stream to one proven peer.
///
/// Exists only after the mutual proof completed on this side. Implements
/// `AsyncRead` and `AsyncWrite`; use `tokio::io::split` to read and write
/// from two tasks.
///
/// **Call [`close`](Self::close) (or `shutdown`) when you are done.**
/// Dropping the channel sends nothing, so the peer cannot tell it from a
/// connection that was cut: its next read fails with `UnexpectedEof`
/// instead of reporting a clean end. Treat `UnexpectedEof` on a read as
/// "the stream was cut, data may be missing".
///
/// I/O errors that come from the TLS stack carry a
/// [`TlsError`](crate::TlsError) as payload, as for
/// [`Channel`](crate::Channel).
pub struct AsyncChannel<S> {
    stream: TlsStream<S>,
    peer: PeerId,
    profile: Profile,
}

impl<S> AsyncChannel<S> {
    /// The authenticated identifier of the peer.
    #[must_use]
    pub fn peer(&self) -> &PeerId {
        &self.peer
    }

    /// The carrier. Do not read from or write to it directly.
    #[must_use]
    pub fn get_ref(&self) -> &S {
        self.stream.get_ref().0
    }

    /// Derives additional key material from this TLS session; see
    /// [`Channel::export`](crate::Channel::export). The label and context
    /// pair of the proof binding itself is refused.
    ///
    /// # Errors
    /// [`Error::InvalidArgument`] as for the blocking channel.
    pub fn export(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<()> {
        tls::check_app_export(&self.profile, label, context, out.len())?;
        match &self.stream {
            TlsStream::Client(stream) => tls::export(&**stream.get_ref().1, label, context, out),
            TlsStream::Server(stream) => tls::export(&**stream.get_ref().1, label, context, out),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncChannel<S> {
    /// Closes the channel cleanly (sends the TLS closing message) and
    /// returns the carrier.
    ///
    /// # Errors
    /// [`Error::Io`] if the closing message cannot be written.
    pub async fn close(mut self) -> Result<S> {
        self.stream
            .shutdown()
            .await
            .map_err(|error| Error::Io(tls::sanitize_io(error)))?;
        Ok(match self.stream {
            TlsStream::Client(stream) => stream.into_inner().0,
            TlsStream::Server(stream) => stream.into_inner().0,
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for AsyncChannel<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream)
            .poll_read(cx, buf)
            .map_err(tls::sanitize_io)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for AsyncChannel<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream)
            .poll_write(cx, buf)
            .map_err(tls::sanitize_io)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream)
            .poll_flush(cx)
            .map_err(tls::sanitize_io)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream)
            .poll_shutdown(cx)
            .map_err(tls::sanitize_io)
    }
}

impl<S> fmt::Debug for AsyncChannel<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncChannel")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

//! The blocking driver: deadline wrapper, proof framing and the
//! authenticated [`Channel`].

use std::fmt;
use std::io::{self, Read, Write};
use std::time::Instant;

use rustls::{ClientConnection, ServerConnection, StreamOwned};

use crate::error::{Error, Result};
use crate::peer::PeerId;
use crate::profile::Profile;
use crate::tls;

/// Wraps the carrier and refuses every read and write after the deadline.
///
/// A generic blocking stream cannot be interrupted by a library, so this is
/// a check *between* I/O calls: a call that is already blocked only returns
/// when the carrier does. The caller therefore also sets read and write
/// timeouts on the socket.
pub(crate) struct DeadlineIo<S> {
    inner: S,
    deadline: Option<Instant>,
}

impl<S> DeadlineIo<S> {
    pub(crate) fn new(inner: S, deadline: Option<Instant>) -> Self {
        Self { inner, deadline }
    }

    /// Lifts the deadline once the proof is complete.
    pub(crate) fn clear_deadline(&mut self) {
        self.deadline = None;
    }

    pub(crate) fn get_ref(&self) -> &S {
        &self.inner
    }

    pub(crate) fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub(crate) fn into_inner(self) -> S {
        self.inner
    }

    fn check(&self) -> io::Result<()> {
        match self.deadline {
            Some(deadline) if Instant::now() >= deadline => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "handshake deadline exceeded",
            )),
            _ => Ok(()),
        }
    }
}

impl<S: Read> Read for DeadlineIo<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.check()?;
        self.inner.read(buf)
    }
}

impl<S: Write> Write for DeadlineIo<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check()?;
        self.inner.write(buf)
    }

    // Forwarded so that rustls can hand several queued records (for
    // example a handshake message and the alert that follows it) to the
    // carrier in one call; the default would write only the first one.
    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.check()?;
        self.inner.write_vectored(bufs)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check()?;
        self.inner.flush()
    }
}

/// Writes one proof frame (`u32` big-endian length, then the payload) and
/// flushes. Frames above the cap are refused before anything is written.
pub(crate) fn write_frame<W: Write + ?Sized>(io: &mut W, payload: &[u8], cap: usize) -> Result<()> {
    if payload.len() > cap {
        return Err(Error::FrameTooLarge(payload.len()));
    }
    let len = u32::try_from(payload.len()).map_err(|_| Error::FrameTooLarge(payload.len()))?;
    io.write_all(&len.to_be_bytes()).map_err(tls::io_error)?;
    io.write_all(payload).map_err(tls::io_error)?;
    io.flush().map_err(tls::io_error)
}

/// Reads exactly one proof frame and never a byte beyond it. The length is
/// checked against the cap before anything is allocated. A clean end of
/// stream before the length prefix means the peer rejected us
/// ([`Error::RejectedByPeer`]); inside a frame it is a truncation
/// (`UnexpectedEof`).
pub(crate) fn read_frame<R: Read + ?Sized>(io: &mut R, cap: usize) -> Result<Vec<u8>> {
    const IO_CHUNK: usize = 4 * 1024;
    let mut first = [0u8; 1];
    loop {
        match io.read(&mut first) {
            Ok(0) => return Err(Error::RejectedByPeer),
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(tls::io_error(error)),
        }
    }
    let mut rest = [0u8; 3];
    io.read_exact(&mut rest).map_err(tls::io_error)?;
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
        io.read_exact(buf).map_err(tls::io_error)?;
        payload.extend_from_slice(buf);
    }
    Ok(payload)
}

/// The carrier took no byte of the TLS closing message.
fn closing_message_not_taken() -> io::Error {
    io::Error::new(
        io::ErrorKind::WriteZero,
        "carrier accepted no bytes of the tls closing message",
    )
}

/// The TLS stream of either side over the deadline-wrapped carrier.
pub(crate) enum Tls<S: Read + Write> {
    Client(StreamOwned<ClientConnection, DeadlineIo<S>>),
    Server(StreamOwned<ServerConnection, DeadlineIo<S>>),
}

impl<S: Read + Write> Tls<S> {
    fn carrier(&self) -> &DeadlineIo<S> {
        match self {
            Self::Client(stream) => &stream.sock,
            Self::Server(stream) => &stream.sock,
        }
    }

    fn carrier_mut(&mut self) -> &mut DeadlineIo<S> {
        match self {
            Self::Client(stream) => &mut stream.sock,
            Self::Server(stream) => &mut stream.sock,
        }
    }

    /// Queues close_notify and tries to send it. Errors are ignored: this
    /// runs on paths where the connection is given up anyway.
    pub(crate) fn close_quietly(&mut self) {
        let _ = self.send_close();
    }

    fn send_close(&mut self) -> io::Result<()> {
        match self {
            Self::Client(stream) => {
                stream.conn.send_close_notify();
                while stream.conn.wants_write() {
                    if stream.conn.write_tls(&mut stream.sock)? == 0 {
                        return Err(closing_message_not_taken());
                    }
                }
                stream.sock.flush()
            }
            Self::Server(stream) => {
                stream.conn.send_close_notify();
                while stream.conn.wants_write() {
                    if stream.conn.write_tls(&mut stream.sock)? == 0 {
                        return Err(closing_message_not_taken());
                    }
                }
                stream.sock.flush()
            }
        }
    }
}

// Every error that leaves these three methods goes through
// `tls::sanitize_io`: a failure of the TLS stack keeps its error kind but
// carries a `TlsError` (text), never a type of the TLS library.
impl<S: Read + Write> Read for Tls<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let result = match self {
            Self::Client(stream) => stream.read(buf),
            Self::Server(stream) => stream.read(buf),
        };
        result.map_err(tls::sanitize_io)
    }
}

impl<S: Read + Write> Write for Tls<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let result = match self {
            Self::Client(stream) => stream.write(buf),
            Self::Server(stream) => stream.write(buf),
        };
        result.map_err(tls::sanitize_io)
    }

    fn flush(&mut self) -> io::Result<()> {
        let result = match self {
            Self::Client(stream) => stream.flush(),
            Self::Server(stream) => stream.flush(),
        };
        result.map_err(tls::sanitize_io)
    }
}

/// An authenticated, encrypted byte stream to one proven peer.
///
/// A `Channel` exists only after the mutual proof completed on this side;
/// there is no way to obtain one earlier, and no type that exists earlier
/// can read or write application data. It implements [`Read`] and
/// [`Write`].
///
/// Blocking channels are half-duplex: one owner reads and writes (the
/// carrier and the TLS state are behind one `&mut`). Use the `tokio`
/// feature for a channel that can be split.
///
/// `read` returns `Ok(0)` when the peer closed the channel cleanly. An end
/// of the carrier without the TLS closing message is an `UnexpectedEof`
/// error, so truncation is detected.
///
/// **Call [`close`](Self::close) when you are done.** Dropping a channel
/// sends nothing (a destructor must not block on the carrier), so the peer
/// cannot tell a dropped channel from a connection that was cut: its next
/// `read` fails with `UnexpectedEof` instead of returning `Ok(0)`. Treat
/// `UnexpectedEof` on `read` as "the stream was cut, data may be missing",
/// never as a normal end.
///
/// Errors of `read`, `write` and `flush` are `std::io::Error`. A failure
/// inside the TLS stack (for example a record that does not decrypt) keeps
/// the error kind the TLS stack chose and carries a
/// [`TlsError`](crate::TlsError) as its payload; no type of the TLS library
/// is reachable through it. As for the handshake, the carrier must be
/// blocking.
pub struct Channel<S: Read + Write> {
    tls: Tls<S>,
    peer: PeerId,
    profile: Profile,
}

impl<S: Read + Write> Channel<S> {
    pub(crate) fn new(mut tls: Tls<S>, peer: PeerId, profile: Profile) -> Self {
        tls.carrier_mut().clear_deadline();
        Self { tls, peer, profile }
    }

    /// The authenticated identifier of the peer.
    #[must_use]
    pub fn peer(&self) -> &PeerId {
        &self.peer
    }

    /// The carrier, for example to change socket timeouts. Do not read from
    /// or write to it directly.
    #[must_use]
    pub fn get_ref(&self) -> &S {
        self.tls.carrier().get_ref()
    }

    /// Mutable access to the carrier (for settings only; reading or writing
    /// it directly breaks the channel).
    pub fn get_mut(&mut self) -> &mut S {
        self.tls.carrier_mut().get_mut()
    }

    /// Derives additional key material from this TLS session
    /// (`TLS-Exporter(label, context, out.len())`, RFC 8446 section 7.5).
    /// Both ends get the same bytes for the same label and context.
    ///
    /// The label and context pair of the proof binding itself is refused.
    ///
    /// # Errors
    /// [`Error::InvalidArgument`] for an empty or over-long label (1 to 249
    /// bytes), an empty output, or the reserved pair.
    pub fn export(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<()> {
        tls::check_app_export(&self.profile, label, context, out.len())?;
        match &self.tls {
            Tls::Client(stream) => tls::export(&*stream.conn, label, context, out),
            Tls::Server(stream) => tls::export(&*stream.conn, label, context, out),
        }
    }

    /// Closes the channel cleanly (sends the TLS closing message) and
    /// returns the carrier.
    ///
    /// # Errors
    /// [`Error::Io`] if the closing message cannot be written (a carrier
    /// that accepts no bytes is a `WriteZero` error). The carrier is
    /// dropped in that case.
    pub fn close(mut self) -> Result<S> {
        self.tls
            .send_close()
            .map_err(|error| Error::Io(tls::sanitize_io(error)))?;
        Ok(match self.tls {
            Tls::Client(stream) => stream.into_parts().1.into_inner(),
            Tls::Server(stream) => stream.into_parts().1.into_inner(),
        })
    }
}

impl<S: Read + Write> Read for Channel<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tls.read(buf)
    }
}

impl<S: Read + Write> Write for Channel<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tls.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tls.flush()
    }
}

impl<S: Read + Write> fmt::Debug for Channel<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Channel")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

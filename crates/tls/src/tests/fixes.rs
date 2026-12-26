//! Regression tests for the findings of the inspection that needed a
//! change in the library: the pending-accept counter, closing over a
//! carrier that takes no bytes, I/O errors of a channel that must not carry
//! a type of the TLS library, the replay cache with per-client eviction,
//! the frame writer against the fixed vectors, and (feature `tokio`) the
//! error of a failed handshake whose closing message the peer never takes.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::support::{
    client_id, endpoint_pair, ensure, join, pipe, server_id, test_profile, PipeEnd, TestError,
    TestResult,
};
use crate::channel::{read_frame, write_frame};
use crate::proof::ReplayCache;
use crate::{Error, PeerId, ReplayOverflow, TlsError};

// --- pending-accept counter ---------------------------------------------------------

/// A refused `accept` must not touch the counter: with the one slot taken,
/// any number of refused calls leave it at exactly one, and the slot is
/// usable again as soon as it is released.
#[test]
fn refused_accepts_never_inflate_the_pending_counter() -> TestResult {
    let profile = test_profile()?;
    let (_, server) = endpoint_pair(&profile)?;
    let server = server.with_max_pending_accepts(1);

    let held = server.accept_slot()?;
    ensure!(server.pending_accepts() == 1, "one slot is held");

    let hammering: Vec<_> = (0..4)
        .map(|_| {
            let server = server.clone();
            std::thread::spawn(move || {
                let mut admitted = 0usize;
                let mut above_cap = 0usize;
                for _ in 0..20_000 {
                    if server.accept_slot().is_ok() {
                        admitted += 1;
                    }
                    if server.pending_accepts() > 1 {
                        above_cap += 1;
                    }
                }
                (admitted, above_cap)
            })
        })
        .collect();
    let mut above_cap_here = 0usize;
    for _ in 0..20_000 {
        if server.pending_accepts() > 1 {
            above_cap_here += 1;
        }
    }
    for thread in hammering {
        let (admitted, above_cap) = join(thread)?;
        ensure!(
            admitted == 0,
            "{admitted} accepts were admitted above the cap"
        );
        ensure!(
            above_cap == 0,
            "the counter was seen above the cap {above_cap} times"
        );
    }
    ensure!(
        above_cap_here == 0,
        "the counter was seen above the cap {above_cap_here} times"
    );
    ensure!(
        server.pending_accepts() == 1,
        "refused calls changed the counter"
    );

    drop(held);
    ensure!(server.pending_accepts() == 0, "the slot was not released");
    let again = server.accept_slot()?;
    ensure!(
        server.pending_accepts() == 1,
        "the slot was not taken again"
    );
    drop(again);
    Ok(())
}

// --- carriers ------------------------------------------------------------------------

/// A pipe end whose writes can be switched to "accepts no bytes".
struct Switchable {
    inner: PipeEnd,
    take_nothing: Arc<AtomicBool>,
}

impl Read for Switchable {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for Switchable {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.take_nothing.load(Ordering::SeqCst) {
            Ok(0)
        } else {
            self.inner.write(buf)
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// `close` must not report success when the carrier took no byte of the
/// closing message: the peer would see a truncation while we believe the
/// channel ended cleanly.
#[test]
fn close_over_a_carrier_that_takes_no_bytes_is_an_error() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    let (ours, theirs) = pipe();
    let serving = std::thread::spawn(move || -> Result<std::io::Result<usize>, Error> {
        let mut channel = server.accept(theirs, None)?;
        let mut byte = [0u8; 1];
        Ok(channel.read(&mut byte))
    });
    let take_nothing = Arc::new(AtomicBool::new(false));
    let channel = client.connect(
        Switchable {
            inner: ours,
            take_nothing: take_nothing.clone(),
        },
        &server_id()?,
        None,
    )?;
    take_nothing.store(true, Ordering::SeqCst);
    let closed = channel.close();
    ensure!(
        matches!(&closed, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::WriteZero),
        "expected a WriteZero i/o error, got {:?}",
        closed.map(|_| "a clean close")
    );
    // The peer never got the closing message: it sees a truncation.
    let seen_by_peer = join(serving)??;
    ensure!(
        matches!(&seen_by_peer, Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof),
        "the peer saw {seen_by_peer:?}"
    );
    Ok(())
}

/// A TLS record that does not decrypt. The record header is well formed
/// (application data, TLS 1.2 record version as TLS 1.3 uses it, 5 bytes).
const UNDECRYPTABLE_RECORD: [u8; 10] = [0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5];

/// What a caller may find inside the `io::Error` of a channel: this
/// crate's `TlsError`, never the error type of the TLS library.
fn ensure_no_tls_library_type(error: &std::io::Error) -> TestResult {
    let inner = error
        .get_ref()
        .ok_or_else(|| TestError(format!("the error has no payload: {error}")))?;
    ensure!(
        !inner.is::<rustls::Error>(),
        "the i/o error carries the TLS library's error type: {error}"
    );
    ensure!(
        inner.is::<TlsError>(),
        "the i/o error does not carry a TlsError: {error}"
    );
    Ok(())
}

#[test]
fn channel_read_errors_carry_no_tls_library_type() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    let (ours, theirs) = pipe();
    // The record must not arrive before the proof is over on the client
    // side: the TLS layer decrypts everything it has received, so an early
    // forged record would fail the handshake instead (see the next test).
    let (proof_done, wait_for_proof) = std::sync::mpsc::channel::<()>();
    let serving = std::thread::spawn(move || -> Result<_, TestError> {
        let mut channel = server.accept(theirs, None)?;
        wait_for_proof
            .recv()
            .map_err(|_| "the client never finished the proof")?;
        // Straight onto the carrier, behind the back of the TLS layer.
        channel.get_mut().write_all(&UNDECRYPTABLE_RECORD)?;
        Ok(channel)
    });
    let mut channel = client.connect(ours, &server_id()?, None)?;
    proof_done
        .send(())
        .map_err(|_| "the server thread is gone")?;
    let mut buffer = [0u8; 16];
    let outcome = channel.read(&mut buffer);
    let _server_channel = join(serving)??;
    match outcome {
        Err(error) => ensure_no_tls_library_type(&error),
        Ok(count) => Err(format!("the forged record was read as {count} byte(s)").into()),
    }
}

/// The same failure inside the proof (the forged record arrives where the
/// ServerHello frame is expected) is still reported as `Error::Tls`.
#[test]
fn a_forged_record_during_the_proof_is_a_tls_error() -> TestResult {
    let profile = test_profile()?;
    let (client, _) = endpoint_pair(&profile)?;
    let (ours, theirs) = pipe();
    let peer_profile = profile.clone();
    let peer = std::thread::spawn(move || -> Result<_, TestError> {
        let config = crate::tls::server_config(&peer_profile)?;
        let (mut stream, _) = crate::endpoint::server_handshake(
            &config,
            &peer_profile,
            crate::channel::DeadlineIo::new(theirs, None),
        )?;
        stream.sock.get_mut().write_all(&UNDECRYPTABLE_RECORD)?;
        Ok(stream)
    });
    let outcome = client.connect(ours, &server_id()?, None);
    let _peer_stream = join(peer)??;
    ensure!(
        matches!(outcome, Err(Error::Tls(_))),
        "expected a tls error, got {:?}",
        outcome.map(|_| "a channel")
    );
    Ok(())
}

// --- replay cache --------------------------------------------------------------------

fn nonce(value: u8) -> [u8; 32] {
    [value; 32]
}

fn is_replay(result: crate::Result<()>) -> bool {
    matches!(result, Err(Error::Replay))
}

#[test]
fn evicting_for_one_client_forgets_only_that_clients_oldest_entry() -> TestResult {
    let profile = test_profile()?.with_replay_cache(8, 2, ReplayOverflow::EvictOldest)?;
    let cache = ReplayCache::for_profile(&profile);
    let (a, b) = (client_id()?, PeerId::new("client-b")?);
    cache.commit(&a, &nonce(1), 0)?;
    cache.commit(&b, &nonce(9), 0)?;
    cache.commit(&a, &nonce(2), 0)?;
    // The third entry of `a` pushes out its first one and nothing else.
    cache.commit(&a, &nonce(3), 0)?;
    ensure!(cache.check(&a, &nonce(1), 0).is_ok(), "the oldest was kept");
    ensure!(
        is_replay(cache.check(&a, &nonce(2), 0)),
        "a newer entry of the same client was forgotten"
    );
    ensure!(
        is_replay(cache.check(&a, &nonce(3), 0)),
        "the new entry is missing"
    );
    ensure!(
        is_replay(cache.check(&b, &nonce(9), 0)),
        "another client's entry was forgotten"
    );
    ensure!(cache.live_entries(0) == 3, "live entries");

    // A client that keeps running into its quota leaves no growing trail.
    for round in 4..=250u8 {
        cache.commit(&a, &nonce(round), 0)?;
        ensure!(
            cache.live_entries(0) == 3,
            "round {round}: live entries {}",
            cache.live_entries(0)
        );
        ensure!(
            cache.order_len() <= 2 * 8 + 1,
            "round {round}: the eviction trail grew to {} records",
            cache.order_len()
        );
    }
    ensure!(
        is_replay(cache.check(&b, &nonce(9), 0)),
        "another client's entry was lost on the way"
    );
    Ok(())
}

/// An entry that was evicted and recorded again must live for its full
/// window: the stale record of its first life must not take it along.
#[test]
fn a_stale_record_does_not_expire_the_entry_recorded_again() -> TestResult {
    // Default freshness: 30 s skew, so 61 s retention.
    let profile = test_profile()?.with_replay_cache(8, 1, ReplayOverflow::EvictOldest)?;
    let cache = ReplayCache::for_profile(&profile);
    let a = client_id()?;
    cache.commit(&a, &nonce(1), 0)?; // expires at 61 000
    cache.commit(&a, &nonce(2), 10)?; // evicts nonce 1
    cache.commit(&a, &nonce(1), 20)?; // evicts nonce 2; nonce 1 lives until 61 020
    ensure!(
        is_replay(cache.check(&a, &nonce(1), 61_005)),
        "the entry expired with the record of its first life"
    );
    ensure!(cache.live_entries(61_005) == 1, "live entries");
    ensure!(
        cache.check(&a, &nonce(1), 61_021).is_ok(),
        "the entry outlived its window"
    );
    ensure!(cache.live_entries(61_021) == 0, "live entries at the end");
    Ok(())
}

/// Evicting the oldest entry of the whole cache skips records that were
/// already evicted through a client's quota.
#[test]
fn evicting_for_the_whole_cache_skips_stale_records() -> TestResult {
    let profile = test_profile()?.with_replay_cache(2, 1, ReplayOverflow::EvictOldest)?;
    let cache = ReplayCache::for_profile(&profile);
    let (a, b, c) = (
        client_id()?,
        PeerId::new("client-b")?,
        PeerId::new("client-c")?,
    );
    cache.commit(&a, &nonce(1), 0)?;
    cache.commit(&a, &nonce(2), 0)?; // evicts (a, 1): a stale record stays
    cache.commit(&b, &nonce(1), 0)?; // the cache is full: (a, 2), (b, 1)
    cache.commit(&c, &nonce(1), 0)?; // must evict (a, 2), the oldest live one
    ensure!(cache.live_entries(0) == 2, "live entries");
    ensure!(
        cache.check(&a, &nonce(2), 0).is_ok(),
        "(a, 2) was not evicted"
    );
    ensure!(is_replay(cache.check(&b, &nonce(1), 0)), "(b, 1) was lost");
    ensure!(
        is_replay(cache.check(&c, &nonce(1), 0)),
        "(c, 1) is missing"
    );
    Ok(())
}

#[test]
fn a_full_quota_fails_closed_and_drains_when_entries_expire() -> TestResult {
    let profile = test_profile()?.with_replay_cache(8, 2, ReplayOverflow::FailClosed)?;
    let cache = ReplayCache::for_profile(&profile);
    let (a, b) = (client_id()?, PeerId::new("client-b")?);
    cache.commit(&a, &nonce(1), 0)?;
    cache.commit(&a, &nonce(2), 1_000)?;
    ensure!(
        matches!(
            cache.commit(&a, &nonce(3), 2_000),
            Err(Error::ReplayCacheFull)
        ),
        "the quota was not enforced"
    );
    ensure!(
        cache.commit(&b, &nonce(3), 2_000).is_ok(),
        "another client was locked out"
    );
    // The first entry of `a` expires at 61 000: one place is free again.
    cache.commit(&a, &nonce(3), 61_000)?;
    ensure!(
        matches!(
            cache.commit(&a, &nonce(4), 61_000),
            Err(Error::ReplayCacheFull)
        ),
        "the quota was not enforced after an expiry"
    );
    Ok(())
}

// --- frame writer against the fixed vectors -------------------------------------------

fn unhex(text: &str) -> Result<Vec<u8>, TestError> {
    ensure_hex(text)?;
    (0..text.len())
        .step_by(2)
        .map(|at| {
            text.get(at..at + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(|| TestError(format!("not a hex string: {text:?}")))
        })
        .collect()
}

fn ensure_hex(text: &str) -> TestResult {
    ensure!(
        text.is_ascii() && text.len().is_multiple_of(2),
        "not a hex string: {text:?}"
    );
    Ok(())
}

/// The crate's frame writer produces exactly the `client_hello_frame` of
/// every vector case that has one, and the frame reader gives the payload
/// back. Same rule as `tests/vectors.rs`: a missing vector file is a
/// failure unless `CG_TLS_ALLOW_MISSING_VECTORS` is set.
#[test]
fn frame_writer_matches_the_vectors() -> TestResult {
    let dir = match std::env::var_os("CG_TLS_VECTORS_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors"),
    };
    let path = dir.join("proof_vectors.json");
    let raw = match std::fs::read(&path) {
        Ok(raw) => raw,
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                && std::env::var_os("CG_TLS_ALLOW_MISSING_VECTORS").is_some() =>
        {
            eprintln!(
                "SKIPPED: {} does not exist and CG_TLS_ALLOW_MISSING_VECTORS is set",
                path.display()
            );
            return Ok(());
        }
        Err(error) => {
            return Err(TestError(format!(
                "cannot read {} ({error}). The fixed vectors are required; set \
                 CG_TLS_ALLOW_MISSING_VECTORS=1 only to skip them on purpose",
                path.display()
            )));
        }
    };
    let document: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|error| TestError(format!("{} is not JSON: {error}", path.display())))?;
    let cases = document
        .get("cases")
        .and_then(serde_json::Value::as_array)
        .ok_or("the vector file has no \"cases\" array")?;
    let cap = test_profile()?.limits().max_frame_len();
    let mut checked = 0usize;
    for (index, case) in cases.iter().enumerate() {
        let field = |name: &str| case.get(name).and_then(serde_json::Value::as_str);
        let (Some(payload), Some(frame)) = (field("client_hello"), field("client_hello_frame"))
        else {
            continue;
        };
        let (payload, frame) = (unhex(payload)?, unhex(frame)?);
        let mut written = Vec::new();
        write_frame(&mut written, &payload, cap)?;
        ensure!(
            written == frame,
            "case {index}: the frame writer differs from client_hello_frame"
        );
        let mut wire = frame.as_slice();
        let read = read_frame(&mut wire, cap)?;
        ensure!(
            read == payload && wire.is_empty(),
            "case {index}: the frame reader differs"
        );
        checked += 1;
    }
    ensure!(
        checked > 0,
        "no vector case has a client_hello_frame; the test proved nothing"
    );
    eprintln!("checked {checked} frame(s)");
    Ok(())
}

// --- async: the error of a failed handshake survives a peer that takes no close --------

#[cfg(feature = "tokio")]
mod with_tokio {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf};
    use tokio_rustls::TlsConnector;

    use super::super::support::{endpoint_pair, ensure, server_id, test_profile, TestResult};
    use super::{ensure_no_tls_library_type, UNDECRYPTABLE_RECORD};
    use crate::{tls, tokio_io, Error};

    /// A duplex end whose writes can be made to hang for ever, and into
    /// whose read side bytes can be injected.
    struct Tampered {
        inner: DuplexStream,
        stall_writes: Arc<AtomicBool>,
        inject: Arc<Mutex<Vec<u8>>>,
    }

    impl Tampered {
        fn new(inner: DuplexStream) -> Self {
            Self {
                inner,
                stall_writes: Arc::default(),
                inject: Arc::default(),
            }
        }
    }

    impl AsyncRead for Tampered {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let injected = {
                let mut inject = self.inject.lock().unwrap_or_else(PoisonError::into_inner);
                let count = inject.len().min(buf.remaining());
                inject.drain(..count).collect::<Vec<u8>>()
            };
            if !injected.is_empty() {
                buf.put_slice(&injected);
                return Poll::Ready(Ok(()));
            }
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Tampered {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.stall_writes.load(Ordering::SeqCst) {
                // Never ready and never woken: only a timer ends the wait.
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// The peer completes TLS, sends a proof frame that does not decode and
    /// then takes nothing more. The server's attempt to send the closing
    /// message hangs. The caller must still get the real error, and after
    /// the short closing bound, not `TimedOut` when the handshake timeout
    /// passes.
    #[tokio::test]
    async fn a_failed_proof_keeps_its_error_when_the_closing_message_hangs() -> TestResult {
        let profile = test_profile()?;
        let (_, server) = endpoint_pair(&profile)?;
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let carrier = Tampered::new(ours);
        let stall_writes = carrier.stall_writes.clone();

        let connector = TlsConnector::from(tls::client_config(&profile)?);
        let name = tls::server_name()?;
        let cap = profile.limits().max_frame_len();
        let peer = tokio::spawn(async move {
            let Ok(mut stream) = connector.connect(name, theirs).await else {
                return;
            };
            // From here on the server cannot write a byte any more. It has
            // nothing to write until it has read the frame below.
            stall_writes.store(true, Ordering::SeqCst);
            let _ = tokio_io::write_frame(&mut stream, &[0xff, 0xff, 0xff], cap).await;
            tokio::time::sleep(Duration::from_secs(60)).await;
        });

        let started = Instant::now();
        let outcome = server.accept_async(carrier, Duration::from_secs(20)).await;
        let elapsed = started.elapsed();
        peer.abort();
        ensure!(
            matches!(outcome, Err(Error::Malformed(_))),
            "expected the decoding error, got {:?}",
            outcome.map(|_| "a channel")
        );
        ensure!(
            elapsed < Duration::from_secs(10),
            "the error took {elapsed:?}: the closing message was not bounded on its own"
        );
        Ok(())
    }

    #[tokio::test]
    async fn async_channel_read_errors_carry_no_tls_library_type() -> TestResult {
        let profile = test_profile()?;
        let (client, server) = endpoint_pair(&profile)?;
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let carrier = Tampered::new(ours);
        let inject = carrier.inject.clone();
        let serving =
            tokio::spawn(async move { server.accept_async(theirs, Duration::from_secs(20)).await });
        let mut channel = client
            .connect_async(carrier, &server_id()?, Duration::from_secs(20))
            .await?;
        let _server_channel = serving
            .await
            .map_err(|error| format!("server task: {error}"))??;
        inject
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(&UNDECRYPTABLE_RECORD);
        let mut buffer = [0u8; 16];
        match channel.read(&mut buffer).await {
            Err(error) => ensure_no_tls_library_type(&error),
            Ok(count) => Err(format!("the forged record was read as {count} byte(s)").into()),
        }
    }
}

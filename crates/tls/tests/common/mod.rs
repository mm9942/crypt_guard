//! Shared helpers of the integration tests (public API only).
#![allow(dead_code)]

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use crypt_guard_tls::{
    Endpoint, Error, Freshness, PeerId, PeerVerifier, PinnedPeers, Profile, SeedSigner, SignError,
    Transcript, VerifyError,
};

/// Error type of the tests: they return `Result` instead of unwrapping.
pub struct TestError(pub String);

impl fmt::Debug for TestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<Error> for TestError {
    fn from(error: Error) -> Self {
        Self(format!("crypt_guard_tls: {error}"))
    }
}

impl From<SignError> for TestError {
    fn from(error: SignError) -> Self {
        Self(error.to_string())
    }
}

impl From<io::Error> for TestError {
    fn from(error: io::Error) -> Self {
        Self(format!("io: {error}"))
    }
}

impl From<&str> for TestError {
    fn from(message: &str) -> Self {
        Self(message.to_owned())
    }
}

impl From<String> for TestError {
    fn from(message: String) -> Self {
        Self(message)
    }
}

pub type TestResult = Result<(), TestError>;

/// Fails the test with a message unless the condition holds.
macro_rules! ensure {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return Err($crate::common::TestError(format!($($arg)+)));
        }
    };
}

/// Joins a test thread; a panic in it fails the test.
pub fn join<T>(handle: std::thread::JoinHandle<T>) -> Result<T, TestError> {
    handle
        .join()
        .map_err(|_| TestError::from("test thread panicked"))
}

// --- blocking in-memory duplex pipe ---------------------------------------------

#[derive(Default)]
struct Half {
    state: Mutex<(VecDeque<u8>, bool)>,
    ready: Condvar,
}

impl Half {
    fn close(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.1 = true;
        self.ready.notify_all();
    }
}

/// One end of a blocking in-memory duplex pipe. `read` blocks until data
/// arrives or the other end is dropped (then it returns `Ok(0)`).
pub struct PipeEnd {
    incoming: Arc<Half>,
    outgoing: Arc<Half>,
}

/// A connected pair of pipe ends.
pub fn pipe() -> (PipeEnd, PipeEnd) {
    let a_to_b = Arc::new(Half::default());
    let b_to_a = Arc::new(Half::default());
    (
        PipeEnd {
            incoming: b_to_a.clone(),
            outgoing: a_to_b.clone(),
        },
        PipeEnd {
            incoming: a_to_b,
            outgoing: b_to_a,
        },
    )
}

impl Read for PipeEnd {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut state = self
            .incoming
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while state.0.is_empty() && !state.1 {
            state = self
                .incoming
                .ready
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        let mut count = 0;
        for slot in buf.iter_mut() {
            match state.0.pop_front() {
                Some(byte) => {
                    *slot = byte;
                    count += 1;
                }
                None => break,
            }
        }
        Ok(count)
    }
}

impl Write for PipeEnd {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut state = self
            .outgoing
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.1 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        state.0.extend(buf.iter().copied());
        self.outgoing.ready.notify_all();
        Ok(buf.len())
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        let mut total = 0;
        for buf in bufs {
            total += self.write(buf)?;
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        self.incoming.close();
        self.outgoing.close();
    }
}

// --- fixtures ----------------------------------------------------------------------

pub const CLIENT_SEED: [u8; 32] = [1; 32];
pub const SERVER_SEED: [u8; 32] = [2; 32];

pub fn test_profile() -> Result<Profile, TestError> {
    Ok(Profile::for_application(
        "crypt-guard-tls/integration-tests",
        Freshness::DEFAULT,
    )?)
}

pub fn client_id() -> Result<PeerId, TestError> {
    Ok(PeerId::new("client-a")?)
}

pub fn server_id() -> Result<PeerId, TestError> {
    Ok(PeerId::new("server-b")?)
}

/// Pins of the client (knows the server) and of the server (knows the
/// client), for the two test seeds.
pub fn pins() -> Result<(Arc<PinnedPeers>, Arc<PinnedPeers>), TestError> {
    let client_pins = PinnedPeers::new();
    client_pins.pin(
        server_id()?,
        &SeedSigner::from_seed(&SERVER_SEED)?.public_key(),
    )?;
    let server_pins = PinnedPeers::new();
    server_pins.pin(
        client_id()?,
        &SeedSigner::from_seed(&CLIENT_SEED)?.public_key(),
    )?;
    Ok((Arc::new(client_pins), Arc::new(server_pins)))
}

/// A client endpoint (`client-a`) and a server endpoint (`server-b`) that
/// pin each other.
pub fn endpoint_pair(profile: &Profile) -> Result<(Endpoint, Endpoint), TestError> {
    let (client_pins, server_pins) = pins()?;
    let client = Endpoint::new(
        profile.clone(),
        client_id()?,
        Arc::new(SeedSigner::from_seed(&CLIENT_SEED)?),
        client_pins,
    )?;
    let server = Endpoint::new(
        profile.clone(),
        server_id()?,
        Arc::new(SeedSigner::from_seed(&SERVER_SEED)?),
        server_pins,
    )?;
    Ok((client, server))
}

/// A verifier that accepts every signature and remembers the transcripts
/// it was shown. Only for tests of encodings and of what an attacker could
/// do if a verifier were this careless.
#[derive(Default)]
pub struct AcceptAll {
    pub seen: Mutex<Vec<Vec<u8>>>,
}

impl PeerVerifier for AcceptAll {
    fn verify(
        &self,
        _peer: &PeerId,
        transcript: &Transcript,
        _signature: &[u8],
    ) -> Result<(), VerifyError> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(transcript.as_bytes().to_vec());
        Ok(())
    }
}

impl AcceptAll {
    pub fn last(&self) -> Option<Vec<u8>> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last()
            .cloned()
    }
}

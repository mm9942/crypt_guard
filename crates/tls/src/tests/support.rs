//! Shared helpers of the in-crate tests.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use crate::{Endpoint, Error, Freshness, PeerId, PinnedPeers, Profile, SeedSigner};

/// Error type of the tests: they return `Result` instead of unwrapping.
pub(crate) struct TestError(pub(crate) String);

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

impl From<crate::SignError> for TestError {
    fn from(error: crate::SignError) -> Self {
        Self(error.to_string())
    }
}

impl From<io::Error> for TestError {
    fn from(error: io::Error) -> Self {
        Self(format!("io: {error}"))
    }
}

impl From<rustls::Error> for TestError {
    fn from(error: rustls::Error) -> Self {
        Self(format!("rustls: {error}"))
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

pub(crate) type TestResult = Result<(), TestError>;

/// Fails the test with a message unless the condition holds.
macro_rules! ensure {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return Err($crate::tests::support::TestError(format!($($arg)+)));
        }
    };
}
pub(crate) use ensure;

/// Joins a test thread; a panic in it fails the test.
pub(crate) fn join<T>(handle: std::thread::JoinHandle<T>) -> Result<T, TestError> {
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
pub(crate) struct PipeEnd {
    incoming: Arc<Half>,
    outgoing: Arc<Half>,
}

/// A connected pair of pipe ends.
pub(crate) fn pipe() -> (PipeEnd, PipeEnd) {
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

// --- endpoints --------------------------------------------------------------------

pub(crate) fn test_profile() -> Result<Profile, TestError> {
    Ok(Profile::for_application(
        "crypt-guard-tls/in-crate-tests",
        Freshness::DEFAULT,
    )?)
}

pub(crate) fn client_id() -> Result<PeerId, TestError> {
    Ok(PeerId::new("client-a")?)
}

pub(crate) fn server_id() -> Result<PeerId, TestError> {
    Ok(PeerId::new("server-b")?)
}

/// A client endpoint (`client-a`, seed 1) and a server endpoint
/// (`server-b`, seed 2) that pin each other.
pub(crate) fn endpoint_pair(profile: &Profile) -> Result<(Endpoint, Endpoint), TestError> {
    let client_key = SeedSigner::from_seed(&[1; 32])?;
    let server_key = SeedSigner::from_seed(&[2; 32])?;
    let client_pins = PinnedPeers::new();
    client_pins.pin(server_id()?, &server_key.public_key())?;
    let server_pins = PinnedPeers::new();
    server_pins.pin(client_id()?, &client_key.public_key())?;
    let client = Endpoint::new(
        profile.clone(),
        client_id()?,
        Arc::new(client_key),
        Arc::new(client_pins),
    )?;
    let server = Endpoint::new(
        profile.clone(),
        server_id()?,
        Arc::new(server_key),
        Arc::new(server_pins),
    )?;
    Ok((client, server))
}

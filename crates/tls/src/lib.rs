//! # crypt_guard_tls
//!
//! Post-quantum transport for two endpoints that already know each other's
//! public key: a TLS 1.3 session with the hybrid key exchange
//! `X25519MLKEM768` (rustls with the aws-lc-rs provider), followed by a
//! mutual ML-DSA-65 proof that is bound to that exact TLS session.
//!
//! **Status: unreviewed. No external security audit has taken place.** The
//! crate is not published and its wire format is not yet covered by the
//! workspace's stability promise. Every statement below is a design goal
//! backed by tests, not by an audit.
//!
//! ## What a [`Channel`] proves
//!
//! When [`Endpoint::connect`] or [`Endpoint::accept`] returns a channel:
//!
//! * the bytes travel in TLS 1.3 with `X25519MLKEM768` as the only offered
//!   and accepted key-exchange group, AES-256-GCM or ChaCha20-Poly1305, a
//!   full handshake (no resumption, no tickets, no 0-RTT) and the
//!   configured ALPN; all of this is checked after the handshake;
//! * the peer holds the ML-DSA-65 private key that the local
//!   [`PeerVerifier`] accepts for [`Channel::peer`], and it signed a
//!   transcript containing both identifiers, both nonces, both timestamps,
//!   its role and the TLS exporter value of **this** session;
//! * the peer saw the same from this side.
//!
//! The TLS key of the server (a throwaway Ed25519 raw public key) is *not*
//! trusted and need not be: an attacker who terminates TLS towards both
//! endpoints ends up with two different TLS sessions and two different
//! exporter values, so a signature made on one leg does not verify on the
//! other. This is an argument, not a formal proof.
//!
//! ## Six types
//!
//! [`Profile`] (what both sides agree on), [`PeerId`] (a name),
//! [`SeedSigner`] (the local key), [`PinnedPeers`] (the accepted peers),
//! [`Endpoint`] (the configuration) and [`Channel`] (the result).
//!
//! ```
//! use std::net::{TcpListener, TcpStream};
//! use std::io::{Read, Write};
//! use std::sync::Arc;
//! use std::time::{Duration, Instant};
//! use crypt_guard_tls::{Endpoint, Freshness, PeerId, PinnedPeers, Profile, SeedSigner};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let profile = Profile::for_application("example.org/doc-test", Freshness::DEFAULT)?;
//! let (alice, bob) = (PeerId::new("alice")?, PeerId::new("bob")?);
//! // Test seeds. Real programs use `SeedSigner::generate_seed()` once and
//! // store the seed where secrets belong.
//! let alice_key = SeedSigner::from_seed(&[1; 32])?;
//! let bob_key = SeedSigner::from_seed(&[2; 32])?;
//!
//! // Each side pins the other's public key (exchanged over a channel you
//! // trust: a pairing code, a QR code, a compared fingerprint).
//! let alice_pins = PinnedPeers::new();
//! alice_pins.pin(bob.clone(), &bob_key.public_key())?;
//! let bob_pins = PinnedPeers::new();
//! bob_pins.pin(alice.clone(), &alice_key.public_key())?;
//!
//! let server = Endpoint::new(profile.clone(), bob.clone(), Arc::new(bob_key), Arc::new(bob_pins))?;
//! let client = Endpoint::new(profile, alice.clone(), Arc::new(alice_key), Arc::new(alice_pins))?;
//!
//! let listener = TcpListener::bind("127.0.0.1:0")?;
//! let address = listener.local_addr()?;
//! let serving = std::thread::spawn(move || -> Result<(), crypt_guard_tls::Error> {
//!     let (socket, _) = listener.accept().map_err(crypt_guard_tls::Error::Io)?;
//!     let mut channel = server.accept(socket, Some(Instant::now() + Duration::from_secs(10)))?;
//!     let mut message = [0u8; 5];
//!     channel.read_exact(&mut message).map_err(crypt_guard_tls::Error::Io)?;
//!     channel.write_all(&message).map_err(crypt_guard_tls::Error::Io)?;
//!     channel.flush().map_err(crypt_guard_tls::Error::Io)
//! });
//!
//! let socket = TcpStream::connect(address)?;
//! // The deadline is checked between I/O calls; the socket timeouts end a
//! // call that is already blocked.
//! socket.set_read_timeout(Some(Duration::from_secs(10)))?;
//! socket.set_write_timeout(Some(Duration::from_secs(10)))?;
//! let mut channel = client.connect(socket, &bob, Some(Instant::now() + Duration::from_secs(10)))?;
//! assert_eq!(channel.peer(), &bob);
//! channel.write_all(b"hello")?;
//! channel.flush()?;
//! let mut echo = [0u8; 5];
//! channel.read_exact(&mut echo)?;
//! assert_eq!(&echo, b"hello");
//! serving.join().map_err(|_| "server thread panicked")??;
//! # Ok(())
//! # }
//! ```
//!
//! ## Wire format
//!
//! After the TLS handshake both sides derive
//! `binding = TLS-Exporter(label, context, 32)` and exchange four frames
//! (`u32` big-endian length, then the payload; at most 16 KiB by default):
//! see [`proof::messages`] for the messages and [`Transcript`] for the
//! signed bytes. Every frame is flushed; a reader consumes exactly one
//! frame; frames above the cap are refused on read and on write; a clean
//! end of stream before a length prefix is [`Error::RejectedByPeer`], inside
//! a frame it is a truncation. There is no error message on the wire: on any
//! failure the connection is closed and the reason stays local.
//!
//! ## No application data before the proof
//!
//! Only [`Channel`] (and `AsyncChannel` with the `tokio` feature) can read
//! or write application data, and a channel is only ever returned after the
//! proof completed. No type that exists earlier implements `Read` or
//! `Write`. The following do not compile:
//!
//! ```compile_fail,E0277
//! fn application_io<T: std::io::Read + std::io::Write>() {}
//! application_io::<crypt_guard_tls::Endpoint>();
//! ```
//!
//! ```compile_fail,E0277
//! fn application_io<T: std::io::Read + std::io::Write>() {}
//! application_io::<crypt_guard_tls::proof::ClientProof>();
//! ```
//!
//! ```compile_fail,E0277
//! fn application_io<T: std::io::Read + std::io::Write>() {}
//! application_io::<crypt_guard_tls::proof::ClientSignRequest>();
//! ```
//!
//! ```compile_fail,E0277
//! fn application_io<T: std::io::Read + std::io::Write>() {}
//! application_io::<crypt_guard_tls::proof::ClientAwaitAccept>();
//! ```
//!
//! ```compile_fail,E0277
//! fn application_io<T: std::io::Read + std::io::Write>() {}
//! application_io::<crypt_guard_tls::proof::ServerSignRequest>();
//! ```
//!
//! ```compile_fail,E0277
//! fn application_io<T: std::io::Read + std::io::Write>() {}
//! application_io::<crypt_guard_tls::proof::ServerAwaitFinish>();
//! ```
//!
//! ```compile_fail,E0277
//! fn application_io<T: std::io::Read + std::io::Write>() {}
//! application_io::<crypt_guard_tls::Profile>();
//! ```
//!
//! ```compile_fail,E0277
//! fn application_io<T: std::io::Read + std::io::Write>() {}
//! application_io::<crypt_guard_tls::SeedSigner>();
//! ```
//!
//! ```compile_fail,E0277
//! fn application_io<T: std::io::Read + std::io::Write>() {}
//! application_io::<crypt_guard_tls::PinnedPeers>();
//! ```
//!
//! A transcript cannot be built from raw bytes, and a channel cannot be
//! built at all from outside the crate:
//!
//! ```compile_fail,E0451
//! let forged = crypt_guard_tls::Transcript { bytes: Default::default(), domain_len: 0, role: crypt_guard_tls::Role::Client };
//! ```
//!
//! ```compile_fail,E0277
//! let forged = crypt_guard_tls::Transcript::from(vec![1u8, 2, 3]);
//! ```
//!
//! ```compile_fail,E0624
//! let forge = crypt_guard_tls::Channel::<std::net::TcpStream>::new;
//! ```
//!
//! The same check with the one type that is allowed to do application I/O
//! compiles, which shows the checks above test what they claim:
//!
//! ```
//! fn application_io<T: std::io::Read + std::io::Write>() {}
//! application_io::<crypt_guard_tls::Channel<std::net::TcpStream>>();
//! ```
//!
//! ## Limits (read these)
//!
//! * **No external audit.**
//! * **The client names itself before the server is authenticated.** The
//!   first proof message carries the client identifier, the intended
//!   server identifier and the client clock inside TLS but before the
//!   server proved anything. An active attacker who terminates TLS learns
//!   them. A prober can confirm a server identifier, test whether a client
//!   identifier is known, and obtains a server signature over the
//!   identifier it claimed. Use opaque identifiers where this matters.
//! * **The server signs for unauthenticated peers.** Anyone who names a
//!   known client makes the server perform one signature. Deadlines,
//!   [`Endpoint::with_max_pending_accepts`] and
//!   [`Endpoint::with_admission`] bound this; they do not remove it.
//! * **Signature security rests on ML-DSA-65 alone**; there is no classical
//!   signature alongside it. The key exchange is hybrid.
//! * **First contact needs an authentic channel.** Keys are pinned
//!   explicitly; there is no certificate authority and no trust on first
//!   use.
//! * **No metadata protection, no anonymity, no deniability**; no
//!   protection on a compromised endpoint; any on-path party can drop
//!   traffic.
//! * **Side channels** depend on aws-lc-rs and rustls; nothing here adds or
//!   verifies constant-time behaviour beyond them.
//! * A ServerHello naming a group that was not offered and a forged
//!   pre-shared key cannot be produced without a second TLS stack; for
//!   those cases this crate relies on rustls and has no test of its own.
//! * A blocking carrier cannot be interrupted by the library: the deadline
//!   is checked before every read and write, so set read and write
//!   timeouts on the socket as well. The blocking functions need a
//!   blocking carrier (a non-blocking socket ends in [`Error::TimedOut`]).
//! * Dropping a channel without [`Channel::close`] looks like a cut
//!   connection to the peer (`UnexpectedEof` on its next read).
//! * The TLS exporter value is kept in memory that is wiped on drop inside
//!   this crate, as far as the crate holds it; that is best effort, not a
//!   guarantee about every copy.
//!
//! ## Features
//!
//! * `tokio`: `Endpoint::connect_async` / `accept_async` over any
//!   `tokio::io::AsyncRead + AsyncWrite + Unpin`, with a required timeout,
//!   `AsyncChannel`, and `AsyncProofSigner` for keys in a remote service.
//!   The runtime must have its time driver enabled; without it the async
//!   functions panic inside tokio.
//!
//! This crate needs a C compiler (aws-lc-rs); it is the one deliberate
//! exception to the pure-Rust rule of the CryptGuard workspace (DEC-102).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::print_stdout,
        clippy::print_stderr,
        clippy::dbg_macro
    )
)]

mod channel;
mod endpoint;
mod error;
mod peer;
mod profile;
pub mod proof;
mod signer;
mod tls;
#[cfg(feature = "tokio")]
mod tokio_io;

#[cfg(test)]
mod tests;

pub use crate::channel::Channel;
pub use crate::endpoint::{AdmissionHook, Endpoint};
pub use crate::error::{Error, Result, SignError, TlsError, VerifyError};
pub use crate::peer::PeerId;
pub use crate::profile::{
    Freshness, Limits, Profile, ProfileBuilder, ReplayOverflow, BINDING_LEN,
    ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN, ML_DSA_SEED_LEN, NONCE_LEN,
};
pub use crate::proof::{ReplayCache, Role, Transcript};
pub use crate::signer::{PeerVerifier, PinnedPeers, ProofSigner, SeedSigner, SignerFn};
#[cfg(feature = "tokio")]
pub use crate::tokio_io::{AsyncChannel, AsyncProofSigner, SignFuture};

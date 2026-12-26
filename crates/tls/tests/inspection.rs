//! Additional tests added by the independent inspection of the crate,
//! through the public API only: identifier length edges end to end,
//! signatures of the wrong length, signatures over a transcript that
//! differs only in the order of the nonces or only in the role, and what a
//! peer sees when a channel is dropped instead of closed.

#[macro_use]
mod common;

use std::io::{Read, Write};
use std::sync::Arc;

use common::{
    client_id, endpoint_pair, join, pins, pipe, server_id, test_profile, TestError, TestResult,
    CLIENT_SEED, SERVER_SEED,
};
use crypt_guard_tls::proof::messages::{ClientFinish, ClientHello, ServerAccept, ServerHello};
use crypt_guard_tls::proof::{ClientProof, ServerProof};
use crypt_guard_tls::{
    Endpoint, Error, PeerId, PinnedPeers, Profile, ProofSigner, ReplayCache, SeedSigner, SignerFn,
    Transcript, ML_DSA_65_SIGNATURE_LEN,
};

const NOW: u64 = 1_700_000_000_000;
const BINDING: [u8; 32] = [0x11; 32];
const NONCE_X: [u8; 32] = [0x3C; 32];
const NONCE_Y: [u8; 32] = [0xC3; 32];

/// What the client and what the server got out of one handshake.
type Outcomes = (Result<PeerId, Error>, Result<PeerId, Error>);

/// One handshake over an in-memory pipe; each side reports the peer it
/// authenticated.
fn handshake(client: &Endpoint, server: &Endpoint, dial: &PeerId) -> Result<Outcomes, TestError> {
    let (client_io, server_io) = pipe();
    let server = server.clone();
    let serving = std::thread::spawn(move || {
        server
            .accept(server_io, None)
            .map(|channel| channel.peer().clone())
    });
    let client_result = client
        .connect(client_io, dial, None)
        .map(|channel| channel.peer().clone());
    let server_result = join(serving)?;
    Ok((client_result, server_result))
}

/// Two endpoints with the given identifiers that pin each other.
fn endpoints_named(
    profile: &Profile,
    client: &PeerId,
    server: &PeerId,
) -> Result<(Endpoint, Endpoint), TestError> {
    let client_key = SeedSigner::from_seed(&CLIENT_SEED)?;
    let server_key = SeedSigner::from_seed(&SERVER_SEED)?;
    let client_pins = PinnedPeers::new();
    client_pins.pin(server.clone(), &server_key.public_key())?;
    let server_pins = PinnedPeers::new();
    server_pins.pin(client.clone(), &client_key.public_key())?;
    Ok((
        Endpoint::new(
            profile.clone(),
            client.clone(),
            Arc::new(client_key),
            Arc::new(client_pins),
        )?,
        Endpoint::new(
            profile.clone(),
            server.clone(),
            Arc::new(server_key),
            Arc::new(server_pins),
        )?,
    ))
}

#[test]
fn identifiers_of_exactly_the_cap_work_end_to_end_and_one_byte_more_is_refused() -> TestResult {
    let profile = test_profile()?;
    ensure!(
        profile.limits().max_peer_id_len() == 256,
        "default identifier cap is {}",
        profile.limits().max_peer_id_len()
    );
    // 256 bytes of ASCII, and 256 bytes made of 128 two-byte characters.
    let client = PeerId::new(&"c".repeat(256))?;
    let server = PeerId::new(&"\u{e9}".repeat(128))?;
    ensure!(server.as_bytes().len() == 256, "two-byte identifier length");
    let (client_end, server_end) = endpoints_named(&profile, &client, &server)?;
    let (client_result, server_result) = handshake(&client_end, &server_end, &server)?;
    ensure!(
        matches!(&client_result, Ok(peer) if peer == &server),
        "client with 256-byte identifiers: {client_result:?}"
    );
    ensure!(
        matches!(&server_result, Ok(peer) if peer == &client),
        "server with 256-byte identifiers: {server_result:?}"
    );

    // Dialling a 257-byte identifier is refused before a byte is sent.
    let too_long = PeerId::new(&"s".repeat(257))?;
    let (client_io, mut server_io) = pipe();
    let result = client_end.connect(client_io, &too_long, None);
    ensure!(
        matches!(result, Err(Error::InvalidPeerId(_))),
        "dialling a 257-byte identifier: {:?}",
        result.map(|_| "a channel")
    );
    let mut sent = Vec::new();
    server_io.read_to_end(&mut sent)?;
    ensure!(
        sent.is_empty(),
        "{} bytes were sent before the identifier was refused",
        sent.len()
    );
    Ok(())
}

/// A signer that signs honestly and then cuts or pads the signature.
fn resizing_signer(seed: &[u8; 32], len: usize) -> Result<Arc<dyn ProofSigner>, TestError> {
    let key = SeedSigner::from_seed(seed)?;
    Ok(Arc::new(SignerFn::new(move |transcript: &Transcript| {
        let mut signature = key.sign(transcript)?;
        signature.resize(len, 0xAA);
        Ok(signature)
    })))
}

#[test]
fn signatures_of_the_wrong_length_are_refused() -> TestResult {
    let profile = test_profile()?;
    let cap = profile.limits().max_signature_len();
    ensure!(cap == 8192, "default signature cap is {cap}");
    let (client_pins, server_pins) = pins()?;
    let (honest_client, honest_server) = endpoint_pair(&profile)?;

    // Lengths the wire format can carry: the peer must refuse them.
    for len in [
        0,
        1,
        ML_DSA_65_SIGNATURE_LEN - 1,
        ML_DSA_65_SIGNATURE_LEN + 1,
        cap,
    ] {
        let client = Endpoint::new(
            profile.clone(),
            client_id()?,
            resizing_signer(&CLIENT_SEED, len)?,
            client_pins.clone(),
        )?;
        let (client_result, server_result) = handshake(&client, &honest_server, &server_id()?)?;
        ensure!(
            matches!(server_result, Err(Error::PeerRejected)),
            "client signature of {len} bytes, server: {server_result:?}"
        );
        ensure!(
            matches!(client_result, Err(Error::RejectedByPeer)),
            "client signature of {len} bytes, client: {client_result:?}"
        );

        let server = Endpoint::new(
            profile.clone(),
            server_id()?,
            resizing_signer(&SERVER_SEED, len)?,
            server_pins.clone(),
        )?;
        let (client_result, server_result) = handshake(&honest_client, &server, &server_id()?)?;
        ensure!(
            matches!(client_result, Err(Error::PeerRejected)),
            "server signature of {len} bytes, client: {client_result:?}"
        );
        ensure!(
            matches!(server_result, Err(Error::RejectedByPeer)),
            "server signature of {len} bytes, server: {server_result:?}"
        );
    }

    // One byte above the cap never leaves the signing side.
    let client = Endpoint::new(
        profile.clone(),
        client_id()?,
        resizing_signer(&CLIENT_SEED, cap + 1)?,
        client_pins,
    )?;
    let (client_result, server_result) = handshake(&client, &honest_server, &server_id()?)?;
    ensure!(
        matches!(client_result, Err(Error::Malformed(_))),
        "client signature above the cap, client: {client_result:?}"
    );
    ensure!(
        matches!(server_result, Err(Error::RejectedByPeer)),
        "client signature above the cap, server: {server_result:?}"
    );
    let server = Endpoint::new(
        profile.clone(),
        server_id()?,
        resizing_signer(&SERVER_SEED, cap + 1)?,
        server_pins,
    )?;
    let (client_result, server_result) = handshake(&honest_client, &server, &server_id()?)?;
    ensure!(
        matches!(server_result, Err(Error::Malformed(_))),
        "server signature above the cap, server: {server_result:?}"
    );
    ensure!(
        matches!(client_result, Err(Error::RejectedByPeer)),
        "server signature above the cap, client: {client_result:?}"
    );

    // Control: the same wrapper with the right length is accepted.
    let client = Endpoint::new(
        profile,
        client_id()?,
        resizing_signer(&CLIENT_SEED, ML_DSA_65_SIGNATURE_LEN)?,
        pins()?.0,
    )?;
    let (client_result, server_result) = handshake(&client, &honest_server, &server_id()?)?;
    ensure!(
        client_result.is_ok() && server_result.is_ok(),
        "control: {client_result:?} / {server_result:?}"
    );
    Ok(())
}

/// Everything one side of a sans-IO run needs.
struct Run {
    profile: Profile,
    client_key: SeedSigner,
    server_key: SeedSigner,
    client_pins: Arc<PinnedPeers>,
    server_pins: Arc<PinnedPeers>,
}

/// The four byte strings of one run that an attacker could move around.
struct Captured {
    server_signature: Vec<u8>,
    client_signature: Vec<u8>,
    server_transcript: Vec<u8>,
    client_transcript: Vec<u8>,
}

impl Run {
    fn new() -> Result<Self, TestError> {
        let (client_pins, server_pins) = pins()?;
        Ok(Self {
            profile: test_profile()?,
            client_key: SeedSigner::from_seed(&CLIENT_SEED)?,
            server_key: SeedSigner::from_seed(&SERVER_SEED)?,
            client_pins,
            server_pins,
        })
    }

    /// An honest run with the given nonces; returns what was signed.
    fn honest(
        &self,
        client_nonce: [u8; 32],
        server_nonce: [u8; 32],
    ) -> Result<Captured, TestError> {
        let replay = ReplayCache::for_profile(&self.profile);
        let (client, hello) = ClientProof::start(
            &self.profile,
            &client_id()?,
            &server_id()?,
            BINDING,
            client_nonce,
            NOW,
        )?;
        let request = ServerProof::on_client_hello(
            &self.profile,
            &server_id()?,
            BINDING,
            &hello,
            server_nonce,
            NOW,
            &*self.server_pins,
            &replay,
            None,
        )?;
        let server_transcript = request.transcript().as_bytes().to_vec();
        let server_signature = self.server_key.sign(request.transcript())?;
        let (server, server_hello) = request.finish(server_signature.clone())?;
        let request = client.on_server_hello(&server_hello, &*self.client_pins, NOW)?;
        let client_transcript = request.transcript().as_bytes().to_vec();
        let client_signature = self.client_key.sign(request.transcript())?;
        let (client, finish) = request.finish(client_signature.clone())?;
        let (_, accept) = server.on_client_finish(&finish, &*self.server_pins, &replay, NOW)?;
        client.on_server_accept(&accept)?;
        Ok(Captured {
            server_signature,
            client_signature,
            server_transcript,
            client_transcript,
        })
    }
}

#[test]
fn a_signature_over_the_same_values_with_swapped_nonces_is_refused() -> TestResult {
    let run = Run::new()?;
    // Session B has the nonces of session A in the other order; everything
    // else (identifiers, binding, times, keys) is identical.
    let a = run.honest(NONCE_X, NONCE_Y)?;
    let b = run.honest(NONCE_Y, NONCE_X)?;
    ensure!(
        a.server_transcript != b.server_transcript && a.client_transcript != b.client_transcript,
        "swapping the nonces did not change the signed bytes"
    );
    ensure!(
        a.server_transcript.len() == b.server_transcript.len(),
        "the two transcripts differ in more than the order of the nonces"
    );

    let limits = run.profile.limits();
    let replay = ReplayCache::for_profile(&run.profile);
    let (client, hello) = ClientProof::start(
        &run.profile,
        &client_id()?,
        &server_id()?,
        BINDING,
        NONCE_X,
        NOW,
    )?;
    let request = ServerProof::on_client_hello(
        &run.profile,
        &server_id()?,
        BINDING,
        &hello,
        NONCE_Y,
        NOW,
        &*run.server_pins,
        &replay,
        None,
    )?;
    ensure!(
        request.transcript().as_bytes() == a.server_transcript.as_slice(),
        "session A is not reproducible"
    );

    // The server signature of B inside the ServerHello of A.
    let (server, forged_hello) = request.finish(b.server_signature.clone())?;
    ensure!(
        ServerHello::decode(&forged_hello, &limits)?.signature == b.server_signature,
        "the forged ServerHello does not carry the other signature"
    );
    ensure!(
        matches!(
            client.on_server_hello(&forged_hello, &*run.client_pins, NOW),
            Err(Error::PeerRejected)
        ),
        "the client accepted a server signature over swapped nonces"
    );

    // The client signature of B as the ClientFinish of A.
    let forged_finish = ClientFinish {
        signature: b.client_signature.clone(),
    }
    .encode(&limits)?;
    ensure!(
        matches!(
            server.on_client_finish(&forged_finish, &*run.server_pins, &replay, NOW),
            Err(Error::PeerRejected)
        ),
        "the server accepted a client signature over swapped nonces"
    );
    ensure!(
        replay.live_entries(NOW) == 0,
        "the refused finish was recorded in the replay cache"
    );
    Ok(())
}

#[test]
fn one_key_in_both_roles_is_still_separated_by_the_role_label() -> TestResult {
    // The worst case for role confusion: client and server sign with the
    // same key (two names, each pinned in a different store). The server's
    // own signature of this very session, sent back as ClientFinish, differs
    // from a valid one only in the role label.
    let profile = test_profile()?;
    let key = SeedSigner::from_seed(&CLIENT_SEED)?;
    let server_pins = PinnedPeers::new();
    server_pins.pin(client_id()?, &key.public_key())?;
    let client_pins = PinnedPeers::new();
    client_pins.pin(server_id()?, &key.public_key())?;
    let replay = ReplayCache::for_profile(&profile);
    let limits = profile.limits();

    let (client, hello) = ClientProof::start(
        &profile,
        &client_id()?,
        &server_id()?,
        BINDING,
        NONCE_X,
        NOW,
    )?;
    let request = ServerProof::on_client_hello(
        &profile,
        &server_id()?,
        BINDING,
        &hello,
        NONCE_Y,
        NOW,
        &server_pins,
        &replay,
        None,
    )?;
    let server_signature = key.sign(request.transcript())?;
    let (server, server_hello) = request.finish(server_signature.clone())?;
    let reflected = ClientFinish {
        signature: server_signature,
    }
    .encode(&limits)?;
    ensure!(
        matches!(
            server.on_client_finish(&reflected, &server_pins, &replay, NOW),
            Err(Error::PeerRejected)
        ),
        "the server accepted its own signature as the client's"
    );
    ensure!(
        replay.live_entries(NOW) == 0,
        "the refused finish was recorded in the replay cache"
    );

    // Control: with the same shared key the honest client signature is
    // accepted, so the refusal above is caused by the role label alone.
    let request = ServerProof::on_client_hello(
        &profile,
        &server_id()?,
        BINDING,
        &hello,
        NONCE_Y,
        NOW,
        &server_pins,
        &replay,
        None,
    )?;
    let signature = key.sign(request.transcript())?;
    let (server, _) = request.finish(signature)?;
    let request = client.on_server_hello(&server_hello, &client_pins, NOW)?;
    let signature = key.sign(request.transcript())?;
    let (_, finish) = request.finish(signature)?;
    let (peer, _) = server.on_client_finish(&finish, &server_pins, &replay, NOW)?;
    ensure!(peer == client_id()?, "control: authenticated {peer:?}");
    Ok(())
}

#[test]
fn a_dropped_channel_looks_like_a_truncation_and_a_closed_one_like_an_end() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    for close in [false, true] {
        let (client_io, server_io) = pipe();
        let acceptor = server.clone();
        let serving = std::thread::spawn(move || -> Result<std::io::Result<usize>, TestError> {
            let mut channel = acceptor.accept(server_io, None)?;
            let mut byte = [0u8; 1];
            channel.read_exact(&mut byte)?;
            // The client is gone after its one byte.
            Ok(channel.read(&mut byte))
        });
        let mut channel = client.connect(client_io, &server_id()?, None)?;
        channel.write_all(b"x")?;
        channel.flush()?;
        if close {
            channel.close()?;
        } else {
            drop(channel);
        }
        let seen = join(serving)??;
        if close {
            ensure!(matches!(seen, Ok(0)), "after close(): {seen:?}");
        } else {
            ensure!(
                matches!(&seen, Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof),
                "after drop: {seen:?}"
            );
        }
    }
    Ok(())
}

/// A small deterministic generator (xorshift64*), so a failure is
/// reproducible without any dependency.
struct Mutator(u64);

impl Mutator {
    fn word(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.word() % (bound.max(1) as u64)).unwrap_or(0)
    }

    fn byte(&mut self) -> u8 {
        self.word().to_be_bytes()[0]
    }

    /// One random edit: flip a bit, overwrite, truncate, append or insert.
    fn mutate(&mut self, bytes: &mut Vec<u8>) {
        match self.below(5) {
            0 if !bytes.is_empty() => {
                let at = self.below(bytes.len());
                bytes[at] ^= 1 << self.below(8);
            }
            1 if !bytes.is_empty() => {
                let at = self.below(bytes.len());
                bytes[at] = self.byte();
            }
            2 => {
                let keep = self.below(bytes.len() + 1);
                bytes.truncate(keep);
            }
            3 => {
                for _ in 0..=self.below(4) {
                    let value = self.byte();
                    bytes.push(value);
                }
            }
            _ => {
                let at = self.below(bytes.len() + 1);
                let value = self.byte();
                bytes.insert(at, value);
            }
        }
    }
}

/// The encodings are canonical: whatever a decoder accepts, the encoder
/// turns back into exactly the same bytes. Checked on 200 000 mutations of
/// valid messages; also shows that no decoder and no state-machine entry
/// point panics on them.
#[test]
fn every_accepted_encoding_is_canonical_and_nothing_panics_on_mutations() -> TestResult {
    let profile = test_profile()?;
    let limits = profile.limits();
    let (client_pins, server_pins) = pins()?;
    let replay = ReplayCache::for_profile(&profile);
    let seeds = [
        ClientHello {
            version: 1,
            client: client_id()?,
            server: PeerId::new("server-\u{e9}\u{4e16}")?,
            client_nonce: NONCE_X,
            client_time_ms: NOW,
        }
        .encode(&limits)?,
        ClientHello {
            version: 1,
            client: client_id()?,
            server: server_id()?,
            client_nonce: NONCE_X,
            client_time_ms: NOW,
        }
        .encode(&limits)?,
        ServerHello {
            version: 1,
            server: server_id()?,
            server_nonce: NONCE_Y,
            server_time_ms: NOW,
            signature: vec![0x5A; 48],
        }
        .encode(&limits)?,
        ClientFinish {
            signature: vec![0xA5; 48],
        }
        .encode(&limits)?,
        ServerAccept.encode(),
    ];
    let mut mutator = Mutator(0x9E37_79B9_7F4A_7C15);
    let mut accepted = [0usize; 4];
    for round in 0..200_000usize {
        let mut bytes = seeds[round % seeds.len()].clone();
        for _ in 0..=mutator.below(3) {
            mutator.mutate(&mut bytes);
        }
        if let Ok(message) = ClientHello::decode(&bytes, &limits) {
            accepted[0] += 1;
            ensure!(
                message.encode(&limits)? == bytes,
                "non-canonical ClientHello accepted: {bytes:02x?}"
            );
        }
        if let Ok(message) = ServerHello::decode(&bytes, &limits) {
            accepted[1] += 1;
            ensure!(
                message.encode(&limits)? == bytes,
                "non-canonical ServerHello accepted: {bytes:02x?}"
            );
        }
        if let Ok(message) = ClientFinish::decode(&bytes, &limits) {
            accepted[2] += 1;
            ensure!(
                message.encode(&limits)? == bytes,
                "non-canonical ClientFinish accepted: {bytes:02x?}"
            );
        }
        if let Ok(message) = ServerAccept::decode(&bytes) {
            accepted[3] += 1;
            ensure!(
                message.encode() == bytes,
                "non-canonical ServerAccept accepted: {bytes:02x?}"
            );
        }
        // The state machine on the same bytes: any result, never a panic.
        // A mutated hello that is still accepted must not have reached a
        // channel: nothing here signs for it.
        let _ = ServerProof::on_client_hello(
            &profile,
            &server_id()?,
            BINDING,
            &bytes,
            NONCE_Y,
            NOW,
            &*server_pins,
            &replay,
            None,
        );
        let (client, _) = ClientProof::start(
            &profile,
            &client_id()?,
            &server_id()?,
            BINDING,
            NONCE_X,
            NOW,
        )?;
        ensure!(
            client.on_server_hello(&bytes, &*client_pins, NOW).is_err(),
            "a mutated ServerHello with a made-up signature was accepted: {bytes:02x?}"
        );
    }
    ensure!(
        accepted.iter().all(|count| *count > 0),
        "the mutations never produced an accepted message of some kind: {accepted:?}"
    );
    ensure!(
        replay.live_entries(NOW) == 0,
        "screening a ClientHello alone recorded a replay entry"
    );
    Ok(())
}

#[cfg(feature = "tokio")]
mod with_tokio {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::time::Duration;

    use super::common::{endpoint_pair, server_id, test_profile, TestError, TestResult};

    /// `connect_async` and `accept_async` use `tokio::time::timeout`. On a
    /// runtime built without the time driver that call panics inside tokio.
    /// This test pins the present behaviour (a panic, not an `Error`) so the
    /// documentation can state the requirement; it does not claim the panic
    /// is wanted.
    #[test]
    fn async_calls_panic_on_a_runtime_without_the_time_driver() -> TestResult {
        let profile = test_profile()?;
        let (client, server) = endpoint_pair(&profile)?;
        let without_timers = || {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|error| TestError(format!("runtime: {error}")))
        };
        let runtime = without_timers()?;
        let dialled = catch_unwind(AssertUnwindSafe(|| {
            runtime.block_on(async {
                let (ours, _theirs) = tokio::io::duplex(1024);
                let server = server_id()?;
                client
                    .connect_async(ours, &server, Duration::from_secs(5))
                    .await
                    .map(|_| ())
                    .map_err(TestError::from)
            })
        }));
        let runtime = without_timers()?;
        let accepted = catch_unwind(AssertUnwindSafe(|| {
            runtime.block_on(async {
                let (ours, _theirs) = tokio::io::duplex(1024);
                server
                    .accept_async(ours, Duration::from_secs(5))
                    .await
                    .map(|_| ())
                    .map_err(TestError::from)
            })
        }));
        ensure!(
            dialled.is_err(),
            "connect_async without a time driver did not panic: {:?}",
            dialled.ok()
        );
        ensure!(
            accepted.is_err(),
            "accept_async without a time driver did not panic: {:?}",
            accepted.ok()
        );
        Ok(())
    }
}

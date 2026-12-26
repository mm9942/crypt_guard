//! Additional adversarial tests added by the independent inspection of the
//! crate. They need a TLS session before the proof, so they live in-crate.
//!
//! Covered here: why a TLS handshake with a misconfigured peer fails (not
//! only that it fails), bytes that arrive in the same TLS record as the last
//! proof frame, a peer that drips or stalls *inside* the proof, half-closed
//! and cut carriers, proof messages out of order and frames at the length
//! edges (0, cap, cap + 1) inside a real TLS session, carriers that accept
//! no bytes or are at end of stream, and a first proof frame that travels
//! in the same flight as the TLS Finished.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::crypto::aws_lc_rs as provider_impl;
use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello as TlsClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConnection, ServerConfig, ServerConnection, StreamOwned};

use super::support::{
    client_id, endpoint_pair, ensure, join, pipe, server_id, test_profile, PipeEnd, TestError,
    TestResult,
};
use super::tls_negative::{
    our_alpn, peer_provider, raw_client, raw_key_server, spawn_raw_client, spawn_raw_server,
    TLS12_ONLY, TLS13_ONLY,
};
use crate::channel::{read_frame, write_frame, DeadlineIo};
use crate::endpoint::{client_handshake, fresh_nonce, now_unix_ms, server_handshake};
use crate::proof::messages::{ClientFinish, ServerHello};
use crate::proof::{ClientAwaitAccept, ClientProof, ReplayCache, ServerProof};
use crate::{
    tls, Endpoint, Error, PinnedPeers, Profile, ProofSigner, SeedSigner, ML_DSA_65_SIGNATURE_LEN,
};

type ServerSide<S> = StreamOwned<ServerConnection, DeadlineIo<S>>;
type ClientSide<S> = StreamOwned<ClientConnection, DeadlineIo<S>>;

/// TLS only, as a server with this crate's own configuration.
fn tls_as_server<S: Read + Write>(
    profile: &Profile,
    io: S,
) -> Result<(ServerSide<S>, [u8; 32]), TestError> {
    let config = tls::server_config(profile)?;
    let (stream, binding) = server_handshake(&config, profile, DeadlineIo::new(io, None))?;
    Ok((stream, *binding))
}

/// TLS only, as a client with this crate's own configuration.
fn tls_as_client<S: Read + Write>(
    profile: &Profile,
    io: S,
) -> Result<(ClientSide<S>, [u8; 32]), TestError> {
    let config = tls::client_config(profile)?;
    let (stream, binding) = client_handshake(&config, profile, DeadlineIo::new(io, None))?;
    Ok((stream, *binding))
}

/// The honest server's proof by hand (`server-b`, seed 2, pins `client-a`),
/// stopping right before ServerAccept would be written. Returns the
/// ServerHello payload that was sent and the ServerAccept payload.
fn serve_until_accept<S: Read + Write>(
    profile: &Profile,
    stream: &mut ServerSide<S>,
    binding: [u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), TestError> {
    let cap = profile.limits().max_frame_len();
    let key = SeedSigner::from_seed(&[2; 32])?;
    let pins = PinnedPeers::new();
    pins.pin(client_id()?, &SeedSigner::from_seed(&[1; 32])?.public_key())?;
    let replay = ReplayCache::for_profile(profile);
    let hello = read_frame(stream, cap)?;
    let request = ServerProof::on_client_hello(
        profile,
        &server_id()?,
        binding,
        &hello,
        fresh_nonce()?,
        now_unix_ms(),
        &pins,
        &replay,
        None,
    )?;
    let signature = key.sign(request.transcript())?;
    let (awaiting, server_hello) = request.finish(signature)?;
    write_frame(stream, &server_hello, cap)?;
    let finish = read_frame(stream, cap)?;
    let (_, accept) = awaiting.on_client_finish(&finish, &pins, &replay, now_unix_ms())?;
    Ok((server_hello, accept))
}

/// The honest client's proof by hand (`client-a`, seed 1, pins `server-b`),
/// stopping right before ClientFinish would be written. Returns the state
/// that waits for ServerAccept and the ClientFinish payload.
fn dial_until_finish<S: Read + Write>(
    profile: &Profile,
    stream: &mut ClientSide<S>,
    binding: [u8; 32],
) -> Result<(ClientAwaitAccept, Vec<u8>), TestError> {
    let cap = profile.limits().max_frame_len();
    let key = SeedSigner::from_seed(&[1; 32])?;
    let pins = PinnedPeers::new();
    pins.pin(server_id()?, &SeedSigner::from_seed(&[2; 32])?.public_key())?;
    let (proof, hello) = ClientProof::start(
        profile,
        &client_id()?,
        &server_id()?,
        binding,
        fresh_nonce()?,
        now_unix_ms(),
    )?;
    write_frame(stream, &hello, cap)?;
    let server_hello = read_frame(stream, cap)?;
    let request = proof.on_server_hello(&server_hello, &pins, now_unix_ms())?;
    let signature = key.sign(request.transcript())?;
    Ok(request.finish(signature)?)
}

/// `u32` big-endian length, then the payload: one proof frame as raw bytes.
fn framed(payload: &[u8]) -> Result<Vec<u8>, TestError> {
    let len = u32::try_from(payload.len()).map_err(|_| "payload too long for a frame")?;
    let mut wire = len.to_be_bytes().to_vec();
    wire.extend_from_slice(payload);
    Ok(wire)
}

fn show<T>(result: &Result<T, Error>) -> String {
    match result {
        Ok(_) => "a channel".to_owned(),
        Err(error) => error.to_string(),
    }
}

// --- why the TLS handshake fails ----------------------------------------------------

/// A resolver that has no certificate. The TLS 1.2-only server below never
/// gets as far as asking it: the version mismatch ends the handshake first.
#[derive(Debug)]
struct NoCertificate;

impl ResolvesServerCert for NoCertificate {
    fn resolve(&self, _client_hello: TlsClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        None
    }
}

fn aes128_only_provider() -> Arc<CryptoProvider> {
    let mut provider = provider_impl::default_provider();
    provider.cipher_suites = vec![provider_impl::cipher_suite::TLS13_AES_128_GCM_SHA256];
    Arc::new(provider)
}

fn tls_reason<T>(name: &str, result: Result<T, Error>) -> Result<String, TestError> {
    match result {
        Err(Error::Tls(error)) => {
            eprintln!("INSPECTION tls reason [{name}]: {}", error.message());
            Ok(error.message().to_owned())
        }
        other => Err(format!("{name}: expected a tls error, got {}", show(&other)).into()),
    }
}

/// The existing negative tests only assert `Error::Tls(_)`. These assert the
/// reason, so a handshake that fails for an unrelated cause does not pass.
#[test]
fn our_client_reports_the_right_reason_for_each_misconfigured_server() -> TestResult {
    let profile = test_profile()?;
    let (client, _) = endpoint_pair(&profile)?;

    // A TLS 1.2-only server. It needs no certificate (and therefore no key
    // file in the repository): the handshake ends on the version.
    let mut tls12 = ServerConfig::builder_with_provider(peer_provider(None))
        .with_protocol_versions(TLS12_ONLY)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(NoCertificate));
    tls12.alpn_protocols = our_alpn()?;

    let x25519_only = raw_key_server(
        peer_provider(Some(vec![provider_impl::kx_group::X25519])),
        our_alpn()?,
    )?;
    let aes128_only = raw_key_server(aes128_only_provider(), our_alpn()?)?;
    let other_alpn = raw_key_server(peer_provider(None), vec![b"something-else".to_vec()])?;

    let cases = [
        ("tls 1.2 only server", tls12, "ProtocolVersion"),
        ("x25519 only server", x25519_only, "HandshakeFailure"),
        ("aes-128 only server", aes128_only, "HandshakeFailure"),
        ("other alpn server", other_alpn, "NoApplicationProtocol"),
    ];
    for (name, config, expected) in cases {
        let (ours, theirs) = pipe();
        let peer = spawn_raw_server(Arc::new(config), theirs);
        let reason = tls_reason(name, client.connect(ours, &server_id()?, None))?;
        ensure!(
            reason.contains(expected),
            "{name}: expected a reason containing {expected:?}, got {reason:?}"
        );
        let (peer_outcome, _) = join(peer)??;
        ensure!(peer_outcome.is_err(), "{name}: the peer completed tls");
    }
    Ok(())
}

#[test]
fn our_server_reports_the_right_reason_for_each_misconfigured_client() -> TestResult {
    let profile = test_profile()?;
    let (_, server) = endpoint_pair(&profile)?;

    let tls12 = raw_client(peer_provider(None), TLS12_ONLY, our_alpn()?, false)?;
    let x25519_only = raw_client(
        peer_provider(Some(vec![provider_impl::kx_group::X25519])),
        TLS13_ONLY,
        our_alpn()?,
        true,
    )?;
    let aes128_only = raw_client(aes128_only_provider(), TLS13_ONLY, our_alpn()?, true)?;
    let other_alpn = raw_client(
        peer_provider(None),
        TLS13_ONLY,
        vec![b"something-else".to_vec()],
        true,
    )?;

    let cases: [(&str, _, &[&str]); 4] = [
        (
            "tls 1.2 only client",
            tls12,
            &["Tls12NotOffered", "SupportedVersionsExtensionRequired"],
        ),
        ("x25519 only client", x25519_only, &["NoKxGroupsInCommon"]),
        (
            "aes-128 only client",
            aes128_only,
            &["NoCipherSuitesInCommon"],
        ),
        ("other alpn client", other_alpn, &["any known protocol"]),
    ];
    for (name, config, expected) in cases {
        let (ours, theirs) = pipe();
        let peer = spawn_raw_client(Arc::new(config), theirs);
        let reason = tls_reason(name, server.accept(ours, None))?;
        ensure!(
            expected.iter().any(|needle| reason.contains(needle)),
            "{name}: expected a reason containing one of {expected:?}, got {reason:?}"
        );
        let (peer_outcome, _) = join(peer)??;
        ensure!(peer_outcome.is_err(), "{name}: the peer completed tls");
    }

    // Missing ALPN is the one case rustls lets through; the refusal must
    // name ALPN and nothing else.
    let (ours, theirs) = pipe();
    let config = raw_client(peer_provider(None), TLS13_ONLY, Vec::new(), true)?;
    let peer = spawn_raw_client(Arc::new(config), theirs);
    let result = server.accept(ours, None);
    ensure!(
        matches!(&result, Err(Error::Negotiation(why)) if why.contains("alpn")),
        "missing alpn: got {}",
        show(&result)
    );
    let _ = join(peer)??;
    Ok(())
}

// --- no byte is lost or swallowed around the end of the proof ------------------------

/// The last proof frame and application bytes travel in one TLS record. A
/// frame reader that buffered past its frame would lose the application
/// bytes; they must come out of the channel.
#[test]
fn bytes_sent_together_with_the_last_proof_frame_reach_the_application() -> TestResult {
    const EARLY: &[u8] = b"early application bytes";
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;

    // Server to client: ServerAccept and application data in one write.
    let (ours, theirs) = pipe();
    let peer_profile = profile.clone();
    let peer = std::thread::spawn(move || -> TestResult {
        let (mut stream, binding) = tls_as_server(&peer_profile, theirs)?;
        let (_, accept) = serve_until_accept(&peer_profile, &mut stream, binding)?;
        let mut wire = framed(&accept)?;
        wire.extend_from_slice(EARLY);
        stream.write_all(&wire)?;
        stream.flush()?;
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply)?;
        ensure!(&reply == b"ok", "reply {reply:?}");
        Ok(())
    });
    let mut channel = client.connect(ours, &server_id()?, None)?;
    let mut got = vec![0u8; EARLY.len()];
    channel.read_exact(&mut got)?;
    ensure!(
        got == EARLY,
        "client: bytes after ServerAccept were lost or changed: {got:?}"
    );
    channel.write_all(b"ok")?;
    channel.flush()?;
    join(peer)??;

    // Client to server: ClientFinish and application data in one write.
    let (ours, theirs) = pipe();
    let peer_profile = profile.clone();
    let peer = std::thread::spawn(move || -> TestResult {
        let (mut stream, binding) = tls_as_client(&peer_profile, theirs)?;
        let (awaiting, finish) = dial_until_finish(&peer_profile, &mut stream, binding)?;
        let mut wire = framed(&finish)?;
        wire.extend_from_slice(EARLY);
        stream.write_all(&wire)?;
        stream.flush()?;
        let accept = read_frame(&mut stream, peer_profile.limits().max_frame_len())?;
        awaiting.on_server_accept(&accept)?;
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply)?;
        ensure!(&reply == b"ok", "reply {reply:?}");
        Ok(())
    });
    let mut channel = server.accept(ours, None)?;
    ensure!(channel.peer() == &client_id()?, "peer {:?}", channel.peer());
    let mut got = vec![0u8; EARLY.len()];
    channel.read_exact(&mut got)?;
    ensure!(
        got == EARLY,
        "server: bytes after ClientFinish were lost or changed: {got:?}"
    );
    channel.write_all(b"ok")?;
    channel.flush()?;
    join(peer)??;
    Ok(())
}

// --- deadline inside the proof ----------------------------------------------------------

/// Announces a frame of the maximum size, then sends its payload one byte
/// (one TLS record) every 10 ms until the other side goes away.
fn drip<W: Write>(stream: &mut W) -> u32 {
    let mut sent = 0u32;
    if stream
        .write_all(&[0x00, 0x00, 0x40, 0x00])
        .and_then(|()| stream.flush())
        .is_err()
    {
        return sent;
    }
    while sent < 6_000 {
        if stream
            .write_all(&[0x01])
            .and_then(|()| stream.flush())
            .is_err()
        {
            break;
        }
        sent += 1;
        std::thread::sleep(Duration::from_millis(10));
    }
    sent
}

/// The existing drip test drips inside the TLS handshake. This peer
/// completes TLS and drips a proof frame: no read blocks for long, so only
/// the deadline can end it.
#[test]
fn a_peer_dripping_a_proof_frame_hits_the_deadline_on_both_sides() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    for dialling in [true, false] {
        let (ours, theirs) = pipe();
        let peer_profile = profile.clone();
        let dripper = std::thread::spawn(move || -> Result<u32, TestError> {
            if dialling {
                let (mut stream, _) = tls_as_server(&peer_profile, theirs)?;
                let _hello = read_frame(&mut stream, peer_profile.limits().max_frame_len())?;
                Ok(drip(&mut stream))
            } else {
                let (mut stream, _) = tls_as_client(&peer_profile, theirs)?;
                Ok(drip(&mut stream))
            }
        });
        let started = Instant::now();
        let limit = Duration::from_millis(1_000);
        let deadline = Some(started + limit);
        let result = if dialling {
            client.connect(ours, &server_id()?, deadline).map(|_| ())
        } else {
            server.accept(ours, deadline).map(|_| ())
        };
        let elapsed = started.elapsed();
        ensure!(
            matches!(result, Err(Error::TimedOut)),
            "dialling={dialling}: got {result:?}"
        );
        ensure!(
            elapsed >= limit && elapsed < Duration::from_secs(20),
            "dialling={dialling}: returned after {elapsed:?}"
        );
        let sent = join(dripper)??;
        ensure!(
            sent > 3,
            "dialling={dialling}: the peer dripped only {sent} bytes, the deadline did not fall inside the proof"
        );
    }
    Ok(())
}

/// A blocking peer that completes TLS and then says nothing at all: the
/// library cannot interrupt the read, the socket timeout does.
#[test]
fn a_peer_that_stalls_after_tls_is_ended_by_the_socket_timeout() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let far = || Some(Instant::now() + Duration::from_secs(60));

    // Our server; the client completes TLS and stalls.
    let peer_profile = profile.clone();
    let (release, hold) = std::sync::mpsc::channel::<()>();
    let peer = std::thread::spawn(move || -> TestResult {
        let socket = TcpStream::connect(address)?;
        let (stream, _) = tls_as_client(&peer_profile, socket)?;
        let _ = hold.recv();
        drop(stream);
        Ok(())
    });
    let (socket, _) = listener.accept()?;
    socket.set_read_timeout(Some(Duration::from_millis(300)))?;
    let started = Instant::now();
    let result = server.accept(socket, far());
    ensure!(
        matches!(result, Err(Error::TimedOut)),
        "server: got {}",
        show(&result)
    );
    ensure!(
        started.elapsed() < Duration::from_secs(20),
        "server: took {:?}",
        started.elapsed()
    );
    drop(release);
    join(peer)??;

    // Our client; the server completes TLS, takes the ClientHello and stalls.
    let peer_profile = profile.clone();
    let (release, hold) = std::sync::mpsc::channel::<()>();
    let peer = std::thread::spawn(move || -> TestResult {
        let (socket, _) = listener.accept()?;
        let (mut stream, _) = tls_as_server(&peer_profile, socket)?;
        let _hello = read_frame(&mut stream, peer_profile.limits().max_frame_len())?;
        let _ = hold.recv();
        drop(stream);
        Ok(())
    });
    let socket = TcpStream::connect(address)?;
    socket.set_read_timeout(Some(Duration::from_millis(300)))?;
    let started = Instant::now();
    let result = client.connect(socket, &server_id()?, far());
    ensure!(
        matches!(result, Err(Error::TimedOut)),
        "client: got {}",
        show(&result)
    );
    ensure!(
        started.elapsed() < Duration::from_secs(20),
        "client: took {:?}",
        started.elapsed()
    );
    drop(release);
    join(peer)??;
    Ok(())
}

// --- half-closed and cut carriers ------------------------------------------------------

/// Waits (bounded) until the other side closed the TCP connection.
fn wait_for_close(raw: &TcpStream) -> TestResult {
    raw.set_read_timeout(Some(Duration::from_secs(20)))?;
    let mut reader = raw;
    let mut sink = [0u8; 4096];
    loop {
        match reader.read(&mut sink) {
            Ok(0) | Err(_) => return Ok(()),
            Ok(_) => {}
        }
    }
}

fn is_unexpected_eof<T>(result: &Result<T, Error>) -> bool {
    matches!(result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof)
}

/// The peer shuts down its sending direction without the TLS closing
/// message: a truncation, not a "rejected by peer" and never a channel.
#[test]
fn a_half_closed_carrier_during_the_proof_is_a_truncation_error() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let cap = profile.limits().max_frame_len();
    let far = || Some(Instant::now() + Duration::from_secs(60));

    // The client half-closes right after TLS, or after its ClientHello.
    for after_hello in [false, true] {
        let peer_profile = profile.clone();
        let peer = std::thread::spawn(move || -> TestResult {
            let socket = TcpStream::connect(address)?;
            let raw = socket.try_clone()?;
            let (mut stream, binding) = tls_as_client(&peer_profile, socket)?;
            if after_hello {
                let (_, hello) = ClientProof::start(
                    &peer_profile,
                    &client_id()?,
                    &server_id()?,
                    binding,
                    fresh_nonce()?,
                    now_unix_ms(),
                )?;
                write_frame(&mut stream, &hello, cap)?;
            }
            raw.shutdown(Shutdown::Write)?;
            wait_for_close(&raw)
        });
        let (socket, _) = listener.accept()?;
        socket.set_read_timeout(Some(Duration::from_secs(20)))?;
        let result = server.accept(socket, far());
        ensure!(
            is_unexpected_eof(&result),
            "server, after_hello={after_hello}: got {}",
            show(&result)
        );
        join(peer)??;
    }

    // The client closes TLS cleanly right after the handshake: that is the
    // "rejected by peer" case.
    let peer_profile = profile.clone();
    let peer = std::thread::spawn(move || -> TestResult {
        let socket = TcpStream::connect(address)?;
        let raw = socket.try_clone()?;
        let (mut stream, _) = tls_as_client(&peer_profile, socket)?;
        stream.conn.send_close_notify();
        stream.flush()?;
        wait_for_close(&raw)
    });
    let (socket, _) = listener.accept()?;
    socket.set_read_timeout(Some(Duration::from_secs(20)))?;
    let result = server.accept(socket, far());
    ensure!(
        matches!(result, Err(Error::RejectedByPeer)),
        "server, clean close: got {}",
        show(&result)
    );
    join(peer)??;

    // The server half-closes right after TLS.
    let peer_profile = profile.clone();
    let peer = std::thread::spawn(move || -> TestResult {
        let (socket, _) = listener.accept()?;
        let raw = socket.try_clone()?;
        let (_stream, _) = tls_as_server(&peer_profile, socket)?;
        raw.shutdown(Shutdown::Write)?;
        wait_for_close(&raw)
    });
    let socket = TcpStream::connect(address)?;
    socket.set_read_timeout(Some(Duration::from_secs(20)))?;
    let result = client.connect(socket, &server_id()?, far());
    ensure!(is_unexpected_eof(&result), "client: got {}", show(&result));
    join(peer)??;
    Ok(())
}

// --- proof messages out of order, frames at the length edges -----------------------------

/// Runs our server against a client that completes TLS and then does what
/// `script` says.
fn server_against<F>(
    server: &Endpoint,
    profile: &Profile,
    script: F,
) -> Result<Result<(), Error>, TestError>
where
    F: FnOnce(&mut ClientSide<PipeEnd>, [u8; 32]) -> TestResult + Send + 'static,
{
    let (ours, theirs) = pipe();
    let peer_profile = profile.clone();
    let peer = std::thread::spawn(move || -> TestResult {
        let (mut stream, binding) = tls_as_client(&peer_profile, theirs)?;
        script(&mut stream, binding)?;
        // Stay until the server decided, so nothing is lost in a race.
        let mut sink = [0u8; 64];
        let _ = stream.read(&mut sink);
        Ok(())
    });
    let result = server.accept(ours, None).map(|_| ());
    join(peer)??;
    Ok(result)
}

/// Runs our client against a server that completes TLS and then does what
/// `script` says.
fn client_against<F>(
    client: &Endpoint,
    profile: &Profile,
    script: F,
) -> Result<Result<(), Error>, TestError>
where
    F: FnOnce(&mut ServerSide<PipeEnd>, [u8; 32]) -> TestResult + Send + 'static,
{
    let (ours, theirs) = pipe();
    let peer_profile = profile.clone();
    let peer = std::thread::spawn(move || -> TestResult {
        let (mut stream, binding) = tls_as_server(&peer_profile, theirs)?;
        script(&mut stream, binding)?;
        let mut sink = [0u8; 64];
        let _ = stream.read(&mut sink);
        Ok(())
    });
    let result = client.connect(ours, &server_id()?, None).map(|_| ());
    join(peer)??;
    Ok(result)
}

fn honest_hello(profile: &Profile, binding: [u8; 32]) -> Result<Vec<u8>, TestError> {
    let (_, hello) = ClientProof::start(
        profile,
        &client_id()?,
        &server_id()?,
        binding,
        fresh_nonce()?,
        now_unix_ms(),
    )?;
    Ok(hello)
}

#[test]
fn the_server_refuses_out_of_order_and_edge_length_frames_and_records_nothing() -> TestResult {
    let profile = test_profile()?;
    let (_, server) = endpoint_pair(&profile)?;
    let limits = profile.limits();
    let cap = limits.max_frame_len();
    ensure!(cap == 16 * 1024, "default frame cap {cap}");

    // First frame is wrong: raw bytes straight after TLS.
    let zero_signature = ClientFinish {
        signature: vec![0; ML_DSA_65_SIGNATURE_LEN],
    }
    .encode(&limits)?;
    type Check = fn(&Result<(), Error>) -> bool;
    let malformed: Check = |result| matches!(result, Err(Error::Malformed(_)));
    let too_large: Check = |result| matches!(result, Err(Error::FrameTooLarge(16385)));
    let raw_cases: Vec<(&str, Vec<u8>, Check)> = vec![
        ("empty frame", vec![0, 0, 0, 0], malformed),
        ("ClientFinish first", framed(&zero_signature)?, malformed),
        ("ServerAccept first", vec![0, 0, 0, 1, 4], malformed),
        (
            "garbage frame of exactly the cap",
            framed(&vec![0xFF; cap])?,
            malformed,
        ),
        (
            "frame one byte above the cap",
            vec![0x00, 0x00, 0x40, 0x01],
            too_large,
        ),
    ];
    for (name, bytes, expected) in raw_cases {
        let result = server_against(&server, &profile, move |stream, _| {
            stream.write_all(&bytes)?;
            stream.flush()?;
            Ok(())
        })?;
        ensure!(expected(&result), "{name}: got {result:?}");
    }

    // ClientHello with one trailing byte inside the frame.
    let script_profile = profile.clone();
    let result = server_against(&server, &profile, move |stream, binding| {
        let mut hello = honest_hello(&script_profile, binding)?;
        hello.push(0);
        write_frame(stream, &hello, cap)?;
        Ok(())
    })?;
    ensure!(
        matches!(result, Err(Error::Malformed(_))),
        "ClientHello with a trailing byte: got {result:?}"
    );

    // A second ClientHello where ClientFinish is expected.
    let script_profile = profile.clone();
    let result = server_against(&server, &profile, move |stream, binding| {
        let hello = honest_hello(&script_profile, binding)?;
        write_frame(stream, &hello, cap)?;
        let _server_hello = read_frame(stream, cap)?;
        write_frame(stream, &hello, cap)?;
        Ok(())
    })?;
    ensure!(
        matches!(result, Err(Error::Malformed(_))),
        "second ClientHello: got {result:?}"
    );

    // ClientFinish with a signature of the right length that is all zero.
    let script_profile = profile.clone();
    let result = server_against(&server, &profile, move |stream, binding| {
        let hello = honest_hello(&script_profile, binding)?;
        write_frame(stream, &hello, cap)?;
        let _server_hello = read_frame(stream, cap)?;
        write_frame(stream, &zero_signature, cap)?;
        Ok(())
    })?;
    ensure!(
        matches!(result, Err(Error::PeerRejected)),
        "zero signature: got {result:?}"
    );

    // A valid ClientFinish with one trailing byte inside the frame.
    let script_profile = profile.clone();
    let result = server_against(&server, &profile, move |stream, binding| {
        let (_, mut finish) = dial_until_finish(&script_profile, stream, binding)?;
        finish.push(0);
        write_frame(stream, &finish, cap)?;
        Ok(())
    })?;
    ensure!(
        matches!(result, Err(Error::Malformed(_))),
        "ClientFinish with a trailing byte: got {result:?}"
    );

    // None of the refused handshakes left a replay entry.
    ensure!(
        server.shared.replay.live_entries(now_unix_ms()) == 0,
        "a refused handshake was recorded in the replay cache"
    );

    // Control: the same hand-driven client is accepted when it is honest,
    // and only then an entry is recorded.
    let script_profile = profile.clone();
    let result = server_against(&server, &profile, move |stream, binding| {
        let (awaiting, finish) = dial_until_finish(&script_profile, stream, binding)?;
        write_frame(stream, &finish, cap)?;
        let accept = read_frame(stream, cap)?;
        awaiting.on_server_accept(&accept)?;
        Ok(())
    })?;
    ensure!(result.is_ok(), "honest control: got {result:?}");
    ensure!(
        server.shared.replay.live_entries(now_unix_ms()) == 1,
        "the accepted handshake was not recorded"
    );
    Ok(())
}

#[test]
fn the_client_refuses_anything_but_one_exact_server_accept() -> TestResult {
    let profile = test_profile()?;
    let (client, _) = endpoint_pair(&profile)?;
    let cap = profile.limits().max_frame_len();

    let after_finish: [(&str, Vec<u8>); 4] = [
        ("ServerAccept with a trailing byte", vec![0x04, 0x00]),
        ("empty frame", Vec::new()),
        ("ClientFinish tag", vec![0x03]),
        ("two accept bytes", vec![0x04, 0x04]),
    ];
    for (name, payload) in after_finish {
        let script_profile = profile.clone();
        let result = client_against(&client, &profile, move |stream, binding| {
            let _ = serve_until_accept(&script_profile, stream, binding)?;
            write_frame(stream, &payload, cap)?;
            Ok(())
        })?;
        ensure!(
            matches!(result, Err(Error::Malformed(_))),
            "{name}: got {result:?}"
        );
    }

    // The ServerHello a second time where ServerAccept is expected.
    let script_profile = profile.clone();
    let result = client_against(&client, &profile, move |stream, binding| {
        let (server_hello, _) = serve_until_accept(&script_profile, stream, binding)?;
        write_frame(stream, &server_hello, cap)?;
        Ok(())
    })?;
    ensure!(
        matches!(result, Err(Error::Malformed(_))),
        "second ServerHello: got {result:?}"
    );

    // A ServerHello whose signature field is empty (length 0 is valid on
    // the wire, never as a signature).
    let script_profile = profile.clone();
    let result = client_against(&client, &profile, move |stream, binding| {
        let hello = read_frame(stream, cap)?;
        let pins = PinnedPeers::new();
        pins.pin(client_id()?, &SeedSigner::from_seed(&[1; 32])?.public_key())?;
        let replay = ReplayCache::for_profile(&script_profile);
        let request = ServerProof::on_client_hello(
            &script_profile,
            &server_id()?,
            binding,
            &hello,
            fresh_nonce()?,
            now_unix_ms(),
            &pins,
            &replay,
            None,
        )?;
        let (_, server_hello) = request.finish(Vec::new())?;
        ensure!(
            ServerHello::decode(&server_hello, &script_profile.limits())?
                .signature
                .is_empty(),
            "the empty signature was not encoded"
        );
        write_frame(stream, &server_hello, cap)?;
        Ok(())
    })?;
    ensure!(
        matches!(result, Err(Error::PeerRejected)),
        "empty server signature: got {result:?}"
    );

    // Control: the hand-driven server is accepted when it is honest.
    let script_profile = profile.clone();
    let result = client_against(&client, &profile, move |stream, binding| {
        let (_, accept) = serve_until_accept(&script_profile, stream, binding)?;
        write_frame(stream, &accept, cap)?;
        Ok(())
    })?;
    ensure!(result.is_ok(), "honest control: got {result:?}");
    Ok(())
}

// --- carriers that misbehave, frames cut by a clean close, early proof frames ---------------

/// Reads pass through; no byte is ever accepted for writing.
struct NoWrites(PipeEnd);

impl Read for NoWrites {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for NoWrites {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Ok(0)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Takes every write and is at end of stream for reading.
struct EndOfStream;

impl Read for EndOfStream {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        Ok(0)
    }
}

impl Write for EndOfStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `Error::Internal` is documented as "a bug in this crate". A carrier that
/// accepts no bytes is not one: it must be reported as an I/O error.
///
/// This test documented a finding of the inspection; the "no progress" case
/// of the handshake loop now reports `Error::Io`.
#[test]
fn a_carrier_that_takes_no_bytes_is_an_io_error_not_an_internal_one() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;

    let (ours, _theirs) = pipe();
    let dialled = client.connect(NoWrites(ours), &server_id()?, None);
    let dialled_is_io = matches!(dialled, Err(Error::Io(_)));
    let dialled = show(&dialled);

    let (ours, theirs) = pipe();
    let peer_profile = profile.clone();
    let peer = std::thread::spawn(move || tls_as_client(&peer_profile, theirs).map(|_| ()));
    let accepted = server.accept(NoWrites(ours), None);
    let accepted_is_io = matches!(accepted, Err(Error::Io(_)));
    let accepted = show(&accepted);
    // The peer never gets an answer; whatever it reports is not the subject.
    let _ = join(peer)?;

    ensure!(
        dialled_is_io && accepted_is_io,
        "expected an i/o error on both sides; connect: {dialled:?}, accept: {accepted:?}"
    );
    Ok(())
}

#[test]
fn a_carrier_at_end_of_stream_is_a_truncation_error() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    let dialled = client.connect(EndOfStream, &server_id()?, None);
    ensure!(
        is_unexpected_eof(&dialled),
        "connect: got {}",
        show(&dialled)
    );
    let accepted = server.accept(EndOfStream, None);
    ensure!(
        is_unexpected_eof(&accepted),
        "accept: got {}",
        show(&accepted)
    );
    Ok(())
}

/// A clean TLS close before the first byte of a frame means "rejected by
/// peer"; the same close inside a frame is a truncation.
#[test]
fn a_clean_close_inside_a_frame_is_a_truncation() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    let cuts: [(&str, &[u8]); 3] = [
        ("inside the length prefix", &[0x00, 0x00]),
        ("after the length prefix", &[0x00, 0x00, 0x00, 0x64]),
        (
            "inside the payload",
            &[0x00, 0x00, 0x00, 0x64, 0x01, 0x00, 0x01],
        ),
    ];
    for (name, bytes) in cuts {
        let result = server_against(&server, &profile, move |stream, _| {
            stream.write_all(bytes)?;
            stream.conn.send_close_notify();
            stream.flush()?;
            Ok(())
        })?;
        ensure!(
            matches!(&result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof),
            "server, close {name}: got {result:?}"
        );
        let result = client_against(&client, &profile, move |stream, _| {
            let _hello = read_frame(stream, 16 * 1024)?;
            stream.write_all(bytes)?;
            stream.conn.send_close_notify();
            stream.flush()?;
            Ok(())
        })?;
        ensure!(
            matches!(&result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof),
            "client, close {name}: got {result:?}"
        );
    }
    Ok(())
}

/// A client may queue its first proof frame before the TLS handshake is
/// over; rustls then sends it right behind its Finished message. The server
/// must find the frame after the handshake, not lose it.
#[test]
fn a_proof_frame_sent_in_the_flight_of_the_tls_finished_is_not_lost() -> TestResult {
    let profile = test_profile()?;
    let (_, server) = endpoint_pair(&profile)?;
    let cap = profile.limits().max_frame_len();
    // TCP with read timeouts: if the frame were lost, both sides would wait
    // for each other, and the test must fail instead of hanging.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let peer_profile = profile.clone();
    let peer = std::thread::spawn(move || -> TestResult {
        let mut theirs = TcpStream::connect(address)?;
        theirs.set_read_timeout(Some(Duration::from_secs(20)))?;
        let nonce = fresh_nonce()?;
        let now = now_unix_ms();
        // The ClientHello bytes do not depend on the binding.
        let (_, hello) = ClientProof::start(
            &peer_profile,
            &client_id()?,
            &server_id()?,
            [0; 32],
            nonce,
            now,
        )?;
        let mut conn =
            ClientConnection::new(tls::client_config(&peer_profile)?, tls::server_name()?)?;
        conn.writer().write_all(&framed(&hello)?)?;
        while conn.is_handshaking() {
            conn.complete_io(&mut theirs)?;
        }
        while conn.wants_write() {
            conn.write_tls(&mut theirs)?;
        }
        let binding = *tls::checked_binding(&*conn, &peer_profile)?;
        let mut stream = StreamOwned::new(conn, theirs);
        let (proof, same_hello) = ClientProof::start(
            &peer_profile,
            &client_id()?,
            &server_id()?,
            binding,
            nonce,
            now,
        )?;
        ensure!(
            same_hello == hello,
            "the ClientHello depends on the binding"
        );
        let key = SeedSigner::from_seed(&[1; 32])?;
        let pins = PinnedPeers::new();
        pins.pin(server_id()?, &SeedSigner::from_seed(&[2; 32])?.public_key())?;
        let server_hello = read_frame(&mut stream, cap)?;
        let request = proof.on_server_hello(&server_hello, &pins, now_unix_ms())?;
        let signature = key.sign(request.transcript())?;
        let (awaiting, finish) = request.finish(signature)?;
        write_frame(&mut stream, &finish, cap)?;
        let accept = read_frame(&mut stream, cap)?;
        awaiting.on_server_accept(&accept)?;
        let mut sink = [0u8; 8];
        let _ = stream.read(&mut sink);
        Ok(())
    });
    let expected = client_id()?;
    let (ours, _) = listener.accept()?;
    ours.set_read_timeout(Some(Duration::from_secs(20)))?;
    let accepted = server.accept(ours, None);
    ensure!(
        matches!(&accepted, Ok(channel) if channel.peer() == &expected),
        "server: got {}",
        show(&accepted)
    );
    drop(accepted);
    join(peer)??;
    Ok(())
}

// --- the same "no byte is lost" property on the async driver ------------------------------

#[cfg(feature = "tokio")]
mod with_tokio {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::{
        client_id, endpoint_pair, ensure, framed, fresh_nonce, now_unix_ms, server_id,
        test_profile, tls, ClientProof, Duration, PinnedPeers, ProofSigner, ReplayCache,
        SeedSigner, ServerProof, TestError, TestResult,
    };
    use crate::tokio_io::{read_frame, write_frame};

    const EARLY: &[u8] = b"early application bytes";

    #[tokio::test]
    async fn bytes_sent_with_server_accept_reach_the_async_application() -> TestResult {
        let profile = test_profile()?;
        let (client, _) = endpoint_pair(&profile)?;
        let cap = profile.limits().max_frame_len();
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(tls::server_config(&profile)?);

        let serve = async {
            let mut stream = acceptor.accept(theirs).await?;
            let binding = *tls::checked_binding(&**stream.get_ref().1, &profile)?;
            let key = SeedSigner::from_seed(&[2; 32])?;
            let pins = PinnedPeers::new();
            pins.pin(client_id()?, &SeedSigner::from_seed(&[1; 32])?.public_key())?;
            let replay = ReplayCache::for_profile(&profile);
            let hello = read_frame(&mut stream, cap).await?;
            let request = ServerProof::on_client_hello(
                &profile,
                &server_id()?,
                binding,
                &hello,
                fresh_nonce()?,
                now_unix_ms(),
                &pins,
                &replay,
                None,
            )?;
            let signature = key.sign(request.transcript())?;
            let (awaiting, server_hello) = request.finish(signature)?;
            write_frame(&mut stream, &server_hello, cap).await?;
            let finish = read_frame(&mut stream, cap).await?;
            let (_, accept) = awaiting.on_client_finish(&finish, &pins, &replay, now_unix_ms())?;
            let mut wire = framed(&accept)?;
            wire.extend_from_slice(EARLY);
            stream.write_all(&wire).await?;
            stream.flush().await?;
            let mut reply = [0u8; 2];
            stream.read_exact(&mut reply).await?;
            ensure!(&reply == b"ok", "reply {reply:?}");
            Ok::<(), TestError>(())
        };
        let dial = async {
            let server = server_id()?;
            let mut channel = client
                .connect_async(ours, &server, Duration::from_secs(60))
                .await?;
            let mut got = vec![0u8; EARLY.len()];
            channel.read_exact(&mut got).await?;
            ensure!(
                got == EARLY,
                "async client: bytes after ServerAccept were lost or changed: {got:?}"
            );
            channel.write_all(b"ok").await?;
            channel.flush().await?;
            Ok::<(), TestError>(())
        };
        let (served, dialled) = tokio::join!(serve, dial);
        dialled?;
        served?;
        Ok(())
    }

    #[tokio::test]
    async fn bytes_sent_with_client_finish_reach_the_async_application() -> TestResult {
        let profile = test_profile()?;
        let (_, server) = endpoint_pair(&profile)?;
        let cap = profile.limits().max_frame_len();
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let connector = TlsConnector::from(tls::client_config(&profile)?);
        let name = tls::server_name()?;

        let dial = async {
            let mut stream = connector.connect(name, theirs).await?;
            let binding = *tls::checked_binding(&**stream.get_ref().1, &profile)?;
            let key = SeedSigner::from_seed(&[1; 32])?;
            let pins = PinnedPeers::new();
            pins.pin(server_id()?, &SeedSigner::from_seed(&[2; 32])?.public_key())?;
            let (proof, hello) = ClientProof::start(
                &profile,
                &client_id()?,
                &server_id()?,
                binding,
                fresh_nonce()?,
                now_unix_ms(),
            )?;
            write_frame(&mut stream, &hello, cap).await?;
            let server_hello = read_frame(&mut stream, cap).await?;
            let request = proof.on_server_hello(&server_hello, &pins, now_unix_ms())?;
            let signature = key.sign(request.transcript())?;
            let (awaiting, finish) = request.finish(signature)?;
            let mut wire = framed(&finish)?;
            wire.extend_from_slice(EARLY);
            stream.write_all(&wire).await?;
            stream.flush().await?;
            let accept = read_frame(&mut stream, cap).await?;
            awaiting.on_server_accept(&accept)?;
            let mut reply = [0u8; 2];
            stream.read_exact(&mut reply).await?;
            ensure!(&reply == b"ok", "reply {reply:?}");
            Ok::<(), TestError>(())
        };
        let serve = async {
            let mut channel = server.accept_async(ours, Duration::from_secs(60)).await?;
            ensure!(channel.peer() == &client_id()?, "peer {:?}", channel.peer());
            let mut got = vec![0u8; EARLY.len()];
            channel.read_exact(&mut got).await?;
            ensure!(
                got == EARLY,
                "async server: bytes after ClientFinish were lost or changed: {got:?}"
            );
            channel.write_all(b"ok").await?;
            channel.flush().await?;
            Ok::<(), TestError>(())
        };
        let (served, dialled) = tokio::join!(serve, dial);
        served?;
        dialled?;
        Ok(())
    }

    /// Async twin of the blocking test: the first proof frame is queued
    /// before the handshake and travels right behind the TLS Finished.
    #[tokio::test]
    async fn an_early_proof_frame_is_not_lost_by_the_async_server() -> TestResult {
        let profile = test_profile()?;
        let (_, server) = endpoint_pair(&profile)?;
        let cap = profile.limits().max_frame_len();
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let connector = TlsConnector::from(tls::client_config(&profile)?);
        let nonce = fresh_nonce()?;
        let now = now_unix_ms();
        let (_, hello) =
            ClientProof::start(&profile, &client_id()?, &server_id()?, [0; 32], nonce, now)?;
        let early = framed(&hello)?;

        let dial = async {
            let mut queued = Ok(());
            let connecting = connector.connect_with(tls::server_name()?, theirs, |conn| {
                queued = std::io::Write::write_all(&mut conn.writer(), &early);
            });
            let mut stream = connecting.await?;
            queued?;
            let binding = *tls::checked_binding(&**stream.get_ref().1, &profile)?;
            let (proof, same_hello) =
                ClientProof::start(&profile, &client_id()?, &server_id()?, binding, nonce, now)?;
            ensure!(
                same_hello == hello,
                "the ClientHello depends on the binding"
            );
            let key = SeedSigner::from_seed(&[1; 32])?;
            let pins = PinnedPeers::new();
            pins.pin(server_id()?, &SeedSigner::from_seed(&[2; 32])?.public_key())?;
            let server_hello = read_frame(&mut stream, cap).await?;
            let request = proof.on_server_hello(&server_hello, &pins, now_unix_ms())?;
            let signature = key.sign(request.transcript())?;
            let (awaiting, finish) = request.finish(signature)?;
            write_frame(&mut stream, &finish, cap).await?;
            let accept = read_frame(&mut stream, cap).await?;
            awaiting.on_server_accept(&accept)?;
            Ok::<(), TestError>(())
        };
        let serve = async {
            let channel = server.accept_async(ours, Duration::from_secs(60)).await?;
            ensure!(channel.peer() == &client_id()?, "peer {:?}", channel.peer());
            Ok::<(), TestError>(())
        };
        let (served, dialled) = tokio::join!(serve, dial);
        served?;
        dialled?;
        Ok(())
    }

    /// A peer that cuts the carrier inside the proof is a truncation; one
    /// that closes TLS cleanly is "rejected by peer". Both async drivers.
    #[tokio::test]
    async fn a_cut_and_a_cleanly_closed_async_peer_are_told_apart() -> TestResult {
        let profile = test_profile()?;
        let (client, server) = endpoint_pair(&profile)?;
        let cap = profile.limits().max_frame_len();
        for clean in [false, true] {
            // Our client; the server reads the ClientHello and goes away.
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            let acceptor = TlsAcceptor::from(tls::server_config(&profile)?);
            let serve = async {
                let mut stream = acceptor.accept(theirs).await?;
                let _hello = read_frame(&mut stream, cap).await?;
                if clean {
                    stream.shutdown().await?;
                }
                drop(stream);
                Ok::<(), TestError>(())
            };
            let dial = async {
                let server = server_id()?;
                Ok::<_, TestError>(
                    client
                        .connect_async(ours, &server, Duration::from_secs(60))
                        .await
                        .map(|_| ()),
                )
            };
            let (served, dialled) = tokio::join!(serve, dial);
            served?;
            let dialled = dialled?;
            ensure!(
                cut_or_closed(clean, &dialled),
                "connect_async, clean={clean}: got {dialled:?}"
            );

            // Our server; the client completes TLS and goes away.
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            let connector = TlsConnector::from(tls::client_config(&profile)?);
            let dial = async {
                let mut stream = connector.connect(tls::server_name()?, theirs).await?;
                if clean {
                    stream.shutdown().await?;
                }
                drop(stream);
                Ok::<(), TestError>(())
            };
            let serve = async {
                server
                    .accept_async(ours, Duration::from_secs(60))
                    .await
                    .map(|_| ())
            };
            let (accepted, dialled) = tokio::join!(serve, dial);
            dialled?;
            ensure!(
                cut_or_closed(clean, &accepted),
                "accept_async, clean={clean}: got {accepted:?}"
            );
        }
        Ok(())
    }

    fn cut_or_closed(clean: bool, result: &Result<(), crate::Error>) -> bool {
        match result {
            Err(crate::Error::RejectedByPeer) => clean,
            Err(crate::Error::Io(error)) => {
                !clean && error.kind() == std::io::ErrorKind::UnexpectedEof
            }
            _ => false,
        }
    }
}

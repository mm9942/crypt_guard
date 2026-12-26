//! Loopback over an in-memory pipe, TCP and a Unix socket, through the
//! public API only.

#[macro_use]
mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{
    client_id, endpoint_pair, join, pins, pipe, server_id, test_profile, TestError, TestResult,
    CLIENT_SEED, SERVER_SEED,
};
use crypt_guard_tls::{
    Channel, Endpoint, Error, Freshness, PeerId, PinnedPeers, Profile, SeedSigner, SignError,
    SignerFn, Transcript,
};

fn deadline() -> Option<Instant> {
    Some(Instant::now() + Duration::from_secs(60))
}

/// Echo exchange in both directions, exporter agreement, clean close.
fn exercise<S: Read + Write + Send + 'static>(
    client: &Endpoint,
    server: &Endpoint,
    client_io: S,
    server_io: S,
) -> TestResult {
    let server = server.clone();
    let serving = std::thread::spawn(move || -> Result<([u8; 32], PeerId), TestError> {
        let mut channel = server.accept(server_io, deadline())?;
        let peer = channel.peer().clone();
        let mut key = [0u8; 32];
        channel.export(b"EXPORTER-test-application", b"ctx", &mut key)?;
        let mut request = [0u8; 4];
        channel.read_exact(&mut request)?;
        channel.write_all(&request)?;
        channel.write_all(&vec![0xAB; 100_000])?;
        channel.flush()?;
        // The client closes cleanly: read reports end of stream, not an error.
        let mut rest = Vec::new();
        channel.read_to_end(&mut rest)?;
        if !rest.is_empty() {
            return Err("unexpected trailing application data".into());
        }
        channel.close()?;
        Ok((key, peer))
    });

    let mut channel = client.connect(client_io, &server_id()?, deadline())?;
    ensure!(
        channel.peer() == &server_id()?,
        "client sees {:?}",
        channel.peer()
    );
    let mut key = [0u8; 32];
    channel.export(b"EXPORTER-test-application", b"ctx", &mut key)?;
    channel.write_all(b"ping")?;
    channel.flush()?;
    let mut echo = [0u8; 4];
    channel.read_exact(&mut echo)?;
    ensure!(&echo == b"ping", "echo {echo:?}");
    let mut bulk = vec![0u8; 100_000];
    channel.read_exact(&mut bulk)?;
    ensure!(bulk.iter().all(|b| *b == 0xAB), "bulk data corrupted");

    // Exporter: same label and context agree, another context differs, and
    // the binding's own label and context are refused.
    let mut other = [0u8; 32];
    channel.export(b"EXPORTER-test-application", b"other", &mut other)?;
    ensure!(other != key, "different contexts gave the same key");
    let profile = client.profile();
    let mut refused = [0u8; 32];
    ensure!(
        matches!(
            channel.export(
                profile.exporter_label(),
                profile.exporter_context(),
                &mut refused
            ),
            Err(Error::InvalidArgument(_))
        ),
        "the binding's label and context were exported"
    );
    ensure!(refused == [0u8; 32], "refused export wrote output");
    ensure!(
        matches!(
            channel.export(b"", b"", &mut refused),
            Err(Error::InvalidArgument(_))
        ),
        "empty label accepted"
    );
    ensure!(
        matches!(
            channel.export(&[b'x'; 250], b"", &mut refused),
            Err(Error::InvalidArgument(_))
        ),
        "250-byte label accepted"
    );
    ensure!(
        matches!(
            channel.export(b"EXPORTER-test", b"", &mut []),
            Err(Error::InvalidArgument(_))
        ),
        "empty output accepted"
    );

    let _carrier: S = channel.close()?;
    let (server_key, server_saw) = join(serving)??;
    ensure!(server_saw == client_id()?, "server sees {server_saw:?}");
    ensure!(
        server_key == key,
        "exporter values differ between the two ends"
    );
    Ok(())
}

#[test]
fn loopback_over_in_memory_pipe() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    let (client_io, server_io) = pipe();
    exercise(&client, &server, client_io, server_io)
}

#[test]
fn loopback_over_tcp() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let client_io = TcpStream::connect(listener.local_addr()?)?;
    let (server_io, _) = listener.accept()?;
    for socket in [&client_io, &server_io] {
        socket.set_read_timeout(Some(Duration::from_secs(60)))?;
        socket.set_write_timeout(Some(Duration::from_secs(60)))?;
    }
    exercise(&client, &server, client_io, server_io)
}

#[cfg(unix)]
#[test]
fn loopback_over_unix_socket() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    let (client_io, server_io) = std::os::unix::net::UnixStream::pair()?;
    exercise(&client, &server, client_io, server_io)
}

#[test]
fn several_handshakes_on_one_endpoint_and_explicit_profile() -> TestResult {
    // An explicit profile, as a program with existing fixed values builds it.
    let profile = Profile::builder()
        .alpn(b"example/1")
        .exporter_label(b"EXPORTER-example-transport-v1")
        .transcript_domain(b"example-transport/handshake/v1\0")
        .server_role_label(b"server-signs")
        .client_role_label(b"client-signs")
        .protocol_version(1)
        .freshness(Freshness::NoClock {
            replay_window: Duration::from_secs(60),
        })
        .build()?;
    let (client, server) = endpoint_pair(&profile)?;
    for _ in 0..3 {
        let (client_io, server_io) = pipe();
        exercise(&client, &server, client_io, server_io)?;
    }
    Ok(())
}

/// What the client and what the server got out of one handshake.
type Outcomes = (Result<(), Error>, Result<(), Error>);

/// Runs one handshake and returns both outcomes.
fn handshake(client: &Endpoint, server: &Endpoint, dial: &PeerId) -> Result<Outcomes, TestError> {
    let (client_io, server_io) = pipe();
    let server = server.clone();
    let serving = std::thread::spawn(move || server.accept(server_io, deadline()).map(|_| ()));
    let client_result = client.connect(client_io, dial, deadline()).map(|_| ());
    let server_result = join(serving)?;
    Ok((client_result, server_result))
}

#[test]
fn unknown_peers_are_refused_on_both_sides() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;

    // The client does not know that server name: refused before any I/O.
    let stranger = PeerId::new("server-unknown")?;
    let (io, mut other_end) = pipe();
    let result = client.connect(io, &stranger, deadline());
    ensure!(
        matches!(result, Err(Error::PeerRejected)),
        "unknown server dialled"
    );
    let mut probe = [0u8; 1];
    ensure!(
        matches!(other_end.read(&mut probe), Ok(0)),
        "bytes were sent to an unpinned server"
    );

    // The server does not know the client: it closes without signing; the
    // client only learns that it was rejected.
    let unknown_client = Endpoint::new(
        profile.clone(),
        PeerId::new("client-unknown")?,
        Arc::new(SeedSigner::from_seed(&[5; 32])?),
        pins()?.0,
    )?;
    let (client_result, server_result) = handshake(&unknown_client, &server, &server_id()?)?;
    ensure!(
        matches!(client_result, Err(Error::RejectedByPeer)),
        "client: {client_result:?}"
    );
    ensure!(
        matches!(server_result, Err(Error::PeerRejected)),
        "server: {server_result:?}"
    );

    // Known name, wrong key: same outward result for the server operator
    // as an unknown peer, and the client is not told why either.
    let impostor = Endpoint::new(
        profile.clone(),
        client_id()?,
        Arc::new(SeedSigner::from_seed(&[6; 32])?),
        pins()?.0,
    )?;
    let (client_result, server_result) = handshake(&impostor, &server, &server_id()?)?;
    ensure!(
        matches!(client_result, Err(Error::RejectedByPeer)),
        "client: {client_result:?}"
    );
    ensure!(
        matches!(server_result, Err(Error::PeerRejected)),
        "server: {server_result:?}"
    );

    // A server with the wrong key is refused by the client.
    let fake_server = Endpoint::new(
        profile.clone(),
        server_id()?,
        Arc::new(SeedSigner::from_seed(&[7; 32])?),
        pins()?.1,
    )?;
    let (client_result, server_result) = handshake(&client, &fake_server, &server_id()?)?;
    ensure!(
        matches!(client_result, Err(Error::PeerRejected)),
        "client: {client_result:?}"
    );
    ensure!(server_result.is_err(), "server: {server_result:?}");
    Ok(())
}

#[test]
fn wrong_recipient_is_refused() -> TestResult {
    let profile = test_profile()?;
    let (_, server) = endpoint_pair(&profile)?;
    // The client believes the server behind this connection is "server-c"
    // (and pins the real server's key under that name).
    let other_name = PeerId::new("server-c")?;
    let client_pins = PinnedPeers::new();
    client_pins.pin(
        other_name.clone(),
        &SeedSigner::from_seed(&SERVER_SEED)?.public_key(),
    )?;
    let client = Endpoint::new(
        profile,
        client_id()?,
        Arc::new(SeedSigner::from_seed(&CLIENT_SEED)?),
        Arc::new(client_pins),
    )?;
    let (client_result, server_result) = handshake(&client, &server, &other_name)?;
    ensure!(
        matches!(server_result, Err(Error::WrongRecipient)),
        "server: {server_result:?}"
    );
    ensure!(
        matches!(client_result, Err(Error::RejectedByPeer)),
        "client: {client_result:?}"
    );
    Ok(())
}

#[test]
fn profiles_that_differ_do_not_connect() -> TestResult {
    let base = || {
        Profile::builder()
            .alpn(b"example/1")
            .exporter_label(b"EXPORTER-example-v1")
            .transcript_domain(b"example/handshake/v1\0")
            .server_role_label(b"server-signs")
            .client_role_label(b"client-signs")
            .protocol_version(1)
            .freshness(Freshness::DEFAULT)
    };
    let reference = base().build()?;
    let (client, _) = endpoint_pair(&reference)?;

    // Another ALPN: the TLS layer already refuses.
    let (_, server) = endpoint_pair(&base().alpn(b"example/2").build()?)?;
    let (client_result, server_result) = handshake(&client, &server, &server_id()?)?;
    ensure!(
        matches!(client_result, Err(Error::Tls(_))),
        "alpn, client: {client_result:?}"
    );
    ensure!(
        matches!(server_result, Err(Error::Tls(_))),
        "alpn, server: {server_result:?}"
    );

    // Another exporter label, exporter context, transcript domain or role
    // label: the signatures cover different bytes.
    let variants = [
        base().exporter_label(b"EXPORTER-example-v2").build()?,
        base().exporter_context(b"context").build()?,
        base()
            .transcript_domain(b"example/handshake/v2\0")
            .build()?,
        base().server_role_label(b"server").build()?,
    ];
    for variant in variants {
        let (_, server) = endpoint_pair(&variant)?;
        let (client_result, server_result) = handshake(&client, &server, &server_id()?)?;
        ensure!(
            matches!(client_result, Err(Error::PeerRejected)),
            "client: {client_result:?}"
        );
        ensure!(server_result.is_err(), "server: {server_result:?}");
    }

    // Only the client's role label differs: the client accepts the server,
    // the server refuses the client.
    let (_, server) = endpoint_pair(&base().client_role_label(b"client").build()?)?;
    let (client_result, server_result) = handshake(&client, &server, &server_id()?)?;
    ensure!(
        matches!(server_result, Err(Error::PeerRejected)),
        "role, server: {server_result:?}"
    );
    ensure!(client_result.is_err(), "role, client: {client_result:?}");

    // Another proof version.
    let (_, server) = endpoint_pair(&base().protocol_version(2).build()?)?;
    let (client_result, server_result) = handshake(&client, &server, &server_id()?)?;
    ensure!(
        matches!(server_result, Err(Error::UnsupportedVersion(1))),
        "version, server: {server_result:?}"
    );
    ensure!(
        matches!(client_result, Err(Error::RejectedByPeer)),
        "version, client: {client_result:?}"
    );
    Ok(())
}

#[test]
fn admission_hook_runs_before_the_server_signs() -> TestResult {
    let profile = test_profile()?;
    let (client_pins, server_pins) = pins()?;
    let signatures = Arc::new(AtomicUsize::new(0));
    let counted = signatures.clone();
    let server_key = SeedSigner::from_seed(&SERVER_SEED)?;
    let counting_signer = SignerFn::new(move |transcript: &Transcript| {
        counted.fetch_add(1, Ordering::SeqCst);
        crypt_guard_tls::ProofSigner::sign(&server_key, transcript)
    });
    let asked = Arc::new(AtomicUsize::new(0));
    let asked_in_hook = asked.clone();
    let server = Endpoint::new(
        profile.clone(),
        server_id()?,
        Arc::new(counting_signer),
        server_pins,
    )?
    .with_admission(Arc::new(move |claimed: &PeerId| {
        asked_in_hook.fetch_add(1, Ordering::SeqCst);
        claimed.as_str() != "client-a"
    }));
    let client = Endpoint::new(
        profile,
        client_id()?,
        Arc::new(SeedSigner::from_seed(&CLIENT_SEED)?),
        client_pins,
    )?;
    let (client_result, server_result) = handshake(&client, &server, &server_id()?)?;
    ensure!(
        matches!(server_result, Err(Error::AdmissionDenied)),
        "server: {server_result:?}"
    );
    ensure!(
        matches!(client_result, Err(Error::RejectedByPeer)),
        "client: {client_result:?}"
    );
    ensure!(asked.load(Ordering::SeqCst) == 1, "hook calls");
    ensure!(
        signatures.load(Ordering::SeqCst) == 0,
        "the server signed for a client that was not admitted"
    );
    Ok(())
}

#[test]
fn a_failing_signer_is_reported_and_closes_the_connection() -> TestResult {
    let profile = test_profile()?;
    let (client_pins, _) = pins()?;
    let (_, server) = endpoint_pair(&profile)?;
    let client = Endpoint::new(
        profile,
        client_id()?,
        Arc::new(SignerFn::new(|_: &Transcript| {
            Err(SignError::new("key service not reachable"))
        })),
        client_pins,
    )?;
    let (client_result, server_result) = handshake(&client, &server, &server_id()?)?;
    ensure!(
        matches!(&client_result, Err(Error::Sign(error)) if error.reason() == "key service not reachable"),
        "client: {client_result:?}"
    );
    ensure!(
        matches!(server_result, Err(Error::RejectedByPeer)),
        "server: {server_result:?}"
    );
    Ok(())
}

#[test]
fn silent_tcp_peer_times_out_through_the_socket_timeout() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;

    // Client against a server that accepts the TCP connection and is silent.
    let socket = TcpStream::connect(listener.local_addr()?)?;
    let (_silent, _) = listener.accept()?;
    socket.set_read_timeout(Some(Duration::from_millis(200)))?;
    let started = Instant::now();
    let result = client.connect(socket, &server_id()?, deadline());
    ensure!(
        matches!(result, Err(Error::TimedOut)),
        "client: {:?}",
        result.map(|_| "a channel")
    );
    ensure!(
        started.elapsed() < Duration::from_secs(30),
        "took {:?}",
        started.elapsed()
    );

    // Server against a client that connects and is silent.
    let _silent = TcpStream::connect(listener.local_addr()?)?;
    let (socket, _) = listener.accept()?;
    socket.set_read_timeout(Some(Duration::from_millis(200)))?;
    let result = server.accept(socket, deadline());
    ensure!(
        matches!(result, Err(Error::TimedOut)),
        "server: {:?}",
        result.map(|_| "a channel")
    );
    Ok(())
}

#[test]
fn a_channel_is_the_only_way_to_application_io() -> TestResult {
    // Compile-time statement (see also the compile_fail doc tests in the
    // crate documentation): `Channel` is `Read + Write`.
    fn application_io<T: Read + Write>() {}
    application_io::<Channel<TcpStream>>();
    Ok(())
}

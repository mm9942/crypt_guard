//! Attacks and misbehaving peers that need a TLS session without the
//! proof: a man in the middle that terminates both legs, garbage and
//! oversized frames inside TLS, stalled and dripping peers.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::support::{
    client_id, endpoint_pair, ensure, join, pipe, server_id, test_profile, TestResult,
};
use crate::channel::{read_frame, write_frame, DeadlineIo};
use crate::endpoint::{client_handshake, server_handshake};
use crate::proof::messages::{ClientHello, ServerHello};
use crate::{tls, Endpoint, Error, PeerId, PinnedPeers, SeedSigner};

/// The attacker terminates TLS towards both endpoints with its own keys
/// (it runs the very same TLS configuration, so both handshakes succeed)
/// and forwards the proof messages unchanged. The two legs have different
/// exporter values, so the server's signature does not verify at the
/// client.
#[test]
fn relayed_proof_across_two_tls_sessions_fails() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    let (client_io, mitm_client_side) = pipe();
    let (mitm_server_side, server_io) = pipe();
    let cap = profile.limits().max_frame_len();

    let server_thread = std::thread::spawn(move || server.accept(server_io, None).map(|_| ()));

    let mitm_profile = profile.clone();
    let mitm = std::thread::spawn(move || -> Result<(bool, usize), Error> {
        let fake_server = tls::server_config(&mitm_profile)?;
        let fake_client = tls::client_config(&mitm_profile)?;
        let (mut to_client, binding_client_leg) = server_handshake(
            &fake_server,
            &mitm_profile,
            DeadlineIo::new(mitm_client_side, None),
        )?;
        let (mut to_server, binding_server_leg) = client_handshake(
            &fake_client,
            &mitm_profile,
            DeadlineIo::new(mitm_server_side, None),
        )?;
        let bindings_differ = *binding_client_leg != *binding_server_leg;
        let mut forwarded = 0;
        // ClientHello →, ServerHello ←, ClientFinish →, ServerAccept ←
        for step in 0..4 {
            let frame = if step % 2 == 0 {
                read_frame(&mut to_client, cap)
            } else {
                read_frame(&mut to_server, cap)
            };
            let Ok(frame) = frame else { break };
            if step % 2 == 0 {
                write_frame(&mut to_server, &frame, cap)?;
            } else {
                write_frame(&mut to_client, &frame, cap)?;
            }
            forwarded += 1;
        }
        Ok((bindings_differ, forwarded))
    });

    let client_result = client.connect(client_io, &server_id()?, None);
    ensure!(
        matches!(client_result, Err(Error::PeerRejected)),
        "the client accepted a relayed proof: {:?}",
        client_result.map(|_| "a channel")
    );
    let (bindings_differ, forwarded) = join(mitm)??;
    ensure!(bindings_differ, "both legs had the same exporter value");
    // ClientHello and ServerHello were relayed; the client then refused,
    // so no ClientFinish and no ServerAccept ever existed.
    ensure!(forwarded == 2, "forwarded {forwarded} frames");
    let server_result = join(server_thread)?;
    ensure!(
        server_result.is_err(),
        "the server accepted a relayed proof"
    );
    Ok(())
}

/// Same attacker, but now it also holds a key the *client* pins for the
/// server name (a compromised or mis-pinned server key is out of scope;
/// this shows the other direction): it cannot pass as the client towards
/// the real server, because the client's signature covers the other leg.
#[test]
fn a_client_signature_from_another_session_fails_at_the_server() -> TestResult {
    let profile = test_profile()?;
    let (_, server) = endpoint_pair(&profile)?;
    // The victim client is tricked into a full handshake with the attacker
    // (the attacker's key is pinned under the server's name at the victim).
    let attacker_key = SeedSigner::from_seed(&[9; 32])?;
    let victim_pins = PinnedPeers::new();
    victim_pins.pin(server_id()?, &attacker_key.public_key())?;
    let victim = Endpoint::new(
        profile.clone(),
        client_id()?,
        Arc::new(SeedSigner::from_seed(&[1; 32])?),
        Arc::new(victim_pins),
    )?;
    // The attacker answers the victim as "server-b" and accepts anyone.
    struct Anyone;
    impl crate::PeerVerifier for Anyone {
        fn verify(
            &self,
            _peer: &PeerId,
            _transcript: &crate::Transcript,
            _signature: &[u8],
        ) -> Result<(), crate::VerifyError> {
            Ok(())
        }
    }

    let (victim_io, attacker_victim_side) = pipe();
    let (attacker_server_side, server_io) = pipe();
    let cap = profile.limits().max_frame_len();
    let server_thread = std::thread::spawn(move || server.accept(server_io, None).map(|_| ()));
    let victim_thread = std::thread::spawn(move || {
        victim
            .connect(victim_io, &PeerId::new("server-b")?, None)
            .map(|_| ())
    });

    let fake_server = tls::server_config(&profile)?;
    let fake_client = tls::client_config(&profile)?;
    let (mut to_victim, victim_binding) = server_handshake(
        &fake_server,
        &profile,
        DeadlineIo::new(attacker_victim_side, None),
    )?;
    let (mut to_server, _) = client_handshake(
        &fake_client,
        &profile,
        DeadlineIo::new(attacker_server_side, None),
    )?;

    // Relay the victim's hello to the real server, keep its ServerHello.
    let hello = read_frame(&mut to_victim, cap)?;
    write_frame(&mut to_server, &hello, cap)?;
    let real_server_hello = read_frame(&mut to_server, cap)?;
    let real = ServerHello::decode(&real_server_hello, &profile.limits())?;
    let victim_hello = ClientHello::decode(&hello, &profile.limits())?;

    // Towards the victim the attacker signs itself (it holds the pinned
    // key), reusing the real server's nonce and time so that the victim
    // signs exactly the field values the real server expects, except for
    // the binding, which the attacker cannot choose.
    let replay = crate::ReplayCache::for_profile(&profile);
    let request = crate::proof::ServerProof::on_client_hello(
        &profile,
        &server_id()?,
        *victim_binding,
        &hello,
        real.server_nonce,
        real.server_time_ms,
        &Anyone,
        &replay,
        None,
    )?;
    ensure!(
        request.claimed_client() == &victim_hello.client,
        "client id"
    );
    let signature = crate::ProofSigner::sign(&attacker_key, request.transcript())?;
    let (_, forged_server_hello) = request.finish(signature)?;
    write_frame(&mut to_victim, &forged_server_hello, cap)?;

    // The victim accepts the attacker and signs. Relay that signature.
    let victim_finish = read_frame(&mut to_victim, cap)?;
    write_frame(&mut to_server, &victim_finish, cap)?;

    let server_result = join(server_thread)?;
    ensure!(
        matches!(server_result, Err(Error::PeerRejected)),
        "the real server accepted a signature made for another session: {server_result:?}"
    );
    drop(to_victim);
    drop(to_server);
    let _ = join(victim_thread)?;
    Ok(())
}

/// A peer that completed TLS but then sends an oversized, truncated or
/// malformed proof frame.
#[test]
fn bad_frames_inside_tls_are_refused() -> TestResult {
    let profile = test_profile()?;
    let (client, _) = endpoint_pair(&profile)?;
    let cases: [(&'static [u8], &'static str); 4] = [
        (&[0x00, 0x00, 0x40, 0x01], "oversized"),
        (&[0x00, 0x00, 0x00, 0x0A, 0x02, 0x00, 0x01], "truncated"),
        (&[0x00, 0x00, 0x00, 0x01, 0x04], "wrong message"),
        (&[], "silent close"),
    ];
    for (bytes, name) in cases {
        let (ours, theirs) = pipe();
        let peer_profile = profile.clone();
        let peer = std::thread::spawn(move || -> Result<(), Error> {
            let config = tls::server_config(&peer_profile)?;
            let (mut stream, _) =
                server_handshake(&config, &peer_profile, DeadlineIo::new(theirs, None))?;
            let cap = peer_profile.limits().max_frame_len();
            let _client_hello = read_frame(&mut stream, cap)?;
            stream.write_all(bytes).map_err(Error::Io)?;
            stream.flush().map_err(Error::Io)?;
            if name == "silent close" {
                stream.conn.send_close_notify();
                stream.flush().map_err(Error::Io)?;
            }
            Ok(())
        });
        let result = client.connect(ours, &server_id()?, None);
        let ok = match (name, &result) {
            ("oversized", Err(Error::FrameTooLarge(16385))) => true,
            ("truncated", Err(Error::Io(error))) => {
                error.kind() == std::io::ErrorKind::UnexpectedEof
            }
            ("wrong message", Err(Error::Malformed(_))) => true,
            ("silent close", Err(Error::RejectedByPeer)) => true,
            _ => false,
        };
        ensure!(ok, "{name}: got {:?}", result.map(|_| "a channel"));
        join(peer)??;
    }
    Ok(())
}

/// A peer that keeps sending single bytes of a TLS record never lets a
/// read block for long; the deadline, checked between I/O calls, ends it.
#[test]
fn dripping_peer_hits_the_deadline_on_both_sides() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    for dialling in [true, false] {
        let (ours, mut theirs) = pipe();
        let dripper = std::thread::spawn(move || {
            // Header of a 16 KiB handshake record, then its content, slowly.
            let mut byte_count = 0u32;
            for byte in [0x16u8, 0x03, 0x03, 0x40, 0x00]
                .into_iter()
                .chain(std::iter::repeat(0x00))
            {
                if theirs.write_all(&[byte]).is_err() {
                    break;
                }
                byte_count += 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            byte_count
        });
        let started = Instant::now();
        let deadline = Some(started + Duration::from_millis(300));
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
            elapsed >= Duration::from_millis(300) && elapsed < Duration::from_secs(20),
            "dialling={dialling}: returned after {elapsed:?}"
        );
        let sent = join(dripper)?;
        ensure!(sent > 5, "the peer sent only {sent} bytes");
    }
    Ok(())
}

/// A deadline in the past fails before any byte is exchanged.
#[test]
fn expired_deadline_fails_immediately() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    let past = Instant::now();
    std::thread::sleep(Duration::from_millis(2));
    let (ours, mut theirs) = pipe();
    let result = client.connect(ours, &server_id()?, Some(past));
    ensure!(matches!(result, Err(Error::TimedOut)), "client");
    let mut probe = [0u8; 1];
    ensure!(
        matches!(theirs.read(&mut probe), Ok(0)),
        "the client wrote before checking the deadline"
    );
    let (ours, _theirs) = pipe();
    let result = server.accept(ours, Some(past));
    ensure!(matches!(result, Err(Error::TimedOut)), "server");
    Ok(())
}

/// The pending-accept cap refuses further handshakes while one is stuck.
#[test]
fn pending_accept_cap_is_enforced_and_released() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    let server = server.with_max_pending_accepts(1);

    // First accept blocks on a silent peer.
    let (stuck_io, stuck_peer) = pipe();
    let blocked_server = server.clone();
    let blocked = std::thread::spawn(move || blocked_server.accept(stuck_io, None).map(|_| ()));
    // Wait until that accept holds the slot.
    let waited = Instant::now();
    loop {
        let (io, _peer) = pipe();
        match server.accept(io, Some(Instant::now())) {
            Err(Error::AdmissionDenied) => break,
            Err(Error::TimedOut) => {}
            other => {
                return Err(
                    format!("unexpected probe result {:?}", other.map(|_| "channel")).into(),
                )
            }
        }
        ensure!(
            waited.elapsed() < Duration::from_secs(20),
            "the first accept never took its slot"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    // Release it: the silent peer goes away.
    drop(stuck_peer);
    ensure!(join(blocked)?.is_err(), "the stuck accept succeeded");

    // The slot is free again: a real handshake works.
    let (client_io, server_io) = pipe();
    let serving =
        std::thread::spawn(move || server.accept(server_io, None).map(|c| c.peer().clone()));
    let channel = client.connect(client_io, &server_id()?, None)?;
    ensure!(channel.peer() == &server_id()?, "peer");
    ensure!(join(serving)?? == client_id()?, "client id at the server");
    Ok(())
}

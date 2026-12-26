//! The proof state machine and the message codecs, driven without any I/O.

#[macro_use]
mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::{
    client_id, pins, server_id, test_profile, AcceptAll, TestError, TestResult, CLIENT_SEED,
    SERVER_SEED,
};
use crypt_guard_tls::proof::messages::{ClientFinish, ClientHello, ServerAccept, ServerHello};
use crypt_guard_tls::proof::{ClientProof, ServerProof};
use crypt_guard_tls::{
    Error, Freshness, Limits, PeerId, PeerVerifier, PinnedPeers, Profile, ProofSigner, ReplayCache,
    ReplayOverflow, Role, SeedSigner, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
};

const NOW: u64 = 1_700_000_000_000;
const BINDING: [u8; 32] = [0x11; 32];
const CLIENT_NONCE: [u8; 32] = [3; 32];
const SERVER_NONCE: [u8; 32] = [0xA5; 32];

struct World {
    profile: Profile,
    client: PeerId,
    server: PeerId,
    client_key: SeedSigner,
    server_key: SeedSigner,
    client_pins: Arc<PinnedPeers>,
    server_pins: Arc<PinnedPeers>,
    replay: ReplayCache,
}

fn world_with(profile: Profile) -> Result<World, TestError> {
    let (client_pins, server_pins) = pins()?;
    Ok(World {
        replay: ReplayCache::for_profile(&profile),
        profile,
        client: client_id()?,
        server: server_id()?,
        client_key: SeedSigner::from_seed(&CLIENT_SEED)?,
        server_key: SeedSigner::from_seed(&SERVER_SEED)?,
        client_pins,
        server_pins,
    })
}

fn world() -> Result<World, TestError> {
    world_with(test_profile()?)
}

impl World {
    fn client_hello(&self, nonce: [u8; 32], now: u64) -> Result<(ClientProof, Vec<u8>), Error> {
        ClientProof::start(
            &self.profile,
            &self.client,
            &self.server,
            BINDING,
            nonce,
            now,
        )
    }

    /// Server side up to and including the ServerHello.
    fn server_hello(
        &self,
        hello: &[u8],
        binding: [u8; 32],
        now: u64,
    ) -> Result<(crypt_guard_tls::proof::ServerAwaitFinish, Vec<u8>), Error> {
        let request = ServerProof::on_client_hello(
            &self.profile,
            &self.server,
            binding,
            hello,
            SERVER_NONCE,
            now,
            &*self.server_pins,
            &self.replay,
            None,
        )?;
        let signature = self.server_key.sign(request.transcript())?;
        request.finish(signature)
    }

    /// One complete, honest run at time `now` with the given client nonce.
    fn full_run(&self, nonce: [u8; 32], now: u64) -> Result<(PeerId, PeerId), Error> {
        let (client, hello) = self.client_hello(nonce, now)?;
        let (server, server_hello) = self.server_hello(&hello, BINDING, now)?;
        let request = client.on_server_hello(&server_hello, &*self.client_pins, now)?;
        let signature = self.client_key.sign(request.transcript())?;
        let (client, finish) = request.finish(signature)?;
        let (seen_client, accept) =
            server.on_client_finish(&finish, &*self.server_pins, &self.replay, now)?;
        let seen_server = client.on_server_accept(&accept)?;
        Ok((seen_client, seen_server))
    }
}

#[test]
fn honest_run_authenticates_both_sides() -> TestResult {
    let world = world()?;
    let (seen_client, seen_server) = world.full_run(CLIENT_NONCE, NOW)?;
    ensure!(seen_client == world.client, "server saw {seen_client:?}");
    ensure!(seen_server == world.server, "client saw {seen_server:?}");
    ensure!(
        world.replay.live_entries(NOW) == 1,
        "replay entry not recorded"
    );
    Ok(())
}

#[test]
fn transcript_has_the_specified_layout() -> TestResult {
    // The constants of the public project this crate is compatible with.
    let profile = Profile::builder()
        .alpn(b"http/1.1")
        .exporter_label(b"EXPORTER-harw-node-transport-v1")
        .transcript_domain(b"harw-node-transport/handshake/v1\0")
        .server_role_label(b"server-signs")
        .client_role_label(b"client-signs")
        .protocol_version(1)
        .freshness(Freshness::DEFAULT)
        .build()?;
    let client = PeerId::new("node-b")?;
    let server = PeerId::new("node-a")?;
    let verifier = AcceptAll::default();
    let replay = ReplayCache::for_profile(&profile);

    let (proof, hello) =
        ClientProof::start(&profile, &client, &server, BINDING, CLIENT_NONCE, NOW)?;
    let mut expected_hello = vec![0x01, 0x00, 0x01, 0x00, 0x06];
    expected_hello.extend_from_slice(b"node-b");
    expected_hello.extend_from_slice(&[0x00, 0x06]);
    expected_hello.extend_from_slice(b"node-a");
    expected_hello.extend_from_slice(&CLIENT_NONCE);
    expected_hello.extend_from_slice(&NOW.to_be_bytes());
    ensure!(hello == expected_hello, "ClientHello encoding");

    let request = ServerProof::on_client_hello(
        &profile,
        &server,
        BINDING,
        &hello,
        SERVER_NONCE,
        NOW + 5,
        &verifier,
        &replay,
        None,
    )?;
    let expected = |role: &[u8]| {
        let mut bytes = b"harw-node-transport/handshake/v1\0".to_vec();
        bytes.extend_from_slice(&[0, 0, 0, 12]);
        bytes.extend_from_slice(role);
        bytes.extend_from_slice(&[0x00, 0x01]);
        bytes.extend_from_slice(&[0, 0, 0, 6]);
        bytes.extend_from_slice(b"node-b");
        bytes.extend_from_slice(&[0, 0, 0, 6]);
        bytes.extend_from_slice(b"node-a");
        bytes.extend_from_slice(&CLIENT_NONCE);
        bytes.extend_from_slice(&SERVER_NONCE);
        bytes.extend_from_slice(&NOW.to_be_bytes());
        bytes.extend_from_slice(&(NOW + 5).to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 32]);
        bytes.extend_from_slice(&BINDING);
        bytes
    };
    let server_signed = request.transcript();
    ensure!(server_signed.role() == Role::Server, "role");
    ensure!(
        server_signed.domain() == b"harw-node-transport/handshake/v1\0",
        "domain accessor"
    );
    ensure!(
        server_signed.as_bytes() == expected(b"server-signs"),
        "server transcript bytes"
    );
    ensure!(
        server_signed.as_bytes().len() == 175 + 6 + 6,
        "server transcript length {}",
        server_signed.as_bytes().len()
    );

    let placeholder = vec![0xEE; 7];
    let (awaiting, server_hello) = request.finish(placeholder.clone())?;
    let mut expected_server_hello = vec![0x02, 0x00, 0x01, 0x00, 0x06];
    expected_server_hello.extend_from_slice(b"node-a");
    expected_server_hello.extend_from_slice(&SERVER_NONCE);
    expected_server_hello.extend_from_slice(&(NOW + 5).to_be_bytes());
    expected_server_hello.extend_from_slice(&[0, 0, 0, 7]);
    expected_server_hello.extend_from_slice(&placeholder);
    ensure!(
        server_hello == expected_server_hello,
        "ServerHello encoding"
    );

    let request = proof.on_server_hello(&server_hello, &verifier, NOW)?;
    ensure!(
        verifier.last().as_deref() == Some(expected(b"server-signs").as_slice()),
        "the client verified other bytes than the server signed"
    );
    ensure!(request.transcript().role() == Role::Client, "role");
    ensure!(
        request.transcript().as_bytes() == expected(b"client-signs"),
        "client transcript bytes"
    );
    let (awaiting_accept, finish) = request.finish(placeholder.clone())?;
    let mut expected_finish = vec![0x03, 0, 0, 0, 7];
    expected_finish.extend_from_slice(&placeholder);
    ensure!(finish == expected_finish, "ClientFinish encoding");

    let (peer, accept) = awaiting.on_client_finish(&finish, &verifier, &replay, NOW)?;
    ensure!(
        verifier.last().as_deref() == Some(expected(b"client-signs").as_slice()),
        "the server verified other bytes than the client signed"
    );
    ensure!(peer == client, "peer");
    ensure!(accept == [0x04], "ServerAccept encoding");
    ensure!(
        awaiting_accept.on_server_accept(&accept)? == server,
        "server id"
    );
    Ok(())
}

#[test]
fn relayed_proof_with_another_binding_fails_in_both_directions() -> TestResult {
    let world = world()?;
    let other_binding = [0x22; 32];

    // Server signs for its session; the client is on another session.
    let (client, hello) = world.client_hello(CLIENT_NONCE, NOW)?;
    let (_, server_hello) = world.server_hello(&hello, other_binding, NOW)?;
    ensure!(
        matches!(
            client.on_server_hello(&server_hello, &*world.client_pins, NOW),
            Err(Error::PeerRejected)
        ),
        "client accepted a signature over another binding"
    );

    // Even a client that would accept anything produces a signature that
    // is useless on the other session.
    let (client, hello) = world.client_hello(CLIENT_NONCE, NOW)?;
    let (server, server_hello) = world.server_hello(&hello, other_binding, NOW)?;
    let careless = AcceptAll::default();
    let request = client.on_server_hello(&server_hello, &careless, NOW)?;
    let signature = world.client_key.sign(request.transcript())?;
    let (_, finish) = request.finish(signature)?;
    ensure!(
        matches!(
            server.on_client_finish(&finish, &*world.server_pins, &world.replay, NOW),
            Err(Error::PeerRejected)
        ),
        "server accepted a signature over another binding"
    );
    ensure!(
        world.replay.live_entries(NOW) == 0,
        "a failed verification was recorded in the replay cache"
    );
    Ok(())
}

#[test]
fn reflected_server_signature_is_not_a_client_signature() -> TestResult {
    // A server that pins its own key under its own name (the worst case for
    // reflection): the attacker names the server as client and sends the
    // server's own signature back.
    let profile = test_profile()?;
    let server = server_id()?;
    let server_key = SeedSigner::from_seed(&SERVER_SEED)?;
    let pins = PinnedPeers::new();
    pins.pin(server.clone(), &server_key.public_key())?;
    let replay = ReplayCache::for_profile(&profile);

    let (_, hello) = ClientProof::start(&profile, &server, &server, BINDING, CLIENT_NONCE, NOW)?;
    let request = ServerProof::on_client_hello(
        &profile,
        &server,
        BINDING,
        &hello,
        SERVER_NONCE,
        NOW,
        &pins,
        &replay,
        None,
    )?;
    let server_signature = server_key.sign(request.transcript())?;
    let (awaiting, server_hello) = request.finish(server_signature.clone())?;
    let reflected = ClientFinish {
        signature: ServerHello::decode(&server_hello, &profile.limits())?.signature,
    }
    .encode(&profile.limits())?;
    ensure!(
        matches!(
            awaiting.on_client_finish(&reflected, &pins, &replay, NOW),
            Err(Error::PeerRejected)
        ),
        "a reflected server signature was accepted as the client's"
    );
    ensure!(
        server_signature.len() == ML_DSA_65_SIGNATURE_LEN,
        "signature length"
    );
    Ok(())
}

#[test]
fn server_screens_the_hello_in_the_specified_order() -> TestResult {
    let world = world()?;
    let limits = world.profile.limits();
    let hello = |version: u16, client: &str, server: &str, time: u64| -> Result<Vec<u8>, Error> {
        ClientHello {
            version,
            client: PeerId::new(client)?,
            server: PeerId::new(server)?,
            client_nonce: CLIENT_NONCE,
            client_time_ms: time,
        }
        .encode(&limits)
    };
    let screen = |payload: &[u8]| world.server_hello(payload, BINDING, NOW).map(|_| ());

    // Everything wrong at once: the version is reported first.
    ensure!(
        matches!(
            screen(&hello(7, "stranger", "elsewhere", 0)?),
            Err(Error::UnsupportedVersion(7))
        ),
        "version"
    );
    ensure!(
        matches!(
            screen(&hello(1, "stranger", "elsewhere", 0)?),
            Err(Error::WrongRecipient)
        ),
        "recipient"
    );
    ensure!(
        matches!(
            screen(&hello(1, "stranger", "server-b", 0)?),
            Err(Error::PeerRejected)
        ),
        "unknown peer"
    );
    ensure!(
        matches!(
            screen(&hello(1, "client-a", "server-b", 0)?),
            Err(Error::Stale)
        ),
        "freshness"
    );
    // Identifiers are compared bytewise: no trimming, no case folding.
    ensure!(
        matches!(
            screen(&hello(1, "client-a", "Server-b", NOW)?),
            Err(Error::WrongRecipient)
        ),
        "case-folded recipient"
    );
    ensure!(
        matches!(
            screen(&hello(1, "client-a ", "server-b", NOW)?),
            Err(Error::PeerRejected)
        ),
        "trimmed client"
    );
    screen(&hello(1, "client-a", "server-b", NOW)?)?;
    Ok(())
}

#[test]
fn clock_skew_is_enforced_on_both_sides_and_noclock_ignores_it() -> TestResult {
    let world = world()?; // 30 s
    let skew = 30_000;
    for (offset_ok, client_time) in [
        (true, NOW - skew),
        (true, NOW + skew),
        (false, NOW - skew - 1),
        (false, NOW + skew + 1),
    ] {
        let (_, hello) = world.client_hello(CLIENT_NONCE, client_time)?;
        let result = world.server_hello(&hello, BINDING, NOW).map(|_| ());
        ensure!(
            result.is_ok() == offset_ok && (offset_ok || matches!(result, Err(Error::Stale))),
            "server, client time {client_time}: {result:?}"
        );
    }
    // The client checks the server's timestamp the same way.
    for (offset_ok, client_now) in [
        (true, NOW + skew),
        (true, NOW - skew),
        (false, NOW + skew + 1),
        (false, NOW - skew - 1),
    ] {
        let (client, hello) = world.client_hello(CLIENT_NONCE, NOW)?;
        let (_, server_hello) = world.server_hello(&hello, BINDING, NOW)?;
        let result = client
            .on_server_hello(&server_hello, &*world.client_pins, client_now)
            .map(|_| ());
        ensure!(
            result.is_ok() == offset_ok && (offset_ok || matches!(result, Err(Error::Stale))),
            "client at {client_now}: {result:?}"
        );
    }

    // NoClock: a day of difference in both directions is accepted.
    let profile = Profile::for_application(
        "crypt-guard-tls/no-clock",
        Freshness::NoClock {
            replay_window: Duration::from_secs(600),
        },
    )?;
    let world = world_with(profile)?;
    let day = 86_400_000;
    let (client, hello) = world.client_hello(CLIENT_NONCE, NOW - day)?;
    let (server, server_hello) = world.server_hello(&hello, BINDING, NOW + day)?;
    let request = client.on_server_hello(&server_hello, &*world.client_pins, NOW - day)?;
    let signature = world.client_key.sign(request.transcript())?;
    let (_, finish) = request.finish(signature)?;
    server.on_client_finish(&finish, &*world.server_pins, &world.replay, NOW + day)?;
    // The replay window is the configured one, not derived from a skew.
    ensure!(
        world.replay.live_entries(NOW + day + 599_999) == 1,
        "expired early"
    );
    ensure!(
        world.replay.live_entries(NOW + day + 600_000) == 0,
        "not expired"
    );
    Ok(())
}

#[test]
fn replayed_hello_is_refused_until_the_window_passed() -> TestResult {
    let world = world()?;
    world.full_run(CLIENT_NONCE, NOW)?;
    let (_, hello) = world.client_hello(CLIENT_NONCE, NOW)?;
    ensure!(
        matches!(
            world.server_hello(&hello, BINDING, NOW + 1).map(|_| ()),
            Err(Error::Replay)
        ),
        "replayed hello accepted"
    );
    // Another nonce is fine.
    world.full_run([4; 32], NOW)?;
    // Retention is 2 * 30 s + 1 s. One millisecond before the end the entry
    // is still there (the hello itself is stale by then anyway).
    ensure!(
        world.replay.live_entries(NOW + 60_999) == 2,
        "expired early"
    );
    ensure!(world.replay.live_entries(NOW + 61_000) == 0, "not expired");

    // Two handshakes race with the same nonce: both pass the screening,
    // only the first to finish is recorded.
    let world = self::world()?;
    let run_to_finish = |world: &World| -> Result<_, Error> {
        let (client, hello) = world.client_hello(CLIENT_NONCE, NOW)?;
        let (server, server_hello) = world.server_hello(&hello, BINDING, NOW)?;
        let request = client.on_server_hello(&server_hello, &*world.client_pins, NOW)?;
        let signature = world.client_key.sign(request.transcript())?;
        let (_, finish) = request.finish(signature)?;
        Ok((server, finish))
    };
    let (first, first_finish) = run_to_finish(&world)?;
    let (second, second_finish) = run_to_finish(&world)?;
    first.on_client_finish(&first_finish, &*world.server_pins, &world.replay, NOW)?;
    ensure!(
        matches!(
            second.on_client_finish(&second_finish, &*world.server_pins, &world.replay, NOW),
            Err(Error::Replay)
        ),
        "the same nonce was committed twice"
    );
    Ok(())
}

#[test]
fn replay_cache_quota_and_capacity() -> TestResult {
    let nonce = |n: u8| [n; 32];
    // Per-client quota 2, capacity 3, fail closed.
    let profile = test_profile()?.with_replay_cache(3, 2, ReplayOverflow::FailClosed)?;
    let world = world_with(profile)?;
    world.full_run(nonce(1), NOW)?;
    world.full_run(nonce(2), NOW)?;
    ensure!(
        matches!(world.full_run(nonce(3), NOW), Err(Error::ReplayCacheFull)),
        "the client exceeded its quota"
    );
    ensure!(world.replay.live_entries(NOW) == 2, "entries");
    // Another client is not locked out by the first one's full quota.
    let other = PeerId::new("client-other")?;
    let other_key = SeedSigner::from_seed(&[8; 32])?;
    world
        .server_pins
        .pin(other.clone(), &other_key.public_key())?;
    let run_other = |n: u8, now: u64| -> Result<(), Error> {
        let (client, hello) = ClientProof::start(
            &world.profile,
            &other,
            &world.server,
            BINDING,
            nonce(n),
            now,
        )?;
        let (server, server_hello) = world.server_hello(&hello, BINDING, now)?;
        let request = client.on_server_hello(&server_hello, &*world.client_pins, now)?;
        let signature = other_key.sign(request.transcript())?;
        let (_, finish) = request.finish(signature)?;
        server
            .on_client_finish(&finish, &*world.server_pins, &world.replay, now)
            .map(|_| ())
    };
    run_other(1, NOW)?;
    ensure!(world.replay.live_entries(NOW) == 3, "entries");
    // Now the cache as a whole is full.
    ensure!(
        matches!(run_other(2, NOW), Err(Error::ReplayCacheFull)),
        "capacity exceeded"
    );
    // After the window the quota is free again.
    world.full_run(nonce(3), NOW + 61_000)?;

    // Same sizes, evicting: the oldest entry of that client goes.
    let profile = test_profile()?.with_replay_cache(3, 2, ReplayOverflow::EvictOldest)?;
    let world = world_with(profile)?;
    world.full_run(nonce(1), NOW)?;
    world.full_run(nonce(2), NOW)?;
    world.full_run(nonce(3), NOW)?;
    ensure!(
        world.replay.live_entries(NOW) == 2,
        "entries after eviction"
    );
    // nonce 1 was forgotten, nonce 2 and 3 are still refused.
    let (_, hello) = world.client_hello(nonce(2), NOW)?;
    ensure!(
        matches!(
            world.server_hello(&hello, BINDING, NOW).map(|_| ()),
            Err(Error::Replay)
        ),
        "a live entry was evicted"
    );
    let (_, hello) = world.client_hello(nonce(1), NOW)?;
    world.server_hello(&hello, BINDING, NOW)?;
    Ok(())
}

#[test]
fn admission_hook_sees_only_screened_clients() -> TestResult {
    let world = world()?;
    let calls = AtomicUsize::new(0);
    let deny = |claimed: &PeerId| {
        calls.fetch_add(1, Ordering::SeqCst);
        claimed.as_str() != "client-a"
    };
    let screen = |client: &PeerId, now: u64| {
        let (_, hello) = ClientProof::start(
            &world.profile,
            client,
            &world.server,
            BINDING,
            CLIENT_NONCE,
            now,
        )?;
        ServerProof::on_client_hello(
            &world.profile,
            &world.server,
            BINDING,
            &hello,
            SERVER_NONCE,
            NOW,
            &*world.server_pins,
            &world.replay,
            Some(&deny),
        )
        .map(|_| ())
    };
    // Unknown and stale clients never reach the hook.
    ensure!(
        matches!(
            screen(&PeerId::new("stranger")?, NOW),
            Err(Error::PeerRejected)
        ),
        "unknown"
    );
    ensure!(
        matches!(screen(&world.client, 0), Err(Error::Stale)),
        "stale"
    );
    ensure!(calls.load(Ordering::SeqCst) == 0, "hook called too early");
    ensure!(
        matches!(screen(&world.client, NOW), Err(Error::AdmissionDenied)),
        "not denied"
    );
    ensure!(calls.load(Ordering::SeqCst) == 1, "hook calls");
    Ok(())
}

#[test]
fn client_checks_version_and_server_identity() -> TestResult {
    let world = world()?;
    let limits = world.profile.limits();
    let forged = |version: u16, server: &str| -> Result<Vec<u8>, Error> {
        ServerHello {
            version,
            server: PeerId::new(server)?,
            server_nonce: SERVER_NONCE,
            server_time_ms: NOW,
            signature: vec![0; ML_DSA_65_SIGNATURE_LEN],
        }
        .encode(&limits)
    };
    let check = |payload: Vec<u8>| -> Result<(), Error> {
        let (client, _) = world.client_hello(CLIENT_NONCE, NOW)?;
        client
            .on_server_hello(&payload, &*world.client_pins, NOW)
            .map(|_| ())
    };
    ensure!(
        matches!(
            check(forged(2, "server-b")?),
            Err(Error::UnsupportedVersion(2))
        ),
        "version"
    );
    ensure!(
        matches!(check(forged(1, "server-c")?), Err(Error::PeerMismatch)),
        "another server answered"
    );
    ensure!(
        matches!(check(forged(1, "server-b")?), Err(Error::PeerRejected)),
        "an all-zero signature was accepted"
    );
    // A wrong ServerAccept is not an accept.
    let (client, hello) = world.client_hello(CLIENT_NONCE, NOW)?;
    let (_, server_hello) = world.server_hello(&hello, BINDING, NOW)?;
    let request = client.on_server_hello(&server_hello, &*world.client_pins, NOW)?;
    let signature = world.client_key.sign(request.transcript())?;
    let (awaiting, _) = request.finish(signature)?;
    ensure!(
        matches!(awaiting.on_server_accept(&[0x03]), Err(Error::Malformed(_))),
        "wrong accept byte"
    );
    Ok(())
}

// --- codecs ------------------------------------------------------------------------

fn sample_messages(limits: &Limits) -> Result<[Vec<u8>; 4], TestError> {
    Ok([
        ClientHello {
            version: 1,
            client: PeerId::new("node-b")?,
            server: PeerId::new("node-a")?,
            client_nonce: CLIENT_NONCE,
            client_time_ms: NOW,
        }
        .encode(limits)?,
        ServerHello {
            version: 1,
            server: PeerId::new("node-a")?,
            server_nonce: SERVER_NONCE,
            server_time_ms: NOW,
            signature: vec![0x5A; ML_DSA_65_SIGNATURE_LEN],
        }
        .encode(limits)?,
        ClientFinish {
            signature: vec![0x5A; ML_DSA_65_SIGNATURE_LEN],
        }
        .encode(limits)?,
        ServerAccept.encode(),
    ])
}

fn decodes(index: usize, bytes: &[u8], limits: &Limits) -> bool {
    match index {
        0 => ClientHello::decode(bytes, limits).is_ok(),
        1 => ServerHello::decode(bytes, limits).is_ok(),
        2 => ClientFinish::decode(bytes, limits).is_ok(),
        _ => ServerAccept::decode(bytes).is_ok(),
    }
}

#[test]
fn codecs_round_trip_and_are_strict() -> TestResult {
    let limits = Limits::default();
    let messages = sample_messages(&limits)?;
    for (index, encoded) in messages.iter().enumerate() {
        ensure!(
            decodes(index, encoded, &limits),
            "message {index} does not decode"
        );
        // Trailing bytes.
        let mut longer = encoded.clone();
        longer.push(0);
        ensure!(
            !decodes(index, &longer, &limits),
            "message {index}: trailing byte accepted"
        );
        // Every truncation.
        for cut in 0..encoded.len() {
            let prefix = encoded.get(..cut).ok_or("prefix")?;
            ensure!(
                !decodes(index, prefix, &limits),
                "message {index}: truncation to {cut} bytes accepted"
            );
        }
        // Every other message type's decoder refuses it.
        for other in 0..4 {
            if other != index {
                ensure!(
                    !decodes(other, encoded, &limits),
                    "message {index} decoded as message {other}"
                );
            }
        }
    }
    let [hello, server_hello, finish, _] = &messages;
    ensure!(
        ClientHello::decode(hello, &limits)?.encode(&limits)? == *hello,
        "ClientHello round trip"
    );
    ensure!(
        ServerHello::decode(server_hello, &limits)?.encode(&limits)? == *server_hello,
        "ServerHello round trip"
    );
    ensure!(
        ClientFinish::decode(finish, &limits)?.encode(&limits)? == *finish,
        "ClientFinish round trip"
    );
    Ok(())
}

fn raw_client_hello(client: &[u8], server: &[u8]) -> Result<Vec<u8>, TestError> {
    let mut bytes = vec![0x01, 0x00, 0x01];
    for id in [client, server] {
        let len = u16::try_from(id.len()).map_err(|_| "id too long for the wire")?;
        bytes.extend_from_slice(&len.to_be_bytes());
        bytes.extend_from_slice(id);
    }
    bytes.extend_from_slice(&CLIENT_NONCE);
    bytes.extend_from_slice(&NOW.to_be_bytes());
    Ok(bytes)
}

#[test]
fn identifier_grammar_is_enforced_on_decode_and_encode() -> TestResult {
    let limits = Limits::default();
    ensure!(
        ClientHello::decode(&raw_client_hello(b"node-b", b"node-a")?, &limits).is_ok(),
        "baseline"
    );
    let at_cap = vec![b'a'; 256];
    ensure!(
        ClientHello::decode(&raw_client_hello(&at_cap, b"node-a")?, &limits).is_ok(),
        "256-byte id refused"
    );
    // Non-ASCII UTF-8 is fine and is not normalised.
    let hello = ClientHello::decode(
        &raw_client_hello("knoten-ä".as_bytes(), b"node-a")?,
        &limits,
    )?;
    ensure!(
        hello.client.as_bytes() == "knoten-ä".as_bytes(),
        "utf-8 id changed"
    );

    let bad: [(&[u8], &str); 8] = [
        (b"", "empty"),
        (b" ", "blank"),
        (b"\t \n", "whitespace only"),
        (b"node\x00b", "nul"),
        (b"node\nb", "newline"),
        (b"node\x7fb", "delete"),
        (b"node\xc2\x85b", "c1 control"),
        (b"node\xffb", "invalid utf-8"),
    ];
    for (id, name) in bad {
        ensure!(
            matches!(
                ClientHello::decode(&raw_client_hello(id, b"node-a")?, &limits),
                Err(Error::Malformed(_))
            ),
            "client id accepted: {name}"
        );
        ensure!(
            matches!(
                ClientHello::decode(&raw_client_hello(b"node-b", id)?, &limits),
                Err(Error::Malformed(_))
            ),
            "server id accepted: {name}"
        );
        ensure!(PeerId::from_bytes(id).is_err(), "PeerId accepted: {name}");
    }
    let over_cap = vec![b'a'; 257];
    ensure!(
        matches!(
            ClientHello::decode(&raw_client_hello(&over_cap, b"node-a")?, &limits),
            Err(Error::Malformed(_))
        ),
        "257-byte id accepted"
    );
    // An identifier above the cap is never encoded.
    let long = PeerId::from_bytes(&over_cap)?;
    let hello = ClientHello {
        version: 1,
        client: long.clone(),
        server: PeerId::new("node-a")?,
        client_nonce: CLIENT_NONCE,
        client_time_ms: NOW,
    };
    ensure!(
        matches!(hello.encode(&limits), Err(Error::InvalidPeerId(_))),
        "oversized id encoded"
    );
    let profile = test_profile()?;
    ensure!(
        matches!(
            ClientProof::start(&profile, &long, &server_id()?, BINDING, CLIENT_NONCE, NOW),
            Err(Error::InvalidPeerId(_))
        ),
        "proof started with an oversized id"
    );
    // Leading and trailing spaces are kept, not trimmed.
    ensure!(
        PeerId::new(" a ")?.as_str() == " a ",
        "identifier was trimmed"
    );
    ensure!(PeerId::new("A")? != PeerId::new("a")?, "case folded");
    Ok(())
}

#[test]
fn signature_field_cap_is_enforced() -> TestResult {
    let limits = Limits::default();
    let at_cap = ClientFinish {
        signature: vec![1; 8192],
    };
    ensure!(
        ClientFinish::decode(&at_cap.encode(&limits)?, &limits)? == at_cap,
        "signature at the cap"
    );
    let over = ClientFinish {
        signature: vec![1; 8193],
    };
    ensure!(
        matches!(over.encode(&limits), Err(Error::Malformed(_))),
        "oversized signature encoded"
    );
    let mut wire = vec![0x03, 0x00, 0x00, 0x20, 0x01];
    wire.extend_from_slice(&[1; 8193]);
    ensure!(
        matches!(
            ClientFinish::decode(&wire, &limits),
            Err(Error::Malformed(_))
        ),
        "oversized signature decoded"
    );
    // A huge announced length with no data behind it is refused by the cap,
    // not by an allocation.
    ensure!(
        matches!(
            ClientFinish::decode(&[0x03, 0xFF, 0xFF, 0xFF, 0xFF], &limits),
            Err(Error::Malformed(_))
        ),
        "huge length"
    );
    Ok(())
}

// --- keys --------------------------------------------------------------------------

#[test]
fn seed_signer_and_pinned_peers() -> TestResult {
    let world = world()?;
    let key = SeedSigner::from_seed(&[7; 32])?;
    let public = key.public_key();
    ensure!(
        public.len() == ML_DSA_65_PUBLIC_KEY_LEN,
        "public key length"
    );
    ensure!(
        SeedSigner::from_seed(&[7; 32])?.public_key() == public,
        "the same seed gave another key"
    );
    ensure!(
        SeedSigner::from_seed(&[8; 32])?.public_key() != public,
        "different seeds gave the same key"
    );
    let debug = format!("{key:?}");
    ensure!(
        debug == "SeedSigner { key: [redacted] }",
        "debug output {debug}"
    );
    let fresh_a = SeedSigner::generate_seed()?;
    let fresh_b = SeedSigner::generate_seed()?;
    ensure!(
        *fresh_a != *fresh_b && *fresh_a != [0u8; 32],
        "generated seeds"
    );

    let peer = PeerId::new("peer")?;
    let pins = PinnedPeers::new();
    ensure!(pins.is_empty() && !pins.is_known(&peer), "empty pin set");
    ensure!(
        matches!(
            pins.pin(peer.clone(), &public[..1951]),
            Err(Error::InvalidKey(_))
        ),
        "short key pinned"
    );
    ensure!(
        matches!(
            pins.pin(peer.clone(), &[0u8; 1952]),
            Err(Error::InvalidKey(_))
        ),
        "all-zero key pinned"
    );
    pins.pin(peer.clone(), &public)?;
    ensure!(
        matches!(pins.pin(peer.clone(), &public), Err(Error::InvalidKey(_))),
        "pin replaced silently (same key)"
    );
    let other_public = SeedSigner::from_seed(&[8; 32])?.public_key();
    ensure!(
        matches!(
            pins.pin(peer.clone(), &other_public),
            Err(Error::InvalidKey(_))
        ),
        "pin replaced silently (other key)"
    );
    ensure!(
        pins.pinned_key(&peer).as_deref() == Some(public.as_slice()),
        "pin changed"
    );
    ensure!(
        matches!(
            pins.pin(PeerId::new("alias")?, &public),
            Err(Error::InvalidKey(_))
        ),
        "the same key was pinned under a second identifier"
    );
    ensure!(pins.len() == 1, "pin count");

    // A real signature verifies under the pinned key only, for the pinned
    // name only, and only at exactly 3309 bytes.
    let (_, hello) = world.client_hello(CLIENT_NONCE, NOW)?;
    let request = ServerProof::on_client_hello(
        &world.profile,
        &world.server,
        BINDING,
        &hello,
        SERVER_NONCE,
        NOW,
        &*world.server_pins,
        &world.replay,
        None,
    )?;
    let transcript = request.transcript();
    let signature = key.sign(transcript)?;
    ensure!(
        signature.len() == ML_DSA_65_SIGNATURE_LEN,
        "signature length"
    );
    pins.verify(&peer, transcript, &signature)
        .map_err(|_| "valid signature refused")?;
    ensure!(
        pins.verify(&PeerId::new("alias")?, transcript, &signature)
            .is_err(),
        "unknown peer verified"
    );
    let mut longer = signature.clone();
    longer.push(0);
    ensure!(
        pins.verify(&peer, transcript, &longer).is_err(),
        "3310 bytes verified"
    );
    ensure!(
        pins.verify(&peer, transcript, &signature[..3308]).is_err(),
        "3308 bytes verified"
    );
    let mut flipped = signature.clone();
    if let Some(byte) = flipped.get_mut(100) {
        *byte ^= 1;
    }
    ensure!(
        pins.verify(&peer, transcript, &flipped).is_err(),
        "flipped bit verified"
    );
    ensure!(
        world
            .server_pins
            .verify(&world.client, transcript, &signature)
            .is_err(),
        "signature verified under another key"
    );
    ensure!(pins.unpin(&peer) && !pins.unpin(&peer), "unpin");
    ensure!(
        pins.verify(&peer, transcript, &signature).is_err(),
        "verified after unpin"
    );
    Ok(())
}

//! rustls itself as the misconfigured peer (plan section 3.6): TLS 1.2
//! only, another key-exchange group, wrong or missing ALPN, a server that
//! sends tickets and a client that tries to resume.
//!
//! Not producible with rustls and therefore not tested here: a ServerHello
//! or HelloRetryRequest naming a group that was not offered, and a forged
//! pre-shared key. For those the crate relies on rustls.

use std::io::{Read, Write};
use std::sync::Arc;
use std::thread::JoinHandle;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs as provider_impl;
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::{
    AlwaysResolvesServerRawPublicKeys, ClientHello as TlsClientHello, ResolvesServerCert,
};
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, HandshakeKind, ServerConfig,
    ServerConnection, SignatureScheme, SupportedProtocolVersion,
};

use super::support::{
    endpoint_pair, ensure, join, pipe, server_id, test_profile, PipeEnd, TestError, TestResult,
};
use crate::channel::DeadlineIo;
use crate::endpoint::{client_handshake, server_handshake};
use crate::{tls, Error};

pub(super) const TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
pub(super) const TLS12_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];

/// The stock aws-lc-rs provider (all suites), optionally with other groups.
pub(super) fn peer_provider(
    groups: Option<Vec<&'static dyn SupportedKxGroup>>,
) -> Arc<CryptoProvider> {
    let mut provider = provider_impl::default_provider();
    if let Some(groups) = groups {
        provider.kx_groups = groups;
    }
    Arc::new(provider)
}

/// A rustls server that looks like ours (TLS 1.3, raw Ed25519 key) except
/// for what the caller changes afterwards. Unlike ours it keeps the rustls
/// defaults: it sends two session tickets and stores sessions.
pub(super) fn raw_key_server(
    provider: Arc<CryptoProvider>,
    alpn: Vec<Vec<u8>>,
) -> Result<ServerConfig, TestError> {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "ed25519 key generation")?;
    let key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            pkcs8.as_ref().to_vec(),
        )))?;
    let spki = key.public_key().ok_or("no public key")?.as_ref().to_vec();
    let certified = CertifiedKey::new(vec![CertificateDer::from(spki)], key);
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(TLS13_ONLY)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(Arc::new(
            certified,
        ))));
    config.alpn_protocols = alpn;
    Ok(config)
}

/// A resolver without a certificate. The TLS 1.2-only server below never
/// gets as far as asking it: the version mismatch ends the handshake first.
#[derive(Debug)]
struct NoCertificate;

impl ResolvesServerCert for NoCertificate {
    fn resolve(&self, _client_hello: TlsClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        None
    }
}

/// A genuine TLS 1.2-only rustls server. It has no certificate and no key
/// (so no key file lives in the repository): our client offers TLS 1.3
/// only, and rustls refuses on the version before it would select a
/// certificate. The test asserts that reason.
fn tls12_server(alpn: Vec<Vec<u8>>) -> Result<ServerConfig, TestError> {
    let mut config = ServerConfig::builder_with_provider(peer_provider(None))
        .with_protocol_versions(TLS12_ONLY)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(NoCertificate));
    config.alpn_protocols = alpn;
    Ok(config)
}

/// The text of the TLS failure in `result`; any other outcome fails the
/// test. Asserting the reason (not only the variant) keeps a handshake that
/// fails for an unrelated cause from passing.
fn tls_reason<T>(what: &str, result: Result<T, Error>) -> Result<String, TestError> {
    match result {
        Err(Error::Tls(error)) => Ok(error.message().to_owned()),
        Err(other) => Err(format!("{what}: expected a tls failure, got {other}").into()),
        Ok(_) => Err(format!("{what}: expected a tls failure, got a channel").into()),
    }
}

/// Fails unless `result` is a TLS failure whose text contains one of
/// `reasons`.
fn ensure_tls_reason<T>(what: &str, result: Result<T, Error>, reasons: &[&str]) -> TestResult {
    let reason = tls_reason(what, result)?;
    ensure!(
        reasons.iter().any(|needle| reason.contains(needle)),
        "{what}: expected a reason containing one of {reasons:?}, got {reason:?}"
    );
    Ok(())
}

/// Fails unless `result` is the refusal of our own post-handshake check
/// that names ALPN.
fn ensure_alpn_refusal<T>(what: &str, result: Result<T, Error>) -> TestResult {
    match result {
        Err(Error::Negotiation(why)) => {
            ensure!(why.contains("alpn"), "{what}: refused for {why:?}");
            Ok(())
        }
        Err(other) => Err(format!("{what}: expected an alpn refusal, got {other}").into()),
        Ok(_) => Err(format!("{what}: expected an alpn refusal, got a channel").into()),
    }
}

/// Accepts any server key or certificate after checking the handshake
/// signature: the tests are about our side, not about the peer's trust.
#[derive(Debug)]
struct AcceptAnyServer {
    algorithms: WebPkiSupportedAlgorithms,
    raw_keys: bool,
}

impl ServerCertVerifier for AcceptAnyServer {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if self.raw_keys {
            rustls::crypto::verify_tls13_signature_with_raw_key(
                message,
                &SubjectPublicKeyInfoDer::from(cert.as_ref()),
                dss,
                &self.algorithms,
            )
        } else {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.raw_keys
    }
}

/// A rustls client with the rustls defaults (in particular: it stores
/// sessions and would resume) that accepts any server key.
pub(super) fn raw_client(
    provider: Arc<CryptoProvider>,
    versions: &[&'static SupportedProtocolVersion],
    alpn: Vec<Vec<u8>>,
    raw_keys: bool,
) -> Result<ClientConfig, TestError> {
    let verifier = AcceptAnyServer {
        algorithms: provider.signature_verification_algorithms,
        raw_keys,
    };
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = alpn;
    Ok(config)
}

/// A thread running a plain rustls peer: the outcome of its handshake (as
/// text) and the connection for inspection.
pub(super) type PeerThread<C> = JoinHandle<Result<(Result<(), String>, C), TestError>>;

/// Runs a raw rustls server on one pipe end: handshake, one application
/// byte, then wait for the peer to speak or close. Returns the handshake
/// result and the connection for inspection.
pub(super) fn spawn_raw_server(
    config: Arc<ServerConfig>,
    mut io: PipeEnd,
) -> PeerThread<ServerConnection> {
    std::thread::spawn(move || {
        let mut conn = ServerConnection::new(config)?;
        let outcome = {
            let mut stream = rustls::Stream::new(&mut conn, &mut io);
            stream
                .write_all(b"x")
                .and_then(|()| stream.flush())
                .map_err(|error| error.to_string())
        };
        let mut sink = [0u8; 64];
        let _ = rustls::Stream::new(&mut conn, &mut io).read(&mut sink);
        Ok((outcome, conn))
    })
}

/// Runs a raw rustls client on one pipe end: handshake, one application
/// byte out, one application byte in (which also processes any session
/// ticket the server sent).
pub(super) fn spawn_raw_client(
    config: Arc<ClientConfig>,
    mut io: PipeEnd,
) -> PeerThread<ClientConnection> {
    std::thread::spawn(move || {
        let name = ServerName::try_from("peer.invalid").map_err(|_| "server name")?;
        let mut conn = ClientConnection::new(config, name)?;
        let outcome = {
            let mut stream = rustls::Stream::new(&mut conn, &mut io);
            let mut byte = [0u8; 1];
            stream
                .write_all(b"x")
                .and_then(|()| stream.flush())
                .and_then(|()| stream.read_exact(&mut byte))
                .map_err(|error| error.to_string())
        };
        Ok((outcome, conn))
    })
}

pub(super) fn our_alpn() -> Result<Vec<Vec<u8>>, TestError> {
    Ok(vec![test_profile()?.alpn().to_vec()])
}

// --- our client against misconfigured servers -------------------------------------

#[test]
fn client_refuses_a_tls12_only_server() -> TestResult {
    let profile = test_profile()?;
    let (client, _) = endpoint_pair(&profile)?;
    let (ours, theirs) = pipe();
    let peer = spawn_raw_server(Arc::new(tls12_server(our_alpn()?)?), theirs);
    // The server answers our TLS 1.3-only hello with a protocol_version
    // alert.
    ensure_tls_reason(
        "tls 1.2 only server",
        client.connect(ours, &server_id()?, None),
        &["ProtocolVersion"],
    )?;
    let (peer_outcome, _) = join(peer)??;
    ensure!(
        peer_outcome.is_err(),
        "the TLS 1.2 server completed a handshake"
    );
    Ok(())
}

#[test]
fn client_refuses_a_server_with_another_group() -> TestResult {
    let profile = test_profile()?;
    let (client, _) = endpoint_pair(&profile)?;
    for groups in [
        vec![provider_impl::kx_group::X25519],
        vec![
            provider_impl::kx_group::SECP256R1,
            provider_impl::kx_group::SECP384R1,
        ],
        vec![provider_impl::kx_group::SECP256R1MLKEM768],
        vec![provider_impl::kx_group::MLKEM768],
    ] {
        let (ours, theirs) = pipe();
        let config = raw_key_server(peer_provider(Some(groups)), our_alpn()?)?;
        let peer = spawn_raw_server(Arc::new(config), theirs);
        // The server finds no group in common and sends handshake_failure.
        ensure_tls_reason(
            "server with another group",
            client.connect(ours, &server_id()?, None),
            &["HandshakeFailure"],
        )?;
        let (peer_outcome, _) = join(peer)??;
        ensure!(peer_outcome.is_err(), "server with another group succeeded");
    }
    Ok(())
}

#[test]
fn client_refuses_wrong_and_missing_alpn() -> TestResult {
    let profile = test_profile()?;
    let (client, _) = endpoint_pair(&profile)?;

    // Wrong ALPN: the rustls server itself aborts with an alert.
    let (ours, theirs) = pipe();
    let config = raw_key_server(peer_provider(None), vec![b"something-else".to_vec()])?;
    let peer = spawn_raw_server(Arc::new(config), theirs);
    ensure_tls_reason(
        "server with another alpn",
        client.connect(ours, &server_id()?, None),
        &["NoApplicationProtocol"],
    )?;
    let _ = join(peer)??;

    // No ALPN at all: rustls completes the handshake on both sides. Only
    // our post-handshake check stops it.
    let (ours, theirs) = pipe();
    let config = raw_key_server(peer_provider(None), Vec::new())?;
    let peer = spawn_raw_server(Arc::new(config), theirs);
    ensure_alpn_refusal(
        "server without alpn",
        client.connect(ours, &server_id()?, None),
    )?;
    let (_, conn) = join(peer)??;
    ensure!(
        !conn.is_handshaking(),
        "the server without alpn was expected to complete the tls handshake"
    );
    Ok(())
}

#[test]
fn client_never_resumes_against_a_ticket_sending_server() -> TestResult {
    let profile = test_profile()?;
    // One client configuration for both connections, as an endpoint has.
    let client_config = tls::client_config(&profile)?;
    let server_config = Arc::new(raw_key_server(peer_provider(None), our_alpn()?)?);
    ensure!(
        server_config.send_tls13_tickets > 0,
        "the peer is supposed to send tickets"
    );
    let mut tickets_seen = 0;
    for round in 0..3 {
        let (ours, theirs) = pipe();
        let peer = spawn_raw_server(server_config.clone(), theirs);
        let (mut stream, _binding) =
            client_handshake(&client_config, &profile, DeadlineIo::new(ours, None))?;
        // Reading the server's byte also processes the tickets it sent.
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte)?;
        tickets_seen += stream.conn.tls13_tickets_received();
        ensure!(
            stream.conn.handshake_kind() == Some(HandshakeKind::Full),
            "round {round}: client handshake kind {:?}",
            stream.conn.handshake_kind()
        );
        drop(stream);
        let (peer_outcome, conn) = join(peer)??;
        ensure!(peer_outcome.is_ok(), "round {round}: peer {peer_outcome:?}");
        ensure!(
            conn.handshake_kind() == Some(HandshakeKind::Full),
            "round {round}: server saw {:?}",
            conn.handshake_kind()
        );
    }
    // The tickets did arrive; they were just never stored or used.
    ensure!(
        tickets_seen > 0,
        "the peer sent no ticket; the test proves nothing"
    );
    Ok(())
}

// --- our server against misconfigured clients -------------------------------------

#[test]
fn server_refuses_a_tls12_only_client() -> TestResult {
    let profile = test_profile()?;
    let (_, server) = endpoint_pair(&profile)?;
    let (ours, theirs) = pipe();
    let config = raw_client(peer_provider(None), TLS12_ONLY, our_alpn()?, false)?;
    let peer = spawn_raw_client(Arc::new(config), theirs);
    // rustls names the missing TLS 1.3 offer in one of two ways, depending
    // on what the TLS 1.2 hello contains.
    ensure_tls_reason(
        "tls 1.2 only client",
        server.accept(ours, None),
        &["Tls12NotOffered", "SupportedVersionsExtensionRequired"],
    )?;
    let (peer_outcome, _) = join(peer)??;
    ensure!(
        peer_outcome.is_err(),
        "the TLS 1.2 client completed a handshake"
    );
    Ok(())
}

#[test]
fn server_refuses_a_client_with_another_group() -> TestResult {
    let profile = test_profile()?;
    let (_, server) = endpoint_pair(&profile)?;
    for groups in [
        vec![provider_impl::kx_group::X25519],
        vec![
            provider_impl::kx_group::SECP256R1,
            provider_impl::kx_group::SECP384R1,
        ],
        vec![provider_impl::kx_group::SECP256R1MLKEM768],
    ] {
        let (ours, theirs) = pipe();
        let config = raw_client(peer_provider(Some(groups)), TLS13_ONLY, our_alpn()?, true)?;
        let peer = spawn_raw_client(Arc::new(config), theirs);
        ensure_tls_reason(
            "client with another group",
            server.accept(ours, None),
            &["NoKxGroupsInCommon"],
        )?;
        let (peer_outcome, _) = join(peer)??;
        ensure!(peer_outcome.is_err(), "client with another group succeeded");
    }
    Ok(())
}

#[test]
fn server_refuses_wrong_and_missing_alpn() -> TestResult {
    let profile = test_profile()?;
    let (_, server) = endpoint_pair(&profile)?;

    let (ours, theirs) = pipe();
    let config = raw_client(
        peer_provider(None),
        TLS13_ONLY,
        vec![b"something-else".to_vec()],
        true,
    )?;
    let peer = spawn_raw_client(Arc::new(config), theirs);
    ensure_tls_reason(
        "client with another alpn",
        server.accept(ours, None),
        &["any known protocol"],
    )?;
    let _ = join(peer)??;

    // A client that offers no ALPN: rustls continues, our check refuses.
    let (ours, theirs) = pipe();
    let config = raw_client(peer_provider(None), TLS13_ONLY, Vec::new(), true)?;
    let peer = spawn_raw_client(Arc::new(config), theirs);
    ensure_alpn_refusal("client without alpn", server.accept(ours, None))?;
    let (_, conn) = join(peer)??;
    ensure!(
        !conn.is_handshaking(),
        "the client without alpn was expected to complete the tls handshake"
    );
    Ok(())
}

#[test]
fn server_sends_no_ticket_and_a_resuming_client_gets_a_full_handshake() -> TestResult {
    let profile = test_profile()?;
    let server_config = tls::server_config(&profile)?;
    // One client configuration for all rounds: its session store would
    // offer a ticket on the second connection if it had one.
    let client_config = Arc::new(raw_client(
        peer_provider(None),
        TLS13_ONLY,
        our_alpn()?,
        true,
    )?);
    for round in 0..3 {
        let (ours, theirs) = pipe();
        let peer = spawn_raw_client(client_config.clone(), theirs);
        let (mut stream, _binding) =
            server_handshake(&server_config, &profile, DeadlineIo::new(ours, None))?;
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte)?;
        stream.write_all(b"y")?;
        stream.flush()?;
        ensure!(
            stream.conn.handshake_kind() == Some(HandshakeKind::Full),
            "round {round}: server handshake kind {:?}",
            stream.conn.handshake_kind()
        );
        let (peer_outcome, conn) = join(peer)??;
        ensure!(peer_outcome.is_ok(), "round {round}: peer {peer_outcome:?}");
        ensure!(
            conn.tls13_tickets_received() == 0,
            "round {round}: the server issued {} ticket(s)",
            conn.tls13_tickets_received()
        );
        ensure!(
            conn.handshake_kind() == Some(HandshakeKind::Full),
            "round {round}: client saw {:?}",
            conn.handshake_kind()
        );
    }
    Ok(())
}

// --- the configuration itself ------------------------------------------------------

#[test]
fn configuration_pins_what_the_plan_says() -> TestResult {
    let profile = test_profile()?;
    let server = tls::server_config(&profile)?;
    ensure!(server.send_tls13_tickets == 0, "tickets");
    ensure!(server.max_tls13_tickets == 0, "max tickets");
    ensure!(server.max_early_data_size == 0, "early data");
    ensure!(!server.send_half_rtt_data, "half-rtt data");
    ensure!(!server.enable_secret_extraction, "secret extraction");
    ensure!(
        server.alpn_protocols == vec![profile.alpn().to_vec()],
        "server alpn"
    );
    let client = tls::client_config(&profile)?;
    ensure!(!client.enable_sni, "sni");
    ensure!(!client.enable_early_data, "client early data");
    ensure!(!client.enable_secret_extraction, "client secret extraction");
    ensure!(
        client.alpn_protocols == vec![profile.alpn().to_vec()],
        "client alpn"
    );
    for provider in [server.crypto_provider(), client.crypto_provider()] {
        let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        ensure!(
            groups == [rustls::NamedGroup::X25519MLKEM768],
            "groups {groups:?}"
        );
        let suites: Vec<_> = provider.cipher_suites.iter().map(|s| s.suite()).collect();
        ensure!(
            suites
                == [
                    rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                    rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                ],
            "suites {suites:?}"
        );
    }
    Ok(())
}

#[test]
fn a_loopback_negotiates_the_pinned_parameters_and_equal_bindings() -> TestResult {
    let profile = test_profile()?;
    let client_config = tls::client_config(&profile)?;
    let server_config = tls::server_config(&profile)?;
    let (ours, theirs) = pipe();
    let server_profile = profile.clone();
    let serving = std::thread::spawn(move || {
        server_handshake(
            &server_config,
            &server_profile,
            DeadlineIo::new(theirs, None),
        )
        .map(|(stream, binding)| {
            (
                stream.conn.negotiated_cipher_suite().map(|s| s.suite()),
                *binding,
            )
        })
    });
    let (stream, binding) =
        client_handshake(&client_config, &profile, DeadlineIo::new(ours, None))?;
    let (server_suite, server_binding) = join(serving)??;
    ensure!(*binding == server_binding, "exporter values differ");
    ensure!(*binding != [0u8; 32], "exporter value is zero");
    ensure!(
        stream.conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
        "version"
    );
    ensure!(
        stream
            .conn
            .negotiated_key_exchange_group()
            .map(|g| g.name())
            == Some(rustls::NamedGroup::X25519MLKEM768),
        "group"
    );
    // Both sides list AES-256-GCM first; that is what gets negotiated.
    ensure!(
        server_suite == Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384),
        "suite {server_suite:?}"
    );
    // No part of this crate installed a process-wide provider.
    ensure!(
        CryptoProvider::get_default().is_none(),
        "a process-default provider was installed"
    );
    Ok(())
}

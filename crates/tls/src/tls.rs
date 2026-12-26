//! The TLS 1.3 session under the proof: configuration and post-handshake
//! checks. Nothing in here is public; no caller-built rustls configuration
//! is accepted anywhere in the crate.
//!
//! TLS provides confidentiality, integrity and the channel binding. It does
//! **not** authenticate endpoints: the server presents a throwaway Ed25519
//! raw public key (RFC 7250), and the client only checks that the handshake
//! signature was made with the presented key. Endpoint authentication is the
//! ML-DSA-65 proof in [`crate::proof`], bound to this session's exporter.

use std::fmt;
use std::io;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs as provider_impl;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{
    CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::server::{AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage};
use rustls::sign::CertifiedKey;
use rustls::{
    CipherSuite, ClientConfig, CommonState, ConnectionCommon, DigitallySignedStruct, HandshakeKind,
    NamedGroup, ProtocolVersion, ServerConfig, SignatureScheme,
};
use zeroize::Zeroizing;

use crate::error::{Error, Result, TlsError};
use crate::profile::{Profile, BINDING_LEN};

/// Placeholder name handed to rustls. SNI is off, so it never reaches the
/// wire, and it is never used for authentication.
const PLACEHOLDER_SERVER_NAME: &str = "crypt-guard-tls.invalid";

/// The aws-lc-rs provider cut down to the pinned algorithms: one hybrid
/// post-quantum key-exchange group and two 256-bit TLS 1.3 cipher suites.
/// It is passed to every configuration explicitly; no process-wide default
/// provider is installed or needed.
fn provider() -> Arc<CryptoProvider> {
    let mut provider = provider_impl::default_provider();
    provider.kx_groups = vec![provider_impl::kx_group::X25519MLKEM768];
    provider.cipher_suites = vec![
        provider_impl::cipher_suite::TLS13_AES_256_GCM_SHA384,
        provider_impl::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    Arc::new(provider)
}

pub(crate) fn tls_error(error: rustls::Error) -> Error {
    Error::Tls(TlsError::new(error))
}

/// Maps a carrier error. rustls and tokio-rustls wrap protocol failures in
/// an `io::Error`; those are unwrapped to [`Error::Tls`]. Timeouts of the
/// carrier (or of the deadline wrapper) become [`Error::TimedOut`].
pub(crate) fn io_error(error: io::Error) -> Error {
    if matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        return Error::TimedOut;
    }
    if let Some(inner) = error.get_ref() {
        if let Some(tls) = inner.downcast_ref::<rustls::Error>() {
            return Error::Tls(TlsError::new(tls));
        }
        // Already converted by `sanitize_io` (reads and writes that went
        // through the TLS stream of a channel in the making).
        if let Some(tls) = inner.downcast_ref::<TlsError>() {
            return Error::Tls(tls.clone());
        }
    }
    Error::Io(error)
}

/// Removes the TLS library's error type from an `io::Error` that is handed
/// to the caller (reads and writes of a channel): the same error kind, with
/// a [`TlsError`] (text only) as payload. Other errors pass unchanged.
pub(crate) fn sanitize_io(error: io::Error) -> io::Error {
    let text = match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(tls) => TlsError::new(tls),
        None => return error,
    };
    io::Error::new(error.kind(), text)
}

/// Server configuration with a fresh Ed25519 raw public key.
pub(crate) fn server_config(profile: &Profile) -> Result<Arc<ServerConfig>> {
    let provider = provider();
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 =
        aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| Error::Random)?;
    // The encoded private key is only borrowed: no copy of it is made here,
    // and aws-lc-rs wipes its own buffer (`pkcs8`) when it is dropped at
    // the end of this function. The parsed key lives inside aws-lc.
    let signing_key =
        provider_impl::sign::any_eddsa_type(&PrivatePkcs8KeyDer::from(pkcs8.as_ref()))
            .map_err(tls_error)?;
    let spki = signing_key
        .public_key()
        .ok_or(Error::Internal("tls key has no public key"))?
        .as_ref()
        .to_vec();
    let certified = CertifiedKey::new(vec![CertificateDer::from(spki)], signing_key);
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_error)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(Arc::new(
            certified,
        ))));
    config.alpn_protocols = vec![profile.alpn().to_vec()];
    // No tickets, no stored sessions, no early data: every connection runs
    // a full handshake, so every connection has its own exporter value.
    config.send_tls13_tickets = 0;
    config.max_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.max_early_data_size = 0;
    config.send_half_rtt_data = false;
    // No key log, no secret extraction.
    config.key_log = Arc::new(rustls::NoKeyLog {});
    config.enable_secret_extraction = false;
    Ok(Arc::new(config))
}

/// Client configuration that accepts the server's throwaway raw public key.
pub(crate) fn client_config(profile: &Profile) -> Result<Arc<ClientConfig>> {
    let provider = provider();
    let verifier = ChannelOnlyVerifier {
        algorithms: provider.signature_verification_algorithms,
    };
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_error)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![profile.alpn().to_vec()];
    config.enable_sni = false;
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    config.key_log = Arc::new(rustls::NoKeyLog {});
    config.enable_secret_extraction = false;
    Ok(Arc::new(config))
}

/// The placeholder server name for the TLS connector.
pub(crate) fn server_name() -> Result<ServerName<'static>> {
    ServerName::try_from(PLACEHOLDER_SERVER_NAME)
        .map_err(|_| Error::Internal("placeholder server name rejected"))
}

/// Post-handshake checks (plan section 3.1). rustls already restricts what
/// can be negotiated; these checks make the result explicit and cover what
/// rustls leaves open (it continues when the peer selects no ALPN).
pub(crate) fn check_negotiated(common: &CommonState, profile: &Profile) -> Result<()> {
    if common.is_handshaking() {
        return Err(Error::Internal("tls handshake not complete"));
    }
    if common.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(Error::Negotiation("protocol version is not TLS 1.3"));
    }
    match common.negotiated_key_exchange_group() {
        Some(group) if group.name() == NamedGroup::X25519MLKEM768 => {}
        _ => {
            return Err(Error::Negotiation(
                "key exchange group is not X25519MLKEM768",
            ))
        }
    }
    match common.negotiated_cipher_suite() {
        Some(suite)
            if matches!(
                suite.suite(),
                CipherSuite::TLS13_AES_256_GCM_SHA384 | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            ) => {}
        _ => return Err(Error::Negotiation("cipher suite is not a pinned one")),
    }
    // "Full" means: no resumption and no pre-shared key, so the session has
    // its own fresh key exchange and its own exporter value. A handshake
    // with a HelloRetryRequest is a full handshake in that sense (RFC 8446
    // section 4.1.4: the key exchange is redone, nothing is resumed) and is
    // accepted. It does not occur between two endpoints of this crate,
    // which both send the one key share of the one group, but a correct
    // peer built on another TLS stack may ask for it.
    match common.handshake_kind() {
        Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest) => {}
        _ => return Err(Error::Negotiation("handshake is not a full handshake")),
    }
    if common.alpn_protocol() != Some(profile.alpn()) {
        return Err(Error::Negotiation("alpn is not the configured protocol"));
    }
    Ok(())
}

/// Runs the post-handshake checks, then derives the channel binding
/// `TLS-Exporter(label, context, 32)` of this session.
pub(crate) fn checked_binding<Data>(
    conn: &ConnectionCommon<Data>,
    profile: &Profile,
) -> Result<Zeroizing<[u8; BINDING_LEN]>> {
    check_negotiated(conn, profile)?;
    let mut binding = Zeroizing::new([0u8; BINDING_LEN]);
    export(
        conn,
        profile.exporter_label(),
        profile.exporter_context(),
        binding.as_mut(),
    )?;
    Ok(binding)
}

/// `TLS-Exporter(label, context, out.len())`. In TLS 1.3 an absent context
/// and an empty one are the same value.
pub(crate) fn export<Data>(
    conn: &ConnectionCommon<Data>,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let context = if context.is_empty() {
        None
    } else {
        Some(context)
    };
    conn.export_keying_material(out, label, context)
        .map(|_| ())
        .map_err(tls_error)
}

/// Validates an application exporter request: the label and context pair of
/// the binding itself is refused, so an application key can never equal the
/// value the proof signatures cover.
pub(crate) fn check_app_export(
    profile: &Profile,
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Result<()> {
    if label.is_empty() || label.len() > 249 {
        return Err(Error::InvalidArgument(
            "exporter label must be 1 to 249 bytes",
        ));
    }
    if u16::try_from(context.len()).is_err() {
        return Err(Error::InvalidArgument(
            "exporter context must be at most 65535 bytes",
        ));
    }
    if out_len == 0 {
        return Err(Error::InvalidArgument("exporter output must not be empty"));
    }
    if label == profile.exporter_label() && context == profile.exporter_context() {
        return Err(Error::InvalidArgument(
            "this label and context are reserved for the proof binding",
        ));
    }
    Ok(())
}

/// Checks the TLS 1.3 handshake signature made with the server's raw public
/// key but trusts nothing about the key: identity is established one layer
/// up, by the proof.
struct ChannelOnlyVerifier {
    algorithms: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for ChannelOnlyVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelOnlyVerifier")
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for ChannelOnlyVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> core::result::Result<ServerCertVerified, rustls::Error> {
        // Deliberate: the raw key is ephemeral and carries no identity and
        // no validity period, so there is nothing to check and no clock is
        // consulted. The ML-DSA-65 proof, bound to this session's exporter,
        // decides who the peer is.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not offered".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

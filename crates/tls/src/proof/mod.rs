//! The mutual proof as a sans-IO state machine: bytes in, bytes or a
//! signing request out.
//!
//! Both drivers of this crate (blocking [`Endpoint::connect`] /
//! [`Endpoint::accept`] and the async ones behind the `tokio` feature) run
//! exactly this code. It performs no I/O, reads no clock and draws no
//! randomness: the caller passes the frame payloads, the nonce, the time
//! and the TLS exporter value (`binding`).
//!
//! Programs normally do not use this module. It is public for programs that
//! bring their own TLS session or their own event loop, and for the fixed
//! test vectors. **Whoever drives it directly is responsible for what the
//! drivers otherwise guarantee**: the binding must be the TLS exporter of
//! the very session the frames travel on (same label and context on both
//! sides, TLS 1.3 full handshake), nonces must be fresh random values, the
//! framing rules of the crate documentation apply, and no application data
//! may flow before the last step returned `Ok`.
//!
//! The binding is handled as a secret of the session: the state machine
//! keeps it, and every transcript that contains it, in memory that is
//! wiped when the value is dropped. This is best effort (the `binding`
//! arguments are passed by value, and a signer or verifier may copy the
//! transcript bytes it is given); the binding is not a key, and knowing it
//! does not allow anyone to forge a proof.
//!
//! Client:
//!
//! ```text
//! ClientProof::start(..)            -> (ClientProof, ClientHello bytes)
//! ClientProof::on_server_hello(..)  -> ClientSignRequest      (server proven)
//! ClientSignRequest::finish(sig)    -> (ClientAwaitAccept, ClientFinish bytes)
//! ClientAwaitAccept::on_server_accept(..) -> PeerId           (proof complete)
//! ```
//!
//! Server:
//!
//! ```text
//! ServerProof::on_client_hello(..)  -> ServerSignRequest      (hello screened)
//! ServerSignRequest::finish(sig)    -> (ServerAwaitFinish, ServerHello bytes)
//! ServerAwaitFinish::on_client_finish(..) -> (PeerId, ServerAccept bytes)
//! ```
//!
//! [`Endpoint::connect`]: crate::Endpoint::connect
//! [`Endpoint::accept`]: crate::Endpoint::accept

pub mod messages;
mod replay;

use std::fmt;

use zeroize::Zeroizing;

pub use self::replay::ReplayCache;

use self::messages::{put_lp32, ClientFinish, ClientHello, ServerAccept, ServerHello};
use crate::error::{Error, Result};
use crate::peer::PeerId;
use crate::profile::{Profile, BINDING_LEN, NONCE_LEN};
use crate::signer::PeerVerifier;

/// Which side signs a transcript.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Signed by the server (carried in ServerHello).
    Server,
    /// Signed by the client (carried in ClientFinish).
    Client,
}

/// The exact bytes one side signs in the proof.
///
/// ```text
/// transcript_domain ‖ lp32(role_label) ‖ version u16 ‖ lp32(client_id) ‖ lp32(server_id)
/// ‖ client_nonce[32] ‖ server_nonce[32] ‖ client_time_ms u64 ‖ server_time_ms u64 ‖ lp32(binding)
/// ```
///
/// There is deliberately **no constructor from raw bytes**: a value of this
/// type always comes out of the proof state machine of this crate, so it
/// always starts with the profile's transcript domain and has this layout.
/// That is what lets [`SeedSigner`](crate::SeedSigner) sign under the empty
/// ML-DSA context without becoming a "sign anything" oracle.
///
/// The bytes contain the TLS exporter value of the session; they are wiped
/// when the transcript is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Transcript {
    bytes: Zeroizing<Vec<u8>>,
    domain_len: usize,
    role: Role,
}

impl Transcript {
    /// The bytes to sign or verify.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Which side signs these bytes.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// The transcript domain the bytes start with. A remote signer must
    /// check that this is the domain it is configured for.
    #[must_use]
    pub fn domain(&self) -> &[u8] {
        self.bytes.get(..self.domain_len).unwrap_or(&[])
    }
}

impl fmt::Debug for Transcript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transcript")
            .field("role", &self.role)
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// The values both signatures cover.
#[derive(Clone)]
struct Fields {
    version: u16,
    client: PeerId,
    server: PeerId,
    client_nonce: [u8; NONCE_LEN],
    server_nonce: [u8; NONCE_LEN],
    client_time_ms: u64,
    server_time_ms: u64,
    binding: Zeroizing<[u8; BINDING_LEN]>,
}

impl Fields {
    fn transcript(&self, profile: &Profile, role: Role) -> Transcript {
        let label = match role {
            Role::Server => profile.server_role_label(),
            Role::Client => profile.client_role_label(),
        };
        let domain = profile.transcript_domain();
        // Exact size (130 = four length prefixes, version, two nonces, two
        // timestamps and the binding), so the buffer never reallocates and
        // no unwiped copy of the binding is left behind.
        let mut out = Zeroizing::new(Vec::with_capacity(
            domain
                .len()
                .saturating_add(label.len())
                .saturating_add(self.client.as_bytes().len())
                .saturating_add(self.server.as_bytes().len())
                .saturating_add(130),
        ));
        out.extend_from_slice(domain);
        put_lp32(&mut out, label);
        out.extend_from_slice(&self.version.to_be_bytes());
        put_lp32(&mut out, self.client.as_bytes());
        put_lp32(&mut out, self.server.as_bytes());
        out.extend_from_slice(&self.client_nonce);
        out.extend_from_slice(&self.server_nonce);
        out.extend_from_slice(&self.client_time_ms.to_be_bytes());
        out.extend_from_slice(&self.server_time_ms.to_be_bytes());
        put_lp32(&mut out, self.binding.as_slice());
        Transcript {
            bytes: out,
            domain_len: domain.len(),
            role,
        }
    }
}

// --- client --------------------------------------------------------------------

/// Client side, waiting for the ServerHello.
pub struct ClientProof {
    profile: Profile,
    hello: ClientHello,
    binding: Zeroizing<[u8; BINDING_LEN]>,
}

impl ClientProof {
    /// Starts a proof and returns the ClientHello payload to send.
    ///
    /// `binding` is the TLS exporter value of the carrying session,
    /// `client_nonce` 32 fresh random bytes, `now_ms` the local wall clock
    /// in Unix milliseconds.
    ///
    /// # Errors
    /// [`Error::InvalidPeerId`] if an identifier exceeds the profile's cap.
    pub fn start(
        profile: &Profile,
        local: &PeerId,
        server: &PeerId,
        binding: [u8; BINDING_LEN],
        client_nonce: [u8; NONCE_LEN],
        now_ms: u64,
    ) -> Result<(Self, Vec<u8>)> {
        let hello = ClientHello {
            version: profile.protocol_version(),
            client: local.clone(),
            server: server.clone(),
            client_nonce,
            client_time_ms: now_ms,
        };
        let payload = hello.encode(&profile.limits())?;
        Ok((
            Self {
                profile: profile.clone(),
                hello,
                binding: Zeroizing::new(binding),
            },
            payload,
        ))
    }

    /// Checks the ServerHello: version exact, the server is the dialled
    /// one, freshness, then the server's signature under the pinned key.
    ///
    /// On success the server is authenticated for this session and the
    /// result asks for the client's signature.
    ///
    /// # Errors
    /// [`Error::Malformed`], [`Error::UnsupportedVersion`],
    /// [`Error::PeerMismatch`], [`Error::Stale`], [`Error::PeerRejected`].
    pub fn on_server_hello(
        self,
        payload: &[u8],
        verifier: &dyn PeerVerifier,
        now_ms: u64,
    ) -> Result<ClientSignRequest> {
        let server_hello = ServerHello::decode(payload, &self.profile.limits())?;
        if server_hello.version != self.profile.protocol_version() {
            return Err(Error::UnsupportedVersion(server_hello.version));
        }
        if server_hello.server != self.hello.server {
            return Err(Error::PeerMismatch);
        }
        self.profile
            .freshness()
            .check(server_hello.server_time_ms, now_ms)?;
        let fields = Fields {
            version: self.profile.protocol_version(),
            client: self.hello.client,
            server: self.hello.server,
            client_nonce: self.hello.client_nonce,
            server_nonce: server_hello.server_nonce,
            client_time_ms: self.hello.client_time_ms,
            server_time_ms: server_hello.server_time_ms,
            binding: self.binding,
        };
        let server_signed = fields.transcript(&self.profile, Role::Server);
        verifier
            .verify(&fields.server, &server_signed, &server_hello.signature)
            .map_err(|_| Error::PeerRejected)?;
        let transcript = fields.transcript(&self.profile, Role::Client);
        Ok(ClientSignRequest {
            profile: self.profile,
            server: fields.server,
            transcript,
        })
    }
}

/// Client side: the server is proven; the client's signature is needed.
pub struct ClientSignRequest {
    profile: Profile,
    server: PeerId,
    transcript: Transcript,
}

impl ClientSignRequest {
    /// The transcript the local signer must sign.
    #[must_use]
    pub fn transcript(&self) -> &Transcript {
        &self.transcript
    }

    /// Takes the signature and returns the ClientFinish payload to send.
    ///
    /// # Errors
    /// [`Error::Malformed`] if the signature exceeds the signature cap.
    pub fn finish(self, signature: Vec<u8>) -> Result<(ClientAwaitAccept, Vec<u8>)> {
        let payload = ClientFinish { signature }.encode(&self.profile.limits())?;
        Ok((
            ClientAwaitAccept {
                server: self.server,
            },
            payload,
        ))
    }
}

/// Client side, waiting for the ServerAccept.
pub struct ClientAwaitAccept {
    server: PeerId,
}

impl ClientAwaitAccept {
    /// Checks the ServerAccept. On success the proof is complete for the
    /// client and the authenticated server identifier is returned.
    ///
    /// # Errors
    /// [`Error::Malformed`] if the payload is not the ServerAccept message.
    pub fn on_server_accept(self, payload: &[u8]) -> Result<PeerId> {
        ServerAccept::decode(payload)?;
        Ok(self.server)
    }
}

// --- server --------------------------------------------------------------------

/// Server side entry point.
#[derive(Clone, Copy, Debug)]
pub struct ServerProof;

impl ServerProof {
    /// Screens a ClientHello before any signature is spent on it.
    ///
    /// Checks, in this order: version exact; the addressed server is
    /// `local`; the client is known to `verifier`; freshness; the nonce is
    /// not in `replay`; `admit` (if given) accepts the client. `admit` is
    /// the admission hook: it runs last, immediately before the server
    /// would sign, and sees only clients that passed every other check.
    ///
    /// `binding` is the TLS exporter value of the carrying session,
    /// `server_nonce` 32 fresh random bytes, `now_ms` the local wall clock
    /// in Unix milliseconds (it becomes the server timestamp).
    ///
    /// # Errors
    /// [`Error::Malformed`], [`Error::UnsupportedVersion`],
    /// [`Error::WrongRecipient`], [`Error::PeerRejected`], [`Error::Stale`],
    /// [`Error::Replay`], [`Error::AdmissionDenied`].
    #[allow(clippy::too_many_arguments)]
    pub fn on_client_hello(
        profile: &Profile,
        local: &PeerId,
        binding: [u8; BINDING_LEN],
        payload: &[u8],
        server_nonce: [u8; NONCE_LEN],
        now_ms: u64,
        verifier: &dyn PeerVerifier,
        replay: &ReplayCache,
        admit: Option<&(dyn Fn(&PeerId) -> bool + Send + Sync)>,
    ) -> Result<ServerSignRequest> {
        local.check_cap(profile.limits().max_peer_id_len())?;
        let hello = ClientHello::decode(payload, &profile.limits())?;
        if hello.version != profile.protocol_version() {
            return Err(Error::UnsupportedVersion(hello.version));
        }
        if &hello.server != local {
            return Err(Error::WrongRecipient);
        }
        if !verifier.is_known(&hello.client) {
            return Err(Error::PeerRejected);
        }
        profile.freshness().check(hello.client_time_ms, now_ms)?;
        replay.check(&hello.client, &hello.client_nonce, now_ms)?;
        if let Some(admit) = admit {
            if !admit(&hello.client) {
                return Err(Error::AdmissionDenied);
            }
        }
        let fields = Fields {
            version: profile.protocol_version(),
            client: hello.client,
            server: local.clone(),
            client_nonce: hello.client_nonce,
            server_nonce,
            client_time_ms: hello.client_time_ms,
            server_time_ms: now_ms,
            binding: Zeroizing::new(binding),
        };
        let transcript = fields.transcript(profile, Role::Server);
        Ok(ServerSignRequest {
            profile: profile.clone(),
            fields,
            transcript,
        })
    }
}

/// Server side: the hello passed screening; the server's signature is needed.
pub struct ServerSignRequest {
    profile: Profile,
    fields: Fields,
    transcript: Transcript,
}

impl ServerSignRequest {
    /// The transcript the local signer must sign.
    #[must_use]
    pub fn transcript(&self) -> &Transcript {
        &self.transcript
    }

    /// The client named in the hello. **Not authenticated yet.**
    #[must_use]
    pub fn claimed_client(&self) -> &PeerId {
        &self.fields.client
    }

    /// Takes the signature and returns the ServerHello payload to send.
    ///
    /// # Errors
    /// [`Error::Malformed`] if the signature exceeds the signature cap.
    pub fn finish(self, signature: Vec<u8>) -> Result<(ServerAwaitFinish, Vec<u8>)> {
        let payload = ServerHello {
            version: self.fields.version,
            server: self.fields.server.clone(),
            server_nonce: self.fields.server_nonce,
            server_time_ms: self.fields.server_time_ms,
            signature,
        }
        .encode(&self.profile.limits())?;
        Ok((
            ServerAwaitFinish {
                profile: self.profile,
                fields: self.fields,
            },
            payload,
        ))
    }
}

/// Server side, waiting for the ClientFinish.
pub struct ServerAwaitFinish {
    profile: Profile,
    fields: Fields,
}

impl ServerAwaitFinish {
    /// Verifies the client's signature under the pinned key, then records
    /// the client nonce in `replay`. A failed verification is never
    /// recorded.
    ///
    /// On success the proof is complete for the server; the authenticated
    /// client identifier and the ServerAccept payload to send are returned.
    ///
    /// # Errors
    /// [`Error::Malformed`], [`Error::PeerRejected`], [`Error::Replay`],
    /// [`Error::ReplayCacheFull`].
    pub fn on_client_finish(
        self,
        payload: &[u8],
        verifier: &dyn PeerVerifier,
        replay: &ReplayCache,
        now_ms: u64,
    ) -> Result<(PeerId, Vec<u8>)> {
        let finish = ClientFinish::decode(payload, &self.profile.limits())?;
        let transcript = self.fields.transcript(&self.profile, Role::Client);
        verifier
            .verify(&self.fields.client, &transcript, &finish.signature)
            .map_err(|_| Error::PeerRejected)?;
        replay.commit(&self.fields.client, &self.fields.client_nonce, now_ms)?;
        Ok((self.fields.client, ServerAccept.encode()))
    }
}

macro_rules! opaque_debug {
    ($($name:ident),*) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    )*};
}
opaque_debug!(
    ClientProof,
    ClientSignRequest,
    ClientAwaitAccept,
    ServerSignRequest,
    ServerAwaitFinish
);

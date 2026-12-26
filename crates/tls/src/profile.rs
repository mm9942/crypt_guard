//! The values both ends of a deployment must agree on, plus local policy.

use std::fmt;
use std::time::Duration;

use crate::error::{Error, Result};
use crate::peer::PeerId;

/// Length of an ML-DSA-65 signature (FIPS 204), in bytes.
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
/// Length of a raw ML-DSA-65 public key (FIPS 204), in bytes.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
/// Length of the ML-DSA seed a [`SeedSigner`](crate::SeedSigner) is built from.
pub const ML_DSA_SEED_LEN: usize = 32;
/// Length of both nonces of the proof, in bytes.
pub const NONCE_LEN: usize = 32;
/// Length of the TLS exporter value bound into the proof, in bytes.
pub const BINDING_LEN: usize = 32;

const DEFAULT_MAX_FRAME_LEN: usize = 16 * 1024;
const DEFAULT_MAX_SIGNATURE_LEN: usize = 8 * 1024;
const HARD_MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
const MAX_EXPORTER_LABEL_LEN: usize = 249;
const MAX_ALPN_LEN: usize = 255;
const DEFAULT_REPLAY_CAPACITY: usize = 65_536;
const RESERVED_DOMAIN_PREFIX: &[u8] = b"crypt_guard";
const MAX_APP_ID_LEN: usize = 128;
const MAX_CLOCK_SKEW: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_REPLAY_WINDOW: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// How old or new a peer's timestamp may be, and how long nonces are
/// remembered. Local policy: it is not negotiated and not on the wire.
///
/// Replay of an old proof is already prevented by the TLS exporter, which is
/// unique per session; timestamps and the replay cache are a second line.
///
/// Values that would switch a check off without saying so are refused when
/// the profile is built ([`Error::InvalidProfile`]): durations are at least
/// one millisecond (a zero skew rejects every peer, a zero window remembers
/// nothing), the skew is at most 24 hours and the replay window at most 30
/// days. The upper bounds keep the retention time finite: a nonce that is
/// never forgotten would, with [`ReplayOverflow::FailClosed`], lock a
/// client out for good once its quota is used up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Freshness {
    /// Timestamps must be within the given distance of the local clock. The
    /// server remembers `(client, nonce)` for twice that distance plus one
    /// second. This is what existing deployments do.
    ClockSkew(Duration),
    /// Timestamps are carried and signed (same wire format) but not compared
    /// with the local clock; the server remembers `(client, nonce)` for
    /// `replay_window`. For devices whose clocks are wrong.
    ///
    /// Both ends of a deployment must use it: a server that checks skew
    /// still rejects a `NoClock` client whose clock is off.
    NoClock {
        /// How long a used client nonce is remembered.
        replay_window: Duration,
    },
}

impl Freshness {
    /// The setting of existing deployments: 30 seconds of clock skew.
    pub const DEFAULT: Self = Self::ClockSkew(Duration::from_secs(30));

    fn millis(duration: Duration) -> u64 {
        u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
    }

    /// `Ok` if a peer timestamp is acceptable at local time `now_ms`.
    pub(crate) fn check(&self, peer_time_ms: u64, now_ms: u64) -> Result<()> {
        match self {
            Self::ClockSkew(max) => {
                if peer_time_ms.abs_diff(now_ms) <= Self::millis(*max) {
                    Ok(())
                } else {
                    Err(Error::Stale)
                }
            }
            Self::NoClock { .. } => Ok(()),
        }
    }

    /// Refuses the values described on the type.
    fn validate(&self) -> Result<()> {
        match self {
            Self::ClockSkew(max) => {
                if Self::millis(*max) == 0 {
                    return Err(Error::InvalidProfile(
                        "clock skew must be at least one millisecond",
                    ));
                }
                if *max > MAX_CLOCK_SKEW {
                    return Err(Error::InvalidProfile("clock skew must be at most 24 hours"));
                }
            }
            Self::NoClock { replay_window } => {
                if Self::millis(*replay_window) == 0 {
                    return Err(Error::InvalidProfile(
                        "replay window must be at least one millisecond",
                    ));
                }
                if *replay_window > MAX_REPLAY_WINDOW {
                    return Err(Error::InvalidProfile(
                        "replay window must be at most 30 days",
                    ));
                }
            }
        }
        Ok(())
    }

    /// How long the server remembers a used client nonce, in milliseconds.
    pub(crate) fn retention_ms(&self) -> u64 {
        match self {
            Self::ClockSkew(max) => Self::millis(*max).saturating_mul(2).saturating_add(1_000),
            Self::NoClock { replay_window } => Self::millis(*replay_window),
        }
    }
}

/// What the replay cache does when it (or one client's quota) is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ReplayOverflow {
    /// Refuse the handshake ([`Error::ReplayCacheFull`]). Default, and what
    /// existing servers do.
    #[default]
    FailClosed,
    /// Forget the oldest entry (of that client when its quota is full,
    /// otherwise of the whole cache) and accept. Keeps the server available;
    /// the exporter binding still prevents replay of an old proof.
    EvictOldest,
}

/// Size caps of the proof messages.
///
/// All caps are checked before anything is allocated or encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    max_frame_len: usize,
    max_peer_id_len: usize,
    max_signature_len: usize,
}

impl Default for Limits {
    /// 16 KiB frames, 256-byte identifiers, 8 KiB signatures.
    fn default() -> Self {
        Self {
            max_frame_len: DEFAULT_MAX_FRAME_LEN,
            max_peer_id_len: PeerId::DEFAULT_MAX_LEN,
            max_signature_len: DEFAULT_MAX_SIGNATURE_LEN,
        }
    }
}

impl Limits {
    /// Largest proof frame payload, in bytes.
    #[must_use]
    pub const fn max_frame_len(&self) -> usize {
        self.max_frame_len
    }

    /// Largest peer identifier, in bytes.
    #[must_use]
    pub const fn max_peer_id_len(&self) -> usize {
        self.max_peer_id_len
    }

    /// Largest signature field accepted on the wire, in bytes. The bundled
    /// verifier additionally requires exactly 3309 bytes.
    #[must_use]
    pub const fn max_signature_len(&self) -> usize {
        self.max_signature_len
    }

    fn validate(&self) -> Result<()> {
        if self.max_peer_id_len == 0 || self.max_peer_id_len > PeerId::ABSOLUTE_MAX_LEN {
            return Err(Error::InvalidProfile(
                "identifier cap must be 1 to 65535 bytes",
            ));
        }
        if self.max_signature_len < ML_DSA_65_SIGNATURE_LEN {
            return Err(Error::InvalidProfile(
                "signature cap must be at least 3309 bytes",
            ));
        }
        if self.max_frame_len > HARD_MAX_FRAME_LEN {
            return Err(Error::InvalidProfile("frame cap must be at most 16 MiB"));
        }
        // Largest ServerHello: tag, version, lp16 id, nonce, time, lp32 signature.
        let server_hello = 1usize
            .saturating_add(2)
            .saturating_add(2)
            .saturating_add(self.max_peer_id_len)
            .saturating_add(NONCE_LEN)
            .saturating_add(8)
            .saturating_add(4)
            .saturating_add(self.max_signature_len);
        // Largest ClientHello: tag, version, two lp16 ids, nonce, time.
        let client_hello = 1usize
            .saturating_add(2)
            .saturating_add(4)
            .saturating_add(self.max_peer_id_len.saturating_mul(2))
            .saturating_add(NONCE_LEN)
            .saturating_add(8);
        if self.max_frame_len < server_hello || self.max_frame_len < client_hello {
            return Err(Error::InvalidProfile(
                "frame cap too small for the largest proof message",
            ));
        }
        Ok(())
    }
}

/// Everything two endpoints must agree on, plus local policy.
///
/// Wire-relevant values (must be equal on both sides, or the handshake fails
/// without saying which one differs): ALPN, exporter label and context,
/// transcript domain, both role labels, protocol version, and the size caps
/// in so far as a message of one side must fit the caps of the other.
/// Local policy: [`Freshness`] and the replay cache settings.
///
/// Build one with [`Profile::for_application`] (new programs) or
/// [`Profile::builder`] (programs with existing fixed values).
#[derive(Clone, PartialEq, Eq)]
pub struct Profile {
    alpn: Vec<u8>,
    exporter_label: Vec<u8>,
    exporter_context: Vec<u8>,
    transcript_domain: Vec<u8>,
    server_role_label: Vec<u8>,
    client_role_label: Vec<u8>,
    protocol_version: u16,
    freshness: Freshness,
    limits: Limits,
    replay_capacity: usize,
    replay_per_client: usize,
    replay_overflow: ReplayOverflow,
}

impl Profile {
    /// Derives every label from one application identifier.
    ///
    /// `app_id` is 1 to 128 bytes of printable ASCII without spaces
    /// (`0x21..=0x7E`), for example `"example.org/chat"`. The derivation is
    /// fixed and part of this crate's compatibility promise:
    ///
    /// | Value | Derived as |
    /// |---|---|
    /// | ALPN | `"cgtls/1/"` ‖ `app_id` |
    /// | exporter label | `"EXPORTER-crypt_guard-tls-v1/"` ‖ `app_id` |
    /// | exporter context | empty |
    /// | transcript domain | `"crypt_guard/tls/v1/"` ‖ `app_id` ‖ `0x00` |
    /// | server role label | `"server-signs"` |
    /// | client role label | `"client-signs"` |
    /// | protocol version | `1` |
    /// | limits, replay cache | defaults |
    ///
    /// The size caps of such a profile are the defaults and cannot be
    /// changed (they are part of what both sides must agree on); a program
    /// that needs other caps sets every value itself with
    /// [`Profile::builder`]. The replay cache is local policy and can be
    /// changed with [`Profile::with_replay_cache`].
    ///
    /// The `crypt_guard` transcript-domain prefix is reserved for this
    /// derivation; [`Profile::builder`] refuses it.
    ///
    /// # Errors
    /// [`Error::InvalidProfile`] if `app_id` or `freshness` is not
    /// acceptable (see [`Freshness`]).
    pub fn for_application(app_id: &str, freshness: Freshness) -> Result<Self> {
        if app_id.is_empty() || app_id.len() > MAX_APP_ID_LEN {
            return Err(Error::InvalidProfile(
                "application id must be 1 to 128 bytes",
            ));
        }
        if !app_id.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            return Err(Error::InvalidProfile(
                "application id must be printable ascii without spaces",
            ));
        }
        let app = app_id.as_bytes();
        let mut transcript_domain = [b"crypt_guard/tls/v1/".as_slice(), app].concat();
        transcript_domain.push(0);
        let profile = Self {
            alpn: [b"cgtls/1/".as_slice(), app].concat(),
            exporter_label: [b"EXPORTER-crypt_guard-tls-v1/".as_slice(), app].concat(),
            exporter_context: Vec::new(),
            transcript_domain,
            server_role_label: b"server-signs".to_vec(),
            client_role_label: b"client-signs".to_vec(),
            protocol_version: 1,
            freshness,
            limits: Limits::default(),
            replay_capacity: DEFAULT_REPLAY_CAPACITY,
            replay_per_client: DEFAULT_REPLAY_CAPACITY / 16,
            replay_overflow: ReplayOverflow::FailClosed,
        };
        profile.validate(true)?;
        Ok(profile)
    }

    /// Starts a profile in which every wire-relevant value is set explicitly.
    #[must_use]
    pub fn builder() -> ProfileBuilder {
        ProfileBuilder::default()
    }

    /// The ALPN protocol identifier.
    #[must_use]
    pub fn alpn(&self) -> &[u8] {
        &self.alpn
    }

    /// The TLS exporter label of the binding.
    #[must_use]
    pub fn exporter_label(&self) -> &[u8] {
        &self.exporter_label
    }

    /// The TLS exporter context of the binding (may be empty).
    #[must_use]
    pub fn exporter_context(&self) -> &[u8] {
        &self.exporter_context
    }

    /// The first bytes of every signed transcript.
    #[must_use]
    pub fn transcript_domain(&self) -> &[u8] {
        &self.transcript_domain
    }

    /// The role label the server signs with.
    #[must_use]
    pub fn server_role_label(&self) -> &[u8] {
        &self.server_role_label
    }

    /// The role label the client signs with.
    #[must_use]
    pub fn client_role_label(&self) -> &[u8] {
        &self.client_role_label
    }

    /// The proof version; exact match, never negotiated.
    #[must_use]
    pub const fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    /// The freshness policy.
    #[must_use]
    pub const fn freshness(&self) -> Freshness {
        self.freshness
    }

    /// The size caps.
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Number of `(client, nonce)` entries the replay cache holds.
    #[must_use]
    pub const fn replay_capacity(&self) -> usize {
        self.replay_capacity
    }

    /// Number of replay cache entries one client may hold.
    #[must_use]
    pub const fn replay_per_client(&self) -> usize {
        self.replay_per_client
    }

    /// What happens when the replay cache or a client's quota is full.
    #[must_use]
    pub const fn replay_overflow(&self) -> ReplayOverflow {
        self.replay_overflow
    }

    /// Returns the profile with other replay cache settings (local policy;
    /// see [`ProfileBuilder::replay_capacity`] and its neighbours).
    ///
    /// # Errors
    /// [`Error::InvalidProfile`] if `capacity` is zero or `per_client` is
    /// not between 1 and `capacity`.
    pub fn with_replay_cache(
        mut self,
        capacity: usize,
        per_client: usize,
        overflow: ReplayOverflow,
    ) -> Result<Self> {
        if capacity == 0 {
            return Err(Error::InvalidProfile("replay capacity must be at least 1"));
        }
        if per_client == 0 || per_client > capacity {
            return Err(Error::InvalidProfile(
                "per-client replay quota must be 1 to the replay capacity",
            ));
        }
        self.replay_capacity = capacity;
        self.replay_per_client = per_client;
        self.replay_overflow = overflow;
        Ok(self)
    }

    fn validate(&self, library_derived: bool) -> Result<()> {
        if self.alpn.is_empty() || self.alpn.len() > MAX_ALPN_LEN {
            return Err(Error::InvalidProfile("alpn must be 1 to 255 bytes"));
        }
        // rustls computes the label length as a `u8` without a check, so a
        // longer label would be truncated silently.
        if self.exporter_label.is_empty() || self.exporter_label.len() > MAX_EXPORTER_LABEL_LEN {
            return Err(Error::InvalidProfile(
                "exporter label must be 1 to 249 bytes",
            ));
        }
        if u16::try_from(self.exporter_context.len()).is_err() {
            return Err(Error::InvalidProfile(
                "exporter context must be at most 65535 bytes",
            ));
        }
        // The domain is not length-prefixed in the transcript. Ending in the
        // only zero byte makes the set of valid domains prefix-free.
        match self.transcript_domain.split_last() {
            None => return Err(Error::InvalidProfile("transcript domain is empty")),
            Some((last, head)) => {
                if *last != 0 {
                    return Err(Error::InvalidProfile(
                        "transcript domain must end with a zero byte",
                    ));
                }
                if head.contains(&0) {
                    return Err(Error::InvalidProfile(
                        "transcript domain must contain no other zero byte",
                    ));
                }
            }
        }
        if !library_derived && self.transcript_domain.starts_with(RESERVED_DOMAIN_PREFIX) {
            return Err(Error::InvalidProfile(
                "transcript domains starting with crypt_guard are reserved",
            ));
        }
        if self.server_role_label.is_empty() || self.client_role_label.is_empty() {
            return Err(Error::InvalidProfile("role labels must not be empty"));
        }
        if self.server_role_label == self.client_role_label {
            return Err(Error::InvalidProfile("role labels must differ"));
        }
        if u32::try_from(self.server_role_label.len()).is_err()
            || u32::try_from(self.client_role_label.len()).is_err()
            || u32::try_from(self.transcript_domain.len()).is_err()
        {
            return Err(Error::InvalidProfile("label too long"));
        }
        self.limits.validate()?;
        self.freshness.validate()?;
        if self.replay_capacity == 0 {
            return Err(Error::InvalidProfile("replay capacity must be at least 1"));
        }
        if self.replay_per_client == 0 || self.replay_per_client > self.replay_capacity {
            return Err(Error::InvalidProfile(
                "per-client replay quota must be 1 to the replay capacity",
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Profile")
            .field("alpn", &String::from_utf8_lossy(&self.alpn))
            .field(
                "exporter_label",
                &String::from_utf8_lossy(&self.exporter_label),
            )
            .field(
                "transcript_domain",
                &String::from_utf8_lossy(&self.transcript_domain),
            )
            .field("protocol_version", &self.protocol_version)
            .field("freshness", &self.freshness)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// Builder for a [`Profile`] with explicit values.
///
/// Required: `alpn`, `exporter_label`, `transcript_domain`, both role
/// labels, `protocol_version` and `freshness`. Everything else has the
/// default documented on its setter.
#[derive(Clone, Debug, Default)]
pub struct ProfileBuilder {
    alpn: Option<Vec<u8>>,
    exporter_label: Option<Vec<u8>>,
    exporter_context: Vec<u8>,
    transcript_domain: Option<Vec<u8>>,
    server_role_label: Option<Vec<u8>>,
    client_role_label: Option<Vec<u8>>,
    protocol_version: Option<u16>,
    freshness: Option<Freshness>,
    limits: Limits,
    replay_capacity: Option<usize>,
    replay_per_client: Option<usize>,
    replay_overflow: ReplayOverflow,
}

impl ProfileBuilder {
    /// ALPN protocol identifier: exactly one, 1 to 255 bytes. Checked after
    /// the TLS handshake on both sides.
    #[must_use]
    pub fn alpn(mut self, alpn: &[u8]) -> Self {
        self.alpn = Some(alpn.to_vec());
        self
    }

    /// RFC 8446 exporter label of the binding, 1 to 249 bytes. A label
    /// starting with `EXPORTER` is recommended.
    #[must_use]
    pub fn exporter_label(mut self, label: &[u8]) -> Self {
        self.exporter_label = Some(label.to_vec());
        self
    }

    /// Exporter context of the binding. Default: empty.
    #[must_use]
    pub fn exporter_context(mut self, context: &[u8]) -> Self {
        self.exporter_context = context.to_vec();
        self
    }

    /// First bytes of every signed transcript: non-empty, ending with a zero
    /// byte and containing no other zero byte (so no domain is a prefix of
    /// another). Domains starting with `crypt_guard` are reserved.
    #[must_use]
    pub fn transcript_domain(mut self, domain: &[u8]) -> Self {
        self.transcript_domain = Some(domain.to_vec());
        self
    }

    /// Role label the server signs with; non-empty and different from the
    /// client's.
    #[must_use]
    pub fn server_role_label(mut self, label: &[u8]) -> Self {
        self.server_role_label = Some(label.to_vec());
        self
    }

    /// Role label the client signs with; non-empty and different from the
    /// server's.
    #[must_use]
    pub fn client_role_label(mut self, label: &[u8]) -> Self {
        self.client_role_label = Some(label.to_vec());
        self
    }

    /// Proof version. Both sides must use exactly the same value.
    #[must_use]
    pub fn protocol_version(mut self, version: u16) -> Self {
        self.protocol_version = Some(version);
        self
    }

    /// Freshness policy (local). See [`Freshness`] for the accepted range.
    #[must_use]
    pub fn freshness(mut self, freshness: Freshness) -> Self {
        self.freshness = Some(freshness);
        self
    }

    /// Largest proof frame payload. Default 16 KiB; must hold the largest
    /// ServerHello and ClientHello under the other two caps; at most 16 MiB.
    #[must_use]
    pub fn max_frame_len(mut self, len: usize) -> Self {
        self.limits.max_frame_len = len;
        self
    }

    /// Largest peer identifier. Default 256 bytes; 1 to 65535.
    #[must_use]
    pub fn max_peer_id_len(mut self, len: usize) -> Self {
        self.limits.max_peer_id_len = len;
        self
    }

    /// Largest signature field on the wire. Default 8 KiB; at least 3309.
    #[must_use]
    pub fn max_signature_len(mut self, len: usize) -> Self {
        self.limits.max_signature_len = len;
        self
    }

    /// Number of `(client, nonce)` entries the server's replay cache holds.
    /// Default 65536.
    #[must_use]
    pub fn replay_capacity(mut self, entries: usize) -> Self {
        self.replay_capacity = Some(entries);
        self
    }

    /// Number of replay cache entries one client may hold, so one known
    /// client cannot fill the cache and lock out the others. Default: one
    /// sixteenth of the capacity (at least 1).
    ///
    /// This quota is an addition of this crate. The deployments it is
    /// otherwise byte-compatible with have one shared capacity only; the
    /// quota is local policy of the server and changes nothing on the wire.
    #[must_use]
    pub fn replay_per_client(mut self, entries: usize) -> Self {
        self.replay_per_client = Some(entries);
        self
    }

    /// What happens when the cache or a client's quota is full. Default
    /// [`ReplayOverflow::FailClosed`].
    #[must_use]
    pub fn replay_overflow(mut self, overflow: ReplayOverflow) -> Self {
        self.replay_overflow = overflow;
        self
    }

    /// Validates every value and builds the profile.
    ///
    /// # Errors
    /// [`Error::InvalidProfile`] naming the first rule that is violated.
    pub fn build(self) -> Result<Profile> {
        let replay_capacity = self.replay_capacity.unwrap_or(DEFAULT_REPLAY_CAPACITY);
        let replay_per_client = self
            .replay_per_client
            .unwrap_or_else(|| (replay_capacity / 16).max(1));
        let profile = Profile {
            alpn: self.alpn.ok_or(Error::InvalidProfile("alpn not set"))?,
            exporter_label: self
                .exporter_label
                .ok_or(Error::InvalidProfile("exporter label not set"))?,
            exporter_context: self.exporter_context,
            transcript_domain: self
                .transcript_domain
                .ok_or(Error::InvalidProfile("transcript domain not set"))?,
            server_role_label: self
                .server_role_label
                .ok_or(Error::InvalidProfile("server role label not set"))?,
            client_role_label: self
                .client_role_label
                .ok_or(Error::InvalidProfile("client role label not set"))?,
            protocol_version: self
                .protocol_version
                .ok_or(Error::InvalidProfile("protocol version not set"))?,
            freshness: self
                .freshness
                .ok_or(Error::InvalidProfile("freshness not set"))?,
            limits: self.limits,
            replay_capacity,
            replay_per_client,
            replay_overflow: self.replay_overflow,
        };
        profile.validate(false)?;
        Ok(profile)
    }
}

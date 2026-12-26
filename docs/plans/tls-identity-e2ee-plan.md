# Plan and threat model: `crypt_guard_tls`, identity, end-to-end envelopes

Status: **draft, reviewed once internally (three independent reviewers; section
3.9 by two more; findings worked in), nothing in this document is implemented
yet.**
No part of CryptGuard, including what this plan describes, has had an external
security review. Every claim below is a design goal backed (once implemented)
by tests and fixed vectors, not by an audit.

This plan adds three workspace crates on top of the 3.2.0 line (PR #25). Each
gets its own branch and draft pull request, stacked in this order:

| Order | Crate | Directory | Depends on |
|---|---|---|---|
| 1 | `crypt_guard_tls` | `crates/tls` | rustls, aws-lc-rs, blake3 (not on `crypt_guard_core`) |
| 2 | `crypt_guard_identity` | `crates/identity` | `crypt_guard_core` (ML-DSA, PQ HPKE keys), blake3 (pure Rust build) |
| 3 | `crypt_guard_e2ee` | `crates/e2ee` | `crypt_guard_identity`, `crypt_guard_core` (`pq_multi`, `pq_cascade`, `prf`) |

Nothing published changes: no existing signature, wire format or envelope is
touched, and every old envelope stays readable. All three crates are additive.

**Not released with the workspace until the maintainer decides.** The new
wire formats are unreviewed, and a format that ships under the 3.x stability
promise can only be fixed with a major version for every crate. Therefore the
three crates carry `publish = false` and are excluded from `cargo release`,
and the `crypt_guard` facade gets **no** feature for them yet. Programs use
them as separate dependencies. The default dependency tree of the facade is
unchanged; `scripts/check_dep_gates.sh` gains lanes that prove it (no
`rustls`, `aws-lc-rs`, `aws-lc-sys`, `tokio-rustls`, `blake3`), that
`crypt_guard_tls` without its `tokio` feature pulls no `tokio`, and that
identity and e2ee pull no `rustls` or `aws-lc-*`.

**Exception to "pure Rust".** `crypt_guard_tls` uses aws-lc-rs, which is C
and assembly and needs a C compiler. That is a deliberate requirement of this
crate (no own primitives, the provider rustls recommends for post-quantum
key exchange). It is recorded as DEC-102 together with the reworded ban
reasons in `deny.toml` (`ring` and OpenSSL stay banned) and a README note:
the cryptographic core stays pure Rust; only the separate TLS crate does not.

## 1. Where the procedures come from

The transport procedure (section 3) re-implements, as a general library, a
handshake that already runs in another public project of the same author
(`harw-node-transport`). That project is not changed; it can later consume
this crate. Fingerprints and explicit pins follow the same model. Identity
records, multi-device envelopes, epochs and the storage hierarchy (sections 5
to 7) are new designs; the earlier project has plans and draft codecs for
parts of them, but no finished format to stay compatible with.

## 2. Threat model

### 2.1 Parties

- **Endpoint**: a device holding its own long-term keys (one ML-DSA-65 signing
  key, one hybrid KEM recipient key).
- **User**: a person holding a user identity key that certifies their devices.
- **Relay**: any server, broker, mailbox or network between endpoints. It
  stores and forwards bytes and is **not trusted** with content or with the
  mapping from names to keys.

### 2.2 Adversaries in scope

| ID | Adversary | Capability |
|---|---|---|
| A1 | Passive network observer | records all traffic, including for later decryption with a quantum computer |
| A2 | Active network attacker | intercepts, modifies, replays, reorders, drops; terminates TLS on both legs |
| A3 | Malicious or compromised relay | everything A2 can do, plus stores envelopes forever, serves stale or selective data, substitutes recipients or key lists |
| A4 | Revoked device | holds all keys and data it had before revocation |
| A5 | Other legitimate user | tries to read, forge or re-attribute envelopes not meant for or made by them |
| A6 | Downgrade attacker | tries to force a classical key exchange, TLS 1.2, a weaker suite, an older protocol version, or a resumed session |

### 2.3 Security goals

| ID | Goal | Intended mechanism |
|---|---|---|
| G1 | Transport confidentiality against A1 and A2, including harvest-now-decrypt-later | TLS 1.3 with X25519MLKEM768 as the only offered and accepted group |
| G2 | Mutual endpoint authentication against A2 | each side signs a transcript containing both identifiers, both nonces, a role label and the TLS exporter of this exact session with ML-DSA-65; the peer verifies under a pinned key (layout A) or under the key whose hash is the expected or admitted identifier (layout B, 3.9) before any application byte flows |
| G3 | No downgrade (A6) | one group, one protocol version, two pinned 256-bit cipher suites, no resumption, no 0-RTT, no tickets; negotiated group, version, cipher suite, handshake kind and ALPN are checked after the handshake; the proof version is exact, not negotiated |
| G4 | Content confidentiality against A3 | payload sealed to recipient device keys with hybrid PQ HPKE; the relay holds no key |
| G5 | Sender authenticity and non-re-attribution against A3 and A5 | ML-DSA-65 signature by the sending device over the whole envelope; the sender identity is bound into the key wraps, so a stripped and re-signed envelope does not open |
| G6 | Recipient-set integrity | every recipient who opens an envelope agrees on the claimed recipient list (hash bound into every wrap and into the body AAD, existing `pq_multi` property) and on the content (key commitment, 6.1). Nothing shows that the *other* listed recipients can open it |
| G7 | A revoked device cannot read anything sealed after the sender learned of the revocation | recipient sets are built from the verified device list; a new key epoch excludes the device |
| G8 | Rollback and fork detection for device lists, rosters and stored keys | monotone revision numbers and hash chains under signature; verifiers keep the highest revision and its hash. Holds only while the verifier's own state is not rolled back |
| G9 | Domain separation between applications | ALPN, exporter label, transcript domain and context strings are supplied by the embedding program and bound into every signature and key derivation |

### 2.4 Explicit non-goals and limits

These are stated in the crate documentation as well.

- **No external audit** has taken place.
- **No forward secrecy for envelopes.** Envelopes are sealed to static device
  KEM keys. Whoever obtains a device KEM key later can open every envelope
  that was sealed to it. There is no ratchet and no post-compromise security.
  (TLS sessions do have forward secrecy through the ephemeral key exchange.)
- **A revoked device keeps what it already had.** Revocation only protects
  data sealed afterwards. Data it could read before must be considered
  disclosed; re-encrypting stored data under a new epoch limits future access
  through the relay but cannot take back copies.
- **Revocation needs delivery.** A relay can withhold a revocation from a
  sender (A3). Rollback to an older list is detected (G8); freezing a sender
  on its current list is not. Optional maximum list age needs a clock and is
  off by default.
- **No metadata protection.** The relay sees sender and recipient
  fingerprints, sizes and timing. Tor or another carrier hides network
  addresses, not envelope headers.
- **Layout A: the transport client names itself before the server is authenticated.**
  The first proof message carries the client identifier, the intended server
  identifier and the client clock inside TLS but before the server proved
  anything. An active attacker who terminates TLS learns them. A prober can
  confirm a server identifier and test whether a client identifier is known,
  and obtains a server signature over the identifier it claimed. Use opaque
  identifiers where this matters. The message order is fixed for
  compatibility.
- **Layout A: the transport server signs for unauthenticated peers.** Anyone who names
  a known client makes the server perform one signature. Deadlines, a
  connection cap and an admission hook bound this; they do not remove it.
- **Layout B: the caller shows its key first.** It sends its public key,
  the expected callee identifier and a signature before the callee proved
  anything, and signs for whoever answers (3.9). The callee signs only for
  proven members and invitation holders. Whether a member or a join exchange
  runs is visible to a passive observer from record sizes.
- **Envelope replay is not prevented by the library.** A relay can deliver
  an envelope twice or late. `message_id` and the counters are authenticated
  so the application can deduplicate; records the library itself consumes
  (rosters, epochs, device lists) are chained and replay-safe.
- **No anonymity, no deniability.** Signatures are transferable proof of
  authorship.
- **No protection on a compromised endpoint** (malware, root, extracted
  keys), and none against the intended recipient.
- **No availability guarantee.** Any on-path party can drop traffic.
- **Signature security rests on ML-DSA-65 alone.** There is no classical
  signature alongside it. Key exchange and envelope KEMs are hybrid.
- **First contact needs an authentic channel.** Keys are pinned explicitly
  (pairing code, QR code, fingerprint comparison). There is no CA and no
  trust on first use inside the library.
- **Side channels** depend on the underlying libraries (aws-lc-rs, RustCrypto
  crates); nothing here adds or verifies constant-time behaviour beyond them.

## 3. `crypt_guard_tls`: transport

### 3.1 Building blocks

No own cryptographic primitives and no own TLS protocol: rustls (0.23 line,
current 0.23.49) with the aws-lc-rs provider, passed explicitly with
`builder_with_provider` (no process-wide default provider is installed or
required). Own code is the layer above: configuration, the proof, framing.

| Setting | Value |
|---|---|
| Protocol versions | TLS 1.3 only |
| Key-exchange groups | `X25519MLKEM768` only |
| Cipher suites | TLS 1.3 AES-256-GCM-SHA384 and ChaCha20-Poly1305-SHA256 only (AES-128 removed; existing peers offer all three and still interoperate) |
| Server TLS key | fresh Ed25519 key per server configuration, sent as RFC 7250 raw public key |
| Client check of the TLS key | handshake signature is verified against the presented key; the key itself is not trusted (see 3.3) |
| TLS client authentication | none |
| Resumption | client `Resumption::disabled()`, `enable_early_data = false`; server `send_tls13_tickets = 0`, `max_tls13_tickets = 0`, `NoServerSessionStorage`, `max_early_data_size = 0`, `send_half_rtt_data = false` |
| Secrets | no key log, `enable_secret_extraction = false` |
| SNI | off (the name passed to rustls is a fixed internal placeholder without wire effect) |
| ALPN | caller-supplied, exactly one protocol of 1 to 255 bytes, checked after the handshake (rustls itself continues when the peer selects none) |
| Post-handshake checks | group is X25519MLKEM768, version is TLS 1.3, cipher suite is one of the two pinned, handshake kind is full (not resumed), ALPN equals the configured value; otherwise the connection is closed |
| Clock | TLS performs no time check (raw keys carry no validity period) |
| rustls configuration | built only inside the crate; a caller-built rustls configuration is not accepted, and no rustls or aws-lc-rs type appears in the public API (so a rustls major update is not a breaking change here) |

A client that only offers one group cannot fall back: a server without that
group aborts the handshake, and rustls rejects a ServerHello or
HelloRetryRequest naming a group that was not offered.

### 3.2 Carriers

The handshake runs over any byte stream:

- blocking: any `std::io::Read + Write` (TCP, Unix socket, a Tor stream, a
  pipe); this is the default and needs no async runtime. The crate drives the
  TLS handshake to completion itself before it reads the exporter. A generic
  blocking stream cannot be interrupted by the library, so the caller sets
  read and write timeouts on the socket and passes a deadline that is checked
  between I/O calls; any I/O error during the handshake is fatal. Blocking
  channels are half-duplex (one owner for reading and writing);
- async: any `tokio::io::AsyncRead + AsyncWrite + Unpin` behind the optional
  feature `tokio` (tokio-rustls); the handshake timeout is a required
  argument and the channel can be split.

The proof itself is a sans-IO state machine (bytes in, bytes or a signing
request out) with these two thin drivers, so both paths run the same code
and a signer that lives in a remote key service can be awaited on the async
path (`AsyncProofSigner`) instead of blocking a runtime thread.

The crate never opens sockets itself and has no opinion about addresses.

### 3.3 Mutual proof over the exporter

After the TLS handshake both sides derive
`binding = TLS-Exporter(label, context, 32)` and exchange four framed
messages. Frame: `u32 BE length ‖ payload`, limit 16 KiB, checked before
allocation. All integers big-endian; decoding is strict (no trailing bytes).

```
1. C→S ClientHello  01 ‖ version u16 ‖ lp16(client_id) ‖ lp16(server_id) ‖ client_nonce[32] ‖ client_time_ms u64
2. S→C ServerHello  02 ‖ version u16 ‖ lp16(server_id) ‖ server_nonce[32] ‖ server_time_ms u64 ‖ lp32(signature)
3. C→S ClientFinish 03 ‖ lp32(signature)
4. S→C ServerAccept 04
```

Signed bytes (the server signs with the server role label, the client with
the client role label, over the same field values):

```
transcript_domain ‖ lp32(role_label) ‖ version u16 ‖ lp32(client_id) ‖ lp32(server_id)
‖ client_nonce[32] ‖ server_nonce[32] ‖ client_time_ms u64 ‖ server_time_ms u64 ‖ lp32(binding)
```

Signature: pure ML-DSA-65 (FIPS 204) with the empty context string; public
key 1952 bytes, signature exactly 3309 bytes (the wire accepts a length up to
the signature cap, the verifier requires exactly 3309). All domain separation
is in the signed bytes.

Identifiers (`PeerId`): 1 to 256 bytes of valid UTF-8, no control characters
(Unicode `Cc`), not empty and not whitespace-only; no trimming, no
normalisation, bytewise comparison; the transcript uses the bytes verbatim.
Local identifiers are validated when the endpoint is configured and an
invalid identifier is never encoded.

Framing rules needed for compatibility: every frame is flushed; a reader
consumes exactly one frame and never buffers past it (no buffered reader
around the stream, or bytes after the proof would be lost); frames above the
cap are refused on read and on write; a clean end of stream before a length
prefix means "rejected by peer", inside a frame it is a truncation error.
There is no error message on the wire: on any failure the connection is
closed and the reason stays local.

The proof is complete for the client once ServerAccept was read, and for the
server once the client signature verified and the replay entry is committed,
before ServerAccept is written. ServerAccept needs no signature of its own:
it arrives on the session the server's signature already bound.

Checks, in order. Server on ClientHello: version exact; `server_id` is the
local identifier; client is known to the verifier; freshness policy; replay
check. Client on ServerHello: version exact; `server_id` is the dialled
identifier; freshness policy; server signature under the pinned key. Server
on ClientFinish: client signature under the pinned key, then the replay entry
is committed. No application byte is readable or writable through the API
before the proof completed on that side.

**Why the TLS key need not be trusted (argument, not a proof).** An attacker
who terminates TLS on both legs (A2, even with a forged Ed25519 handshake
signature) ends up with two different TLS sessions and therefore two
different exporter values. A signature made over the exporter of one leg does
not verify against the transcript of the other leg, and the attacker cannot
sign as either endpoint. The Ed25519 key only keeps the TLS handshake
well-formed. Assumptions: TLS 1.3 full handshake without PSK; the exporter
depends on the handshake transcript from ClientHello to the server Finished;
each honest endpoint contributes fresh randomness; ML-DSA-65 is unforgeable.
Both identifiers are signed, which prevents identity misbinding; keys are not
in the transcript, so `PinnedPeers` refuses the same key under two
identifiers. This argument has not been formally analysed.

**Key-usage rule.** The proof signature uses the empty ML-DSA context, the
same context a general "sign this message" function uses. A key that proves
transport identity must therefore never sign caller-chosen bytes under the
empty context, or an attacker could have a ready-made transcript signed.
Consequences: `SeedSigner` signs only transcripts built by this crate (its
input type cannot be constructed from raw bytes); the device identity of
section 5 exposes no raw empty-context signing; a remote signer must check
that its input starts with the configured transcript domain. Identity records
and envelopes use non-empty contexts, which FIPS 204 separates from the
empty one.

**ML-DSA inside the TLS handshake (evaluated, not used).** Stable rustls with
aws-lc-rs can sign and verify ML-DSA certificates and raw public keys in the
handshake (signature scheme code points 0x0904 to 0x0906,
draft-ietf-tls-mldsa, not yet an RFC). Compared with the proof above it adds
no authentication strength and would lose properties: both identifiers and the
intended-server check inside the signed data, the role label, and a signer
that lives outside the process (the rustls signer interface is synchronous
and in-process). It would also change the wire and break byte compatibility
with existing deployments. It stays a possible later addition for defence in
depth, not a replacement.

### 3.4 What the embedding program sets

A `Profile` holds the values that must be equal on both sides. Every field
can be set explicitly (for programs with existing fixed values), or all of
them are derived from one application identifier (for new programs).

| Parameter | Meaning | Enforced by the library |
|---|---|---|
| `alpn` | ALPN protocol identifier | exactly one, 1 to 255 bytes |
| `exporter_label` | RFC 8446 exporter label for the binding | 1 to 249 bytes (rustls truncates longer labels silently); the prefix `EXPORTER` is recommended |
| `exporter_context` | exporter context | may be empty |
| `transcript_domain` | first bytes of the signed transcript | non-empty, ends with a zero byte, no other zero byte (so no domain is a prefix of another); prefixes starting with `crypt_guard` are reserved |
| `server_role_label`, `client_role_label` | role labels | non-empty and different |
| `protocol_version` | u16 | exact match on both sides |
| `freshness` | `ClockSkew(max)` or `NoClock { replay_window }` | local policy |
| limits | frame, identifier and signature caps | identifier cap at most 65535, signature cap at least 3309, frame cap large enough for the largest ServerHello; the defaults are the values in 3.3 |
| deadlines | handshake deadline or timeout, connection admission hook | async timeout required |

Signing and verification go through small traits, so keys can live in a key
service and a deployment can wrap the transcript before signing:

```rust
pub trait ProofSigner:  Send + Sync { fn sign(&self, transcript: &Transcript) -> Result<Vec<u8>, SignError>; }
pub trait PeerVerifier: Send + Sync { fn verify(&self, peer: &PeerId, transcript: &Transcript, signature: &[u8]) -> Result<(), VerifyError>; }
```

Ready-made implementations: `SeedSigner` (ML-DSA-65 from a 32-byte seed via
aws-lc-rs) and `PinnedPeers` (identifier to raw public key; refuses an
all-zero or wrong-length key, a second identifier for the same key, and never
silently replaces a pin). An unknown peer and a bad signature are the same
outward failure. A client and a server touch six types: `Profile`, `PeerId`,
`SeedSigner`, `PinnedPeers`, `Endpoint`, `Channel`; a `Channel` exists only
after the proof, and no type that exists earlier can read or write
application data (checked by a compile-fail test).

Additional exporter values for application use are available from the
channel; the label and context pair of the binding itself is refused there.

### 3.5 Freshness without a reliable clock

Replay of an old proof is already prevented by the exporter: it is unique to
the TLS session, and both nonces are fresh. Timestamps are a second line.

- `ClockSkew(max)`: timestamps must be within `max` of the local clock and
  the server keeps a bounded replay cache keyed by (client, nonce) for
  `2·max + 1 s`. Byte- and behaviour-compatible with existing deployments.
- `NoClock`: timestamps are still carried and signed (same wire format) but
  not compared with the local clock; the replay cache is kept for a fixed
  window. For phones whose clocks are wrong.

The replay cache has a fixed capacity and a per-client quota, so one known
client cannot fill it and lock out the others; in the compatible preset it
fails closed when full, as existing servers do.

The mode is local policy and not negotiated. A `NoClock` client with a wrong
clock is still rejected by a server that checks skew: both ends of a
deployment whose devices have unreliable clocks must run `NoClock`.

### 3.6 Vectors and tests

Fixed vectors, checked in as files with a checksum manifest, prove that the
encodings are stable; they do not by themselves prove interoperability:

- message encodings and signed-transcript bytes for fixed identifiers, nonces,
  timestamps and binding, for two parameter sets: a neutral one and the
  constants of the public project named in section 1. Constants of
  non-public programs never enter this repository; such a program keeps its
  own vector file next to its profile;
- the vectors are produced by an independent script (Python, written from
  this specification) and cross-checked once against the original encoder,
  run unmodified in a scratch copy outside this repository;
- ML-DSA-65 public key derived from a fixed seed, equal between aws-lc-rs and
  the RustCrypto implementation used by `crypt_guard_core`, and a signature
  made by each verifies under the other (a test in the identity crate, which
  can see both).

Negative tests with rustls itself as the misconfigured peer (dev-dependency):
TLS 1.2-only peer, a peer with another key-exchange group, wrong or missing
ALPN, a ticket-sending server and a resuming client (the handshake kind must
stay full and no ticket may be accepted). Proof tests: relayed proof across
two TLS sessions (must fail), reflected role, wrong recipient, unknown peer,
replayed hello, oversized frame, trailing bytes, truncated messages, stalled
peer against the deadline, invalid profile values, no process-wide default
provider installed. A ServerHello naming a group that was not offered and a
forged PSK cannot be produced without a second TLS stack; for those the
crate relies on rustls and says so. One fuzz target per message decoder.

### 3.7 Android

aws-lc-rs builds for Android targets with the NDK C compiler and without
bindgen or CMake in the default configuration (per its documentation; not
verified here). The crate has no platform-specific code. A cross build for `aarch64-linux-android` is run if
an NDK is available in the build environment; otherwise the documentation
says that Android is expected to build but was not built here.

### 3.8 Example and documentation

`crates/tls/examples/echo.rs`: client and server over a local TCP socket in
well under 100 lines, compiled in CI. The crate README explains in plain
language what the handshake proves, what must be pinned, what the parameters
are for, and the limits from 2.4.

### 3.9 Proof layouts over one TLS core

Sections 3.3 to 3.5 describe one way to arrange the proof on the wire. A
second arrangement is needed (other framing, other message order, other
transcript). The two differ in too many places for one type with switches, so
the crate is split into a shared core and exchangeable layouts:

- **Core** (shared, no layout knowledge): the rustls configuration of 3.1,
  the post-handshake checks, exporter derivation, the carriers of 3.2,
  ML-DSA-65 signing and verification.
- **Layout A, "responder-first, length-prefixed"**: 3.3 to 3.5, unchanged,
  including the way it closes connections.
- **Layout B, "initiator-first, fixed-width"**: this section, including its
  own rules for deadlines and closing.

Each layout has its own profile type, its own sans-IO state machine and its
own channel type; a program picks a layout by the types it uses. Nothing is
negotiated between layouts. A program must not use one ALPN value for both;
if it did, the first frame of the other layout fails to parse and the
connection closes.

Layout B is specified here with neutral names. Its labels, contexts and ALPN
are parameters of the embedding program; the repository ships example values
only. Statements marked *(assumption)* describe behaviour the description of
the existing implementation leaves open; they are confirmed or corrected
before code is merged.

**Differences in the TLS core for layout B.**

- The callee generates a new Ed25519 TLS key for every accepted connection.
  The key is never reused or stored and carries no meaning; a key that
  survived several connections would let any unauthenticated client
  recognise the same device again. (Layout A keeps 3.1.)
- The cipher-suite restriction and the suite check of 3.1 are an addition
  over the existing layout B implementation. They interoperate only if that
  implementation offers and accepts AES-256-GCM or ChaCha20-Poly1305
  *(assumption)*. Byte equality is aimed at for the proof layer, not for the
  TLS ClientHello.

**Roles and modes.** The side that opened the connection is the *caller*
(TLS client), the other the *callee* (TLS server). Two modes share one ALPN:
*member* (1): both sides hold a device key and belong to the same group;
*join* (2): the caller holds no accepted key yet, only an invitation.

**Parameters (`GroupProfile`).**

| Parameter | Meaning | Enforced by the library |
|---|---|---|
| `alpn` | ALPN identifier; carries the protocol version | exactly one, 1 to 255 bytes |
| `member_exporter_label`, `join_exporter_label` | RFC 8446 exporter labels, one per mode; context absent, 32 bytes output | 1 to 249 bytes, different from each other; prefix `EXPORTER-` recommended |
| `signature_domain` | prefix of every signed message | non-empty, ends with a zero byte, no other zero byte |
| `device_id_context` | BLAKE3 `derive_key` context for device identifiers | valid UTF-8; non-empty (library rule) |
| `protocol_version` | u16 inside the transcript | exact match by construction (a different value makes signatures fail) |

Values both sides know beforehand and that never travel: `group_id` (32
bytes) and, in join mode, the invitation: `invitation_id` (32 bytes, a bearer
secret), the inviter's device identifier and the group identifier. One
`answer` call serves exactly one group; the library does not try several
group identifiers. A device in several groups needs a separate endpoint or
ALPN value per group.

**Identifiers.** `device_id = BLAKE3.derive_key(device_id_context, public_key)`
over the raw 1952-byte ML-DSA-65 public key, 32 bytes. A public key of only
zero bytes is refused wherever a key is received. BLAKE3 comes from the
`blake3` crate (pure Rust), a new dependency of this crate that section 5
uses too; HMAC-SHA-256 comes from aws-lc-rs.

**Frame.** `u32 BE payload_length ‖ u8 kind ‖ payload`; the length counts the
payload only, the header is 5 bytes. The length is checked against the cap of
the expected kind before the payload is read, and at most 4 KiB are allocated
before bytes actually arrive. A wrong kind or a wrong length is a format
error. Every frame is flushed; no reader buffers past a frame.

| Kind | Sender | Payload | Length |
|---|---|---|---|
| 1 | caller | `u8 mode ‖ caller_random[32]` | 33 |
| 2 | callee | `callee_random[32]` | 32 |
| 3 (member) | caller | `expected_callee_id[32] ‖ public_key[1952] ‖ signature[3309]` | 5293 |
| 3 (join) | caller | `HMAC-SHA-256 tag[32]` | 32 |
| 4 | callee | `public_key[1952] ‖ signature[3309]` | 5261 |
| 5 (join) | caller | opaque request | 0 to 8192 |
| 6 (join) | callee | opaque response | 0 to 327680 |

Kinds 1 to 4 have exactly the listed length *(assumption: no shorter payload
is tolerated anywhere except the next sentence)*. A kind 3 tag in join mode
that is shorter than 32 bytes counts as "not invited", not as a format error;
a longer one is a format error *(assumption)*. A mode byte other than 1 or 2
is a format error and the callee closes without sending kind 2; a join-mode
kind 1 is answered with kind 2 whether or not invitations are open, the
decision falls on kind 3 *(assumption)*.

**Transcript** (fixed width, no length fields, big-endian):

```
version u16 ‖ mode u8 ‖ role u8 (1 caller, 2 callee) ‖ group_id[32]
‖ caller_random[32] ‖ callee_random[32]
‖ ( 01 ‖ caller_id[32] )  member mode   |   00  join mode
‖ callee_id[32] ‖ exporter[32]
```

197 bytes in member mode, 165 in join mode. `exporter` is the value for the
mode named in kind 1; both values are derived right after the TLS handshake.

**Signature.** ML-DSA-65 over `signature_domain ‖ transcript`, using the
external signing interface of FIPS 204 with an empty context string
*(assumption: this is what "no context" means in the existing
implementation; the internal interface without context encoding would not
verify against it)*. One domain serves both roles and both modes; role and
mode are fields of the transcript.

**Join tag.** `HMAC-SHA-256(key = invitation_id, message = transcript)` with
mode 2, role 1, marker `00`, the join exporter value, and without the
signature domain. The caller takes `group_id` and `callee_id` (the inviter)
from the invitation; the callee computes each candidate with its own
`group_id` and its own device identifier as `callee_id`.

**Flow.**

```
member:  1 C→S   2 S→C   3 C→S (id, key, signature)   4 S→C (key, signature)   then application frames
join:    1 C→S   2 S→C   3 C→S (tag)                  4 S→C (key, signature)   5 C→S request   6 S→C response   close
```

In member mode application data follows kind 4 immediately, in the same
frame format, with a kind byte chosen by the application (handed to the
receiving application with the payload) and a payload of at most 327680
bytes. There is no further confirmation message.

**Checks, in this order** (the order is part of the behaviour and is not
rearranged):

- Caller, before connecting, member mode: the expected callee is not the
  caller itself. A join caller has no identifier of its own to compare
  *(assumption)*.
- Callee on kind 3, member mode: (a) parse, refuse an all-zero key
  (placement chosen here), derive the caller identifier from the key;
  (b) verify the signature over the transcript built with the *transmitted*
  expected callee identifier; (c) refuse a caller that is the callee itself;
  (d) ask the membership callback whether this identifier belongs to the
  group; (e) send kind 4, signed over the transcript with the callee's *own*
  identifier; (f) only then compare the transmitted expected identifier with
  the own one and close if they differ. So an honest callee reveals its key
  and identifier only to a proven member, also when that member dialled
  another device of the group.
- Callee on kind 3, join mode: try the open invitations in the order the
  application supplies them, each comparison in constant time; the first
  match wins. On a match send kind 4 (transcript with `00`), then read
  kind 5. No match: local result "not invited", close, no kind 4. Timing may
  reveal how many invitations are open; it reveals nothing about their
  values.
- Caller on kind 4: refuse an all-zero key; then the identifier derived from
  the received key equals the expected one (join: the inviter's
  *(assumption)*); then the signature with role 2. On an identifier mismatch
  the signature is not verified.

**Join request and response.** Kinds 5 and 6 are opaque to the library. The
application binds its request to the channel itself; for that the API hands
out exactly two raw values, the callee random and the join exporter value,
and on the callee side which invitation matched. Nothing else is exposed in
join mode (not the caller random, not the member exporter value, no further
exporter derivations). This differs on purpose from 3.4, where the binding
itself is never handed out. After writing kind 6 the callee sends
close_notify and waits for the peer's orderly end. The caller sends
close_notify only after it has read kind 6 completely and then waits at most
2 s for the peer's end. A refusal is close_notify without kind 6.

The receipt is weak on purpose. The peer's close_notify after kind 6 shows
that the peer's side of this TLS session ended in order after the response
was written. It does not show that the response was read, accepted or
stored, and its absence does not show the opposite: an attacker on the path
can remove it after the response arrived. The application must make the join
outcome safe in both directions and must not treat the receipt as the only
trigger for an irreversible step. The callee's wait ends with the response
deadline; `respond` reports "delivered" or "delivery unconfirmed"
*(assumption)*. The library does not consume invitations.

**Deadlines and endings.** Apart from the fixed closing waits of at most 2 s
the layer has no built-in timeouts. The caller of the API passes one deadline
for the whole setup including TLS (callee in join mode: including kind 5).
Request and response have their own deadline. On every failure except an
expired deadline the side sends close_notify (at most 2 s for that) and gives
no reason; on an expired deadline the stream is dropped. A failing connection
can therefore outlive its deadline by up to 2 s, and limits on concurrent
connections must allow for that.

Only a received close_notify counts as an orderly end *(assumption)*. While a
setup frame is awaited, an orderly end at a frame boundary is reported as
"rejected" (while kind 6 is awaited: "refused"); an orderly end inside a
frame and any end of the carrier without close_notify are reported as
"torn". Before kind 4 has verified, an orderly end comes from an
unauthenticated peer and says nothing about the intended device. In the
application phase of member mode, an end without close_notify and an orderly
end inside a frame are errors, reported differently from an orderly end at a
frame boundary.

close_notify is queued on the rustls connection, written and flushed; the
underlying stream is never half-closed and a wrapper's `shutdown` (which
would shut down the write side of the inner stream) is never called. On some
carriers, Tor streams among them, reading stops working after a half-close;
the rule is applied to all carriers *(assumption for carriers other than
Tor)*. After a failed TLS handshake the pending alert is flushed before the
stream is dropped.

On the async carrier the deadline and the 2 s limits are enforced by the
library. On a blocking carrier (3.2) the library can check them only between
I/O calls: the stream's own read and write timeouts must be set, at most 2 s
for the closing phase, otherwise a peer that stops reading holds the thread.

**No clock and no replay store.** Layout B carries no timestamps. Under the
assumptions of 3.3, a recorded proof cannot be replayed because the exporter
value belongs to one TLS session and both sides add fresh random values.

**Security notes specific to layout B** (arguments, not proofs; not formally
analysed; no external review):

- The relay argument of 3.3 applies with these differences: identifiers are
  hashes of the public keys, so signing the identifiers binds the keys (this
  relies on BLAKE3 collision resistance and replaces the pin table of
  layout A); in join mode the caller's proof is an HMAC under the invitation
  identifier instead of a signature, so it holds only while that value is
  secret.
- The caller reveals its public key (and so its identifier) and the expected
  callee identifier inside TLS before the callee has proved anything, and it
  signs for whoever answers. An active attacker who terminates TLS cannot use
  that signature to authenticate anywhere, but it keeps a transferable proof
  that this device key tried to reach this identifier, and it can test
  guesses of the group identifier against it offline. The group identifier is
  not an authentication secret in any case: every former member knows it.
- The callee signs only after the caller's signature verified and the
  membership callback accepted the caller (member), or after a tag that
  matches an open invitation (join). A peer that is neither a member nor
  holds an invitation cannot make the callee sign, unlike layout A. A member,
  a device the callback wrongly still accepts, and any holder of an
  invitation can.
- The caller's "other device" result is not authenticated: the identifier is
  compared before the signature is verified, so an attacker who terminates
  TLS can cause it at will. It is a diagnostic hint and must not change
  stored state.
- On the callee, trust comes from the membership callback, and that is the
  only place where a revocation takes effect; a callee with a stale member
  list keeps admitting a revoked device (2.4). On the caller, trust comes
  from the expected identifier alone: the caller proves that it reached the
  key behind that identifier and nothing more. The application must check
  that the identifier is a current member before every call; the library
  does not.
- `group_id` is signed but never sent: a signature made for one group does
  not verify in another even with the same device key.
- The invitation identifier is a bearer secret and the only thing that
  authenticates a joining caller. It must be 32 bytes from a CSPRNG: the
  caller sends its tag to whoever answers, so an attacker who terminates TLS
  obtains a tag over a message it can reconstruct and can test guesses
  offline. It must not be used for anything else: not as a key in another
  construction, not as a lookup handle, not in logs or names. The tag has no
  domain prefix of its own; its separation from other uses rests on the
  exporter inside the message. Whether an invitation is valid once or
  several times, and how many join exchanges per invitation may wait for an
  answer at the same time, is the application's rule; without one, a holder
  can make the callee ask its user repeatedly. In join mode the callee does
  not learn who the caller is from this layer.
- The same device key signs other messages outside this layer under other
  prefixes. This is safe only if every such message starts with a prefix
  that ends with a zero byte and contains no other, so that none is a prefix
  of another. The library enforces this for its own `signature_domain` and
  cannot enforce it elsewhere. The rule of 3.3 holds here as well: the key
  must never sign bytes chosen by someone else under the empty context
  without such a prefix; the crate's signer for layout B signs nothing but
  transcripts it built itself; a signer outside the process must check that
  its input is the configured domain followed by exactly 197 or 165 bytes
  with valid version, mode and role fields. A key used with both layouts
  needs two different domains.
- Work for unauthenticated peers: per connection the callee performs a TLS
  handshake including one new Ed25519 key, reads up to 5293 bytes, hashes the
  key and verifies one ML-DSA-65 signature (member), or computes one HMAC per
  open invitation (join). The library does not limit connections; the
  embedding program must.
- Not hidden: the mode (record sizes differ), that an endpoint speaks this
  protocol (to anyone who knows the ALPN value), the time until a close and
  its form (close_notify or drop). "Not invited" and format errors look the
  same to the peer; neither is evidence of a real invitation attempt and
  neither should be shown to a user as such.

**API sketch** (names may still change):

```rust
let profile = GroupProfile::builder().alpn(..).member_exporter_label(..).join_exporter_label(..)
    .signature_domain(..).device_id_context(..).protocol_version(1).build()?;
// member
let ch = callerfirst::call_member(stream, &profile, &group_id, &device_key, expected, deadline)?;
match callerfirst::answer(stream, &profile, &group_id, &device_key, &membership, &invitations, deadline)? {
    Answered::Member(ch) => { /* ch.peer(), ch.send(kind, bytes), ch.recv() -> (kind, bytes) */ }
    Answered::Join(req)  => { /* req.request(), req.invitation(), req.callee_random(), req.join_exporter(),
                                 req.respond(bytes, deadline) -> Delivered | DeliveryUnconfirmed, req.refuse() */ }
}
// join
let j = callerfirst::call_join(stream, &profile, &invitation, deadline)?;
let response = j.request(bytes /* bound by the application to j.callee_random(), j.join_exporter() */, deadline)?;
```

The sans-IO state machines of layout B are private to the crate. The public
entry points are the drivers above, which take the exporter from the TLS
session and the random values from the system CSPRNG.

**Tests and vectors.** Encodings and transcripts are pure functions of their
inputs and get fixed vectors with neutral example parameters, produced by an
independent script as in 3.6: frames of kinds 1 to 4, both transcripts, the
signed message, the join tag, one device identifier; one fuzz target per
decoder. The cross-check against the existing implementation happens in that
implementation's repository, not here.

For that comparison the random value of a side and both exporter values must
be supplied from outside. That is not part of the normal API: it sits behind
the cargo feature `test-hooks` (off by default) and consists of hidden,
`dangerous`-named constructors of the bare state machines (bytes in, bytes
out). No hook accepts a live stream or returns a channel type. A caller of
the hook chooses the values that normally bind the exchange to one TLS
session, so a hooked run proves nothing about a connection. A production
build must not enable the feature: the crate exports a constant
(`TEST_HOOKS`) so a program can refuse to start with it,
`scripts/check_dep_gates.sh` checks that no non-test target of this
workspace enables it, and the README tells embedding programs to do the
same. Compared byte for byte: kinds 1 and 2, kind 3 in join mode,
transcripts, signed messages, device identifiers. Signatures are compared by
cross-verification in both directions unless both sides sign
deterministically.

Negative tests as in 3.6, plus: two connections to one callee show different
TLS keys; wrong expected identifier (callee answers, then closes; caller
reports an identifier mismatch without verifying the signature); self-call;
non-member; unknown invitation; short and long tag; wrong mode byte; each
wrong length; all-zero key on both sides; orderly end at and inside a frame
and carrier end without close_notify, during setup and while kind 6 is
awaited; connection cut between kind 6 and the caller's close_notify;
deadline expiry; refusal; a carrier that records `shutdown` calls and must
see none.

## 4. Open points for the maintainer

1. Two proof layouts exist (3.3 and 3.9); labels, domains, version, ALPN
   and, for layout A, limits are parameters. The aim is that a program whose
   existing handshake uses one of the two layouts with other constants stays
   byte- and behaviour-compatible at the proof layer (frames, transcripts,
   signatures, tags); the TLS ClientHello may differ in the offered cipher
   suites. This repository can show stable encodings with neutral values
   only. Equality with an existing program, including the order of checks
   and the way connections end, is shown only by that program's own vectors
   and a run of old against new in both roles; until that run exists it is
   an aim, not a result.
2. Whether and when the three crates are published and get facade features
   (see the note at the top).
3. The planned key service (`docs/plans/crypt-guard-kms-contract.md`, mTLS
   section) describes the same hardened TLS settings with classical client
   certificates. It should take its rustls configuration from
   `crypt_guard_tls` rather than build a second one; its sentence that no
   post-quantum certificate verification is available is out of date (stable
   rustls verifies ML-DSA certificates with aws-lc-rs).

## 5. `crypt_guard_identity`: fingerprints, devices, users

The byte layouts of this section and of sections 6 and 7 are fixed in a
specification file per crate (`docs/specs/`) and reviewed again before the
code of that crate is written. This plan fixes the decisions.

### 5.1 Fingerprints

`Fingerprint` = 32 bytes of BLAKE3 in key-derivation mode with a fixed
context per key type, over `algorithm_id u16 ‖ lp32(public_key)`:

- context `"crypt_guard identity v1 fingerprint signing-key"` for ML-DSA keys,
- context `"crypt_guard identity v1 fingerprint recipient-key"` for KEM keys.

Signing-key and recipient-key fingerprints are different types, so they
cannot be mixed up. Text form: 64 lowercase hex characters. A short form for
comparison by eye (first 16 bytes, Crockford base32 in groups) is
display-only: it has no parser and is never a lookup key; its strength is
that of 128 bits against second preimages and it is not meant to resist a
collision search by the key owner. The unprefixed `BLAKE3(public_key)` that
existing deployments pin is available as `legacy_raw_fingerprint`.

The SHA3-256 key identifiers already published in `crypt_guard_core`
(`RecipientPublicKey::fingerprint`) stay as they are. They are what
`pq_multi` binds into its wraps, so the envelope of section 6 carries them as
recipient key identifiers next to the identity fingerprints.

### 5.2 Keys and records

All records are canonical binary (magic, version, fixed field order,
length-prefixed, strict decode, size caps). Signatures are ML-DSA-65 with a
FIPS 204 context string `"crypt_guard/identity/v1/<record type>"` over
`lp32(app_domain) ‖ record_body`, so a record of one type or application
never verifies as another.

- **Device identity** (`DeviceSecret`, `DevicePublic`): ML-DSA-65 signing key
  (seed-derived) and a hybrid KEM recipient key, fixed to ML-KEM-1024 + P-384
  (the only suite the multi-recipient cascade accepts today; the record
  carries an algorithm id so a later version can add one, but version 1
  accepts exactly this). `DeviceSecret` has no raw signing function; it
  offers typed operations only, among them `sign_transport_proof` for
  `crypt_guard_tls` (a closure adapter on the TLS side, so the identity crate
  does not depend on rustls or aws-lc).
- **User identity** (`UserSecret`, `UserPublic`): ML-DSA-65 signing key. It
  signs device lists, device certificates, revocations and its own
  succession, nothing else. `UserPublic` also carries a commitment to the
  *next* user key (pre-rotation, see below).
- **Where the user key lives.** Whoever holds the user key can add and revoke
  devices. The model therefore assumes it is held by as few devices as
  possible (one primary device, or offline and split with the existing
  `sharing` module) and that a device which ever held the user key cannot be
  revoked by list alone: revoking it requires a user key change. The
  documentation says this plainly.
- **Device certificate** `CGDC`: user fingerprint, device identifier, device
  signing key, device KEM key, serial number, optional validity bounds
  (informational unless the verifier opts into clock checks). The device
  signs the body (proof of possession of the signing key); the user signs
  body and device signature; the two signatures use different contexts.
  Possession of the KEM key is not proven by the certificate. Envelopes
  therefore address a recipient by the triple (user fingerprint, device
  signing fingerprint, KEM key identifier), and an opener checks that its own
  entry names its own device, so a certificate that claims someone else's KEM
  key does not make a message look addressed to that other device.
- **Device list** `CGDL`: all currently valid device certificates of one
  user, the revoked serials and key fingerprints with a reason (`superseded`
  or `compromised`), a `revision u64`, the hash of the previous list, signed
  by the user key. Rules for a verifier: the revision must be higher than the
  highest stored one; the previous-hash must match the stored hash when the
  revision is exactly one higher, and a gap is accepted only together with
  the intermediate lists or by an explicit re-pin; the revoked set only
  grows; a revoked key never returns under a new serial. Two different lists
  with the same revision are a detected fork (`ForkDetected` with both lists)
  and the user is marked contested until the application resolves it.
- **Revocation**: a new device list. A standalone signed record `CGRV`
  (signed by the user key, or by the device itself to revoke itself) exists
  for fast distribution; once seen it is sticky against any later list.
- **Device key change**: a new certificate with a new serial; the old one is
  revoked as `superseded` in the same revision.
- **User key change** `CGUS`: names the old and new user fingerprint, the
  final list revision and hash of the old key, and the commitment for the key
  after the new one; signed by both keys. It is valid only for the key the
  old `UserPublic` committed to, so someone who steals the current user key
  cannot hand the identity to a key of their choice without also holding the
  pre-committed next key (which is kept offline). It is terminal: nothing the
  old key signs afterwards is accepted. Two different successions for one old
  key mark the identity contested. Following a succession is a pending state
  that the application confirms. If both the current and the next key are
  lost or compromised there is no cryptographic recovery: contacts re-verify
  out of band.
- First contact (pairing) pins the user fingerprint together with the current
  list revision and list hash, so a fresh verifier does not start from an
  unbounded "any revision is fine".

### 5.3 Trust

`TrustStore` (in memory, serialisable; persistence is the caller's): pinned
user fingerprints, highest list revision and list hash per user, the current
verified devices, revocation verdicts. Queries: "is this device a current
device of this user", "current recipient entries of this user". No trust on
first use inside the library: the first pin is an explicit call. Rollback
detection (G8) is only as good as the storage of this state: a restored old
copy forgets revocations, which the documentation states. A
`PeerVerifier` backed by the trust store is provided as an adapter, so a
revoked device also fails the transport proof.

## 6. `crypt_guard_e2ee`: envelopes across devices

### 6.1 Envelope `CGE1`

One sealed message from one device to many devices (of one or several users,
including the sender's own other devices).

```
header    = "CGE1" ‖ version u16 ‖ scheme u8 ‖ app_domain_hash[32]
            ‖ sender (user_fp[32] ‖ device_fp[32] ‖ list_revision u64 ‖ list_hash[32])
            ‖ context (space_id[32] ‖ epoch u64)        (all zero when unused)
            ‖ message_id[16]
            ‖ user_count u16 ‖ (user_fp[32] ‖ list_revision u64 ‖ list_hash[32])*
            ‖ recipient_count u16 ‖ (user_index u16 ‖ device_fp[32] ‖ kem_key_id[32])*
wraps     = recipient_count × wrap[1751]        (wrap i belongs to recipient i)
commit    = 32 bytes
body      = lp32(ciphertext)
signature = lp32(ML-DSA-65 signature of the sending device)
```

- Canonical form: recipients strictly ascending by `kem_key_id` (the
  SHA3-256 identifier of `crypt_guard_core`, which is what `pq_multi` binds),
  duplicates rejected at parse; users strictly ascending by fingerprint;
  default caps of 1024 recipients and 16 MiB per envelope, checked before any
  cryptographic work.
- One suite: the envelope uses the multi-recipient cascade of
  `crypt_guard_core` (`seal_multi_cascade`), which accepts exactly the
  maximal suite. `scheme` must equal the scheme byte authenticated inside
  the wraps. There is no suite negotiation in version 1.
- **What is wrapped is a fresh key K, not the payload.** The payload is
  encrypted under K by this crate (`pq_cascade`), and
  `commit = prf32(K, "crypt_guard/e2ee/v1/commit", H(header ‖ wraps))` is
  part of the signed envelope and is checked by every recipient. The wraps
  are independent of each other, and none of the AEADs is key-committing, so
  without this a malicious sender could give different recipients different
  content under one signature.
- `header_aad` for the wraps and the body is `H(header)` (a hash, so the
  sender's cost stays linear in the number of recipients). The header names
  the sender, so stripping the signature and signing the same ciphertext as
  someone else changes the header and the envelope no longer opens (G5).
- `H` is SHA3-256 with a domain prefix (the hash `crypt_guard_core` already
  uses). The signature covers `H(header ‖ wraps ‖ commit ‖ body)` under the
  context `"crypt_guard/e2ee/v1/envelope"` with the application domain; the
  exact signed bytes are in the specification. The signature is outside the
  ciphertext, so a relay that knows the sender's device list can reject
  garbage; the price is that the relay sees who sent to whom (2.4).
- Opening: strict parse and caps; find the own entry and check that it names
  the own user, device and KEM key; resolve the sender device in the trust
  store; verify the signature; open the own wrap; check the commitment;
  decrypt. Outcomes are typed where the library can tell: `SenderUnknown`,
  `SenderRevoked { reason, at_revision }`, `NotARecipient`,
  `StaleRecipientList` (the header shows the sender used an older list of
  the opener's own user than the opener knows, for example one that still
  contains a revoked device), `ForkEvidence`, and one opaque
  `AuthenticationFailed` for everything cryptographic.
- A sender revoked as `superseded` stays acceptable for envelopes the
  recipient already accepted (verdicts are recorded at first acceptance); a
  new envelope from a revoked device is reported as `SenderRevoked` and the
  application decides. Without trusted time the library cannot tell "signed
  before the revocation" from "forged after it", and does not pretend to.
- Large payloads: the envelope payload is a descriptor (stream key, nonce
  prefix, chunk size, total length, hash of the complete stream ciphertext),
  the chunks are sealed with the cascade in stream mode with the envelope
  hash as AAD, and the opener verifies the stream hash before it releases
  the last chunk. A recipient who knows the stream key therefore cannot
  replace the stream and keep the sender's signature. Readers that release
  chunks before the end accept that a truncated or replaced stream is only
  detected at the end; the documentation says so.

### 6.2 Spaces, rosters, key epochs, rekey after revocation

For data that many devices read repeatedly (a shared space, an archive, a
synced store) a wrap per object is too expensive. Such data belongs to a
**space** with a signed roster and numbered epoch keys.

- **Roster** `CGRS`: `space_id`, `revision`, the member users, the users
  allowed to write and to manage, the hash of the previous roster; signed by
  a manager's device. Chained and fork-checked like device lists. The first
  roster defines the space (its hash is the `space_id`).
- **Epoch record**: `space_id`, epoch number `n`, the hash of the previous
  epoch record, the roster revision and hash, the device-list revision and
  hash used for every member user, the explicit member device set, and the
  32-byte epoch key. It travels as the payload of a `CGE1` envelope to
  exactly that device set. A device accepts it only if: the sender is a
  device of a user the roster allows to manage; `n` is the predecessor's
  number plus one and the previous hash matches; the envelope's recipient
  set equals the member device set in the record; the member set contains no
  device the acceptor knows to be revoked and matches the lists it knows (or
  newer ones it then fetches). An outsider, a revoked device, or a member
  that adds an extra device therefore cannot install an epoch.
- Two managers creating epoch `n` at the same time: both records are valid;
  the one with the smaller record hash is the current write epoch, the other
  stays readable. Epoch numbers cannot jump.
- **Rekey**: when a list or roster revision removes a device or user, a
  manager creates epoch `n+1` for the remaining devices. A writer never
  writes under an epoch whose member set contains a device it knows to be
  revoked; it waits for or creates the next epoch.
- **Objects are signed by their writer.** An epoch key is shared by all
  member devices, including one that is revoked later, so the key alone
  proves nothing about who wrote an object. Every object record carries the
  writing device's signature and is checked against the roster. Old objects
  under an old epoch stay readable; a *new* object that claims an old epoch
  is accepted only if a signed manifest from before the rekey lists it. The
  library provides that manifest; a store that does not keep it must treat
  old-epoch objects that appear after a rekey as unverified.
- Re-wrapping old object keys under the new epoch is offered as hygiene. It
  does not take back what the revoked device already copied, and a relay
  that kept the old records can still serve them (2.4).
- No group ratchet, no tree-based key agreement. A rekey costs one wrap per
  remaining device.

## 7. Key hierarchy for stored data

In `crypt_guard_e2ee::storage`, built only from existing primitives
(`prf32`, `pq_cascade`):

```
root key (32 bytes: an epoch key, or a local key from a keystore)
 └─ KEK   = prf32(root, "crypt_guard/storage/v1/kek", lp32(app_domain) ‖ lp32(purpose))
     └─ DEK  random 32 bytes per object version, wrapped under the KEK
         └─ object ciphertext (single AEAD or chunked stream)
```

- Wrapped DEK record `CGWK`: version, scheme, store or space id, epoch,
  object identifier, object version; the DEK is sealed with
  `pq_cascade::seal_random` (a fresh random 192-bit nonce per wrap, so two
  devices that write the same object version never reuse a nonce) with all
  header fields as AAD, so a wrapped key cannot be moved to another store,
  object, version or epoch.
- Rotation re-wraps DEKs under a new KEK without touching object ciphertext.
- Rollback: a single generation counter binds no content. The module
  provides a manifest record (generation, previous manifest hash, and per
  object: identifier, version, hash of the `CGWK` record, hash of the
  ciphertext), authenticated under the KEK and, in a space, signed by the
  writer. A reader that keeps the latest manifest hash detects an older
  object or an older store. Without a kept manifest hash there is no
  rollback protection, and the documentation says so.
- Operating-system keystores, hardware keys and the `CGKS` container stay in
  the planned `crypt_guard_keystore` / `crypt_guard_kms` crates
  (`docs/plans/crypt-guard-kms-contract.md`). The root key here is a plain
  32-byte value so that a `Kek::derive` output from that keystore can be
  passed in directly; this module is the portable layer that works the same
  on a phone and a server and does not replace the keystore.

## 8. Conventions for the new crates

- Layout and lints follow DEC-101 (`crates/<short>`, package
  `crypt_guard_<short>`); DEC-102 extends it to these crates and records the
  aws-lc-rs exception.
- `#![forbid(unsafe_code)]`, no `unwrap`/`expect`/panics in library code,
  tests return `Result`, `#![warn(missing_docs)]`, one hand-written
  `#[non_exhaustive]` error enum per crate with a private source (no foreign
  error type in the public API), secrets in `Zeroizing`, no `Clone` on secret
  types, `Debug` that never prints key material.
- Parsers: length caps before allocation, strict decode, a fuzz target each.
- Every wire format has fixed vectors generated by an independent script and
  a checksum manifest.
- Dependencies: rustls, aws-lc-rs and tokio-rustls with ordinary minimum
  version requirements (`rustls >= 0.23.47`), not exact pins: a library that
  pins its TLS stack exactly blocks security updates and conflicts with the
  embedding program; drift is caught by the lockfile and the vectors. `ring`
  and OpenSSL stay banned; `cargo deny` must pass.
- A `rust-version` is declared for the new crates.
- Same version number as the workspace, but not published (see the top);
  nothing is tagged, released or merged by this work.

### 8.1 One suite: configurable, extensible, explained

The new crates follow the way CryptGuard already works and is documented.
This is a requirement on the same level as the wire formats:

- **Configurable.** Every value a deployment may need to choose is a named,
  validated setting with a safe default: suites, labels and domains, limits,
  deadlines, freshness policy, list ages, epoch policy. A preset gives a
  working configuration in one call; every preset can be opened and changed
  field by field. Invalid combinations are refused when the configuration is
  built, with an error that says what to change.
- **Extensible by the user.** Wherever a deployment may bring its own part,
  there is a small trait with a ready-made implementation next to it and a
  documented contract: signing (in process or in a key service), peer and
  membership checks, trust and revocation stores, key storage, roster and
  epoch storage, carriers, proof layouts. A user can implement the trait
  without reading the crate's internals; the documentation of each trait
  says what an implementation must guarantee and what goes wrong if it does
  not.
- **Provided, not left as an exercise.** For each task the README names
  ("pin a peer", "add a device", "revoke a device", "seal for a group",
  "rotate after a revocation", "encrypt stored data") there is a function or
  type that does it completely, and a compiled example.
- **Explained in the README, in the existing style.** The top-level README
  keeps its structure ("Which API do I need?", installation and features,
  quick start, recipes, error handling) and gains entries for the new
  crates in each of those places; each crate has its own README with: what
  it is for in plain words, a quick start, one recipe per task, every
  setting with its meaning and default, how to extend it, what it does not
  protect against, and the sentence that no external review has taken
  place. README code is compiled as doc tests, as it is today.
- **Errors help.** Error messages say what failed locally and what to check,
  without revealing secrets and without telling a remote peer the reason.
- **Nothing existing changes.** The existing recipes, features and defaults
  stay as they are; the new parts are additions.

## 9. Order of work

1. Finish PR #25 (build fixes, documentation corrections, missing vectors
   and fuzz targets for its parsers).
2. `crypt_guard_tls` on `feat/crypt-guard-tls` (stacked on #25).
3. `crypt_guard_identity` on `feat/crypt-guard-identity` (stacked on 2).
4. `crypt_guard_e2ee` on `feat/crypt-guard-e2ee` (stacked on 3).

Each step: review of the design section, implementation, inspection and
debugging by a second party, fixes; then format, clippy and the full test
lanes over the workspace before the push.

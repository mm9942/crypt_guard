# crypt_guard_tls

A post-quantum transport for two programs that already know each other's
public key.

**Status: unreviewed. No external security audit has taken place.** The
crate is not published on crates.io, it is not a feature of `crypt_guard`,
and its wire format is not yet covered by the workspace's stability
promise. What is written below is what the code is built and tested to do,
not what an auditor confirmed.

## What you get

You hand the crate an open connection (a TCP socket, a Unix socket, a Tor
stream, anything that can read and write bytes). It gives you back a
`Channel` — or an error. A `Channel` exists only when all of this is true:

1. The bytes travel in **TLS 1.3** with the hybrid key exchange
   **`X25519MLKEM768`** (classical X25519 combined with post-quantum
   ML-KEM-768). No other key exchange is offered or accepted. The cipher is
   AES-256-GCM or ChaCha20-Poly1305. No session resumption, no tickets, no
   0-RTT. The agreed ALPN protocol name must match. Every one of these
   points is checked again after the handshake; a mismatch closes the
   connection.
2. The other side proved, with an **ML-DSA-65** signature (a post-quantum
   signature scheme, FIPS 204), that it holds the private key you pinned
   for its name.
3. That signature covers a value derived from **this** TLS session (the TLS
   exporter). A man in the middle who runs one TLS session with each side
   ends up with two different values, so a signature from one side does not
   verify on the other. The tests include such an attacker.
4. The other side saw the same proof from you.

TLS here uses a throwaway key that nobody trusts; trust comes only from the
pinned ML-DSA-65 keys. There is no certificate authority.

## Quick start

```rust,no_run
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};
use crypt_guard_tls::{Endpoint, Freshness, PeerId, PinnedPeers, Profile, SeedSigner};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Both sides must use the same profile.
    let profile = Profile::for_application("example.org/my-app", Freshness::DEFAULT)?;

    // Your own key: 32 secret bytes, created once and stored safely.
    let seed = SeedSigner::generate_seed()?;
    let my_key = SeedSigner::from_seed(&seed)?;
    // Give `my_key.public_key()` to the other side over a channel you trust.

    // The other side's public key, received the same way.
    let server_public_key: Vec<u8> = todo!("1952 bytes from the other side");
    let pins = PinnedPeers::new();
    pins.pin(PeerId::new("server")?, &server_public_key)?;

    let me = Endpoint::new(profile, PeerId::new("client")?, Arc::new(my_key), Arc::new(pins))?;

    let socket = TcpStream::connect("192.0.2.1:4000")?;
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    socket.set_write_timeout(Some(Duration::from_secs(10)))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut channel = me.connect(socket, &PeerId::new("server")?, Some(deadline))?;

    // `channel` is an ordinary `Read + Write` stream from here on.
    use std::io::Write;
    channel.write_all(b"hello")?;
    // Always close: a channel that is just dropped looks like a cut
    // connection to the other side.
    channel.close()?;
    Ok(())
}
```

A complete client and server in one file:
`cargo run -p crypt_guard_tls --example echo`
([`examples/echo.rs`](examples/echo.rs)).

The server side is the same with `endpoint.accept(socket, deadline)`.

## What you must pin

- **The other side's ML-DSA-65 public key** (1952 bytes), under the name
  you will use for it. Get it over a channel an attacker cannot change: a
  QR code, a pairing code, a fingerprint both people compare. The library
  never trusts a key just because it was the first one it saw.
- **The profile.** Both sides must use identical values. A program that
  uses `Profile::for_application("name", ...)` on both sides gets this for
  free.

`PinnedPeers` refuses a key of the wrong length, an all-zero key, a second
pin for a name that is already pinned, and the same key under two names.

## Parameters

### `Profile::for_application(app_id, freshness)`

`app_id` is 1 to 128 printable ASCII characters without spaces, for example
`example.org/chat`. Everything else is derived, and the derivation is fixed:

| Value | Derived as |
|---|---|
| ALPN | `cgtls/1/` + app_id |
| Exporter label | `EXPORTER-crypt_guard-tls-v1/` + app_id |
| Exporter context | empty |
| Transcript domain | `crypt_guard/tls/v1/` + app_id + one zero byte |
| Role labels | `server-signs`, `client-signs` |
| Proof version | `1` |

### `Profile::builder()`

For programs that must match existing fixed values. Nothing wire-relevant
has a default; `build()` fails if a value is missing or invalid:

| Setter | Rule |
|---|---|
| `alpn` | 1 to 255 bytes |
| `exporter_label` | 1 to 249 bytes (rustls would silently cut a longer one) |
| `exporter_context` | optional, default empty |
| `transcript_domain` | ends with exactly one zero byte, no other zero byte, must not start with `crypt_guard` (reserved) |
| `server_role_label`, `client_role_label` | non-empty and different |
| `protocol_version` | any `u16` |
| `freshness` | see below |
| `max_peer_id_len` | default 256 |
| `max_signature_len` | default 8192, at least 3309 |
| `max_frame_len` | default 16384, must fit the largest proof message |
| `replay_capacity`, `replay_per_client`, `replay_overflow` | default 65536 entries, one sixteenth of that per client, refuse when full |

A profile from `for_application` always has the default size caps; a
program that needs other caps sets every value with the builder. The replay
cache settings are local and can be changed on any profile with
`Profile::with_replay_cache`.

The per-client share of the replay cache is an addition of this crate: the
`harw-node-transport` crate named below has one shared capacity only. It is
local server policy and does not change a byte on the wire.

With the constants of the public `harw-node-transport` crate (ALPN
`http/1.1`, exporter label `EXPORTER-harw-node-transport-v1`, transcript
domain `harw-node-transport/handshake/v1\0`, role labels as above, version
1) the proof messages and signed bytes are byte-identical to that crate's.
This is checked against hand-assembled bytes in the tests and against the
fixed vectors in `tests/vectors/` (see "Limits"); a test against that
crate's running code is not part of this repository.

### Freshness

- `Freshness::ClockSkew(d)` (`Freshness::DEFAULT` is 30 seconds): each side
  rejects the other if their clocks differ by more than `d`. The server
  remembers accepted handshakes for `2 × d + 1 s` to refuse replays.
- `Freshness::NoClock { replay_window }`: timestamps are sent and signed
  but not compared. Use this on devices without a reliable clock (for
  example over Tor on a phone that was off for months). Replays are still
  refused within `replay_window`, and a replayed handshake cannot produce a
  channel anyway because both sides contribute a fresh random nonce and the
  signatures cover the TLS session.

Durations must be at least one millisecond; the clock skew is at most 24
hours and the replay window at most 30 days. Other values are refused when
the profile is built, because they would silently switch a check off (zero)
or keep used nonces for ever, which with the default "refuse when full"
locks a client out once its share of the replay cache is used up.

### Deadlines

`connect` and `accept` take an `Option<Instant>`. The deadline is checked
before every read and write. It **cannot interrupt a call that is already
blocked**: for that, also set timeouts on the socket itself
(`TcpStream::set_read_timeout` and `set_write_timeout`), as the example
does. The socket must be in blocking mode: a non-blocking socket reports
`WouldBlock`, which on Unix is also what an expired socket timeout looks
like, so it ends in `Error::TimedOut`.

The async functions (`connect_async`, `accept_async`, feature `tokio`) take
a required `Duration` and do interrupt. If a handshake fails for another
reason after TLS is up, the closing message is sent with its own bound of
one second before the error is returned.

**Panics:** the async functions need a tokio runtime with the time driver
(`enable_time()` or `enable_all()`; `#[tokio::main]` has it). On a runtime
without it they panic inside tokio.

With the async functions, `PeerVerifier::verify` and `is_known` run on the
runtime thread. `PinnedPeers` only computes; a verifier of your own must not
block there.

### Closing

Call `close()` when you are done. Dropping a channel sends nothing, and the
other side then sees `UnexpectedEof` on its next read instead of a clean end
(`Ok(0)`). `UnexpectedEof` on a read always means "the stream was cut and
data may be missing", never "finished".

### Server protections

- `Endpoint::with_admission(hook)`: called with the name the client claims,
  after the cheap checks and **before** the server signs. Return `false` to
  refuse (rate limiting, block lists).
- `Endpoint::with_max_pending_accepts(n)`: at most `n` handshakes in
  progress at once.

## Using your own key store

If the private key lives somewhere else (a hardware token, the operating
system's key store, a key service), implement one method:

```rust
use crypt_guard_tls::{ProofSigner, SignError, Transcript};

struct MyKeyStore;

impl ProofSigner for MyKeyStore {
    fn sign(&self, transcript: &Transcript) -> Result<Vec<u8>, SignError> {
        // Sign `transcript.as_bytes()` with ML-DSA-65 (FIPS 204, empty
        // context) and return the 3309-byte signature.
        let _bytes = transcript.as_bytes();
        Err(SignError::new("not implemented in this example"))
    }
}
```

A `Transcript` can only be created by this crate, so a signer cannot be
tricked through this interface into signing bytes an attacker chose. For a
closure, use `SignerFn::new(|transcript| ...)`. For a signer that must be
awaited, implement `AsyncProofSigner` (feature `tokio`) and register it
with `Endpoint::with_async_signer`.

To decide yourself which peers to accept (a database, a signed device
list), implement `PeerVerifier` instead of using `PinnedPeers`.

## Limits

Read these before relying on the crate.

- **No external audit** has taken place.
- **The client names itself before the server is authenticated.** The first
  proof message carries the client's name, the server name it expects and
  the client's clock, inside TLS but before the server proved anything. An
  active attacker who terminates TLS learns them. Someone probing a server
  can confirm the server's name, test whether a client name is known, and
  obtain a server signature over the name they claimed. Use opaque names
  where this matters. The message order is fixed for compatibility.
- **The server signs for unauthenticated peers.** Anyone who names a known
  client makes the server perform one signature. Deadlines, the cap on
  pending handshakes and the admission hook bound this; they do not remove
  it.
- **Signature security rests on ML-DSA-65 alone.** There is no classical
  signature alongside it. Only the key exchange is hybrid.
- **First contact needs an authentic channel.** Keys are pinned explicitly.
  There is no certificate authority and no trust on first use.
- **No anonymity, no deniability, no metadata protection.** Signatures are
  transferable proof. An observer sees sizes and timing; the carrier (for
  example Tor) hides network addresses, this crate does not.
- **No protection on a compromised endpoint** (malware, root access,
  extracted keys).
- **No availability guarantee.** Anyone on the path can drop traffic.
- **Side channels** depend on rustls and aws-lc-rs; nothing here adds or
  verifies constant-time behaviour beyond them.
- **The replay cache lives in memory**, per `Endpoint`. It is empty after a
  restart and is not shared between processes. Replay protection of the
  resulting channel does not depend on it (see Freshness).
- **Removing a pin does not close existing channels.**
- **The "relay fails" property is an argument backed by a test, not a
  formal proof.**
- **Fixed test vectors** for the message encodings are loaded from
  `tests/vectors/proof_vectors.json` (schema in
  `tests/vectors/README.md`); the test fails if the file or its checksum
  manifest is missing. They show that the encoding is stable for the
  listed inputs, not that another implementation interoperates.
- **ML-DSA-65 compatibility** is checked in the tests against a second,
  independent implementation (key derivation from the seed, and signatures
  in both directions), not against a running deployment.
- **Memory wiping is best effort.** The TLS exporter value and the signed
  transcripts are wiped when this crate drops them; copies made by a signer,
  a verifier or the TLS library are outside its reach.

## Building

This is the only crate of the workspace with a C dependency: aws-lc-rs
builds AWS-LC, so you need a **C compiler** (and on some targets CMake or
NASM; see the aws-lc-rs documentation). The rest of CryptGuard stays pure
Rust and never pulls this crate in. Reasons:
`docs/decisions/DEC-102-tls-crate-and-aws-lc-exception.md`.

- Feature `tokio` (off by default) adds the async functions. Without it the
  crate does not depend on tokio.
- The crate is built and tested with the current stable Rust toolchain on
  Linux x86-64. The declared minimum Rust version (1.87) has not been
  verified with that exact toolchain.
- **Android: not built and not tested here.** aws-lc-rs supports Android
  through the NDK toolchain, so it is expected to work, but nobody has
  tried it with this crate yet.
- Windows and macOS: not built and not tested here either.

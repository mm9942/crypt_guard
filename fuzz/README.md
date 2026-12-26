# Fuzz targets

Coverage-guided fuzzing of the parsers and open paths that accept untrusted
input (see the table for what each target covers). The targets are compiled
in CI; no fuzzing campaign with a recorded duration or corpus is part of this
repository, so they show absence of panics only as far as you run them.
Requires a nightly toolchain and `cargo install cargo-fuzz`.

```sh
cargo +nightly fuzz list
cargo +nightly fuzz run hpke_envelope -- -max_total_time=600
cargo +nightly fuzz run pq_hpke_keys
cargo +nightly fuzz run rfc9180_keys
cargo +nightly fuzz run kms_codec
cargo +nightly fuzz run kms_decrypt
cargo +nightly fuzz run tls_proof_client_hello
cargo +nightly fuzz run tls_proof_server_hello
cargo +nightly fuzz run tls_proof_client_finish
cargo +nightly fuzz run tls_proof_server_accept
cargo +nightly fuzz run sharing_shares
cargo +nightly fuzz run pq_stream_decrypt
cargo +nightly fuzz run pq_cascade_open
cargo +nightly fuzz run pq_multi_open
```

| Target | Exercises |
|---|---|
| `hpke_envelope` | `HpkeEnvelope::from_bytes`, `to_bytes`/`try_to_bytes` round trip, suite id mapping, `open_zeroizing` on random envelopes |
| `pq_hpke_keys` | `RecipientPublicKey`, `Encapsulation`, `RecipientPrivateKey::from_seed_bytes` and `derive_recipient_key_pair` for all six KEMs |
| `rfc9180_keys` | `PublicKey`, `PrivateKey` and `EncapsulatedKey::from_bytes` for all five DHKEMs |
| `kms_codec` | `FrameReader` and `decode_request` for all 14 routes |
| `kms_decrypt` | `InMemoryProvider` decrypt/unwrap with arbitrary `CGKC` frames |
| `tls_proof_client_hello` | `crypt_guard_tls` `ClientHello::decode` and canonical re-encoding |
| `tls_proof_server_hello` | `crypt_guard_tls` `ServerHello::decode` and canonical re-encoding |
| `tls_proof_client_finish` | `crypt_guard_tls` `ClientFinish::decode` and canonical re-encoding |
| `tls_proof_server_accept` | `crypt_guard_tls` `ServerAccept::decode` |
| `sharing_shares` | `Share::from_bytes`/`to_bytes` round trip, share commitments, `combine` on arbitrary share sets |
| `pq_stream_decrypt` | `StreamDecryptor` on arbitrary chunks (poisoning), seal/open round trip, bit flips, truncation and reordering |
| `pq_cascade_open` | `open_random`, `Cascade::open`/`open_once` and their in-place variants for all four schemes, `open_envelope` on arbitrary `CGH3` envelopes |
| `pq_multi_open` | `open_multi` and `open_multi_cascade` with arbitrary and patched wraps, bodies and recipient-set hashes |

The targets compile on stable (`cargo check --manifest-path fuzz/Cargo.toml`),
which CI uses to keep them from rotting; running them needs nightly.

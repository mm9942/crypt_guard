---
id: DEC-102
title: crypt_guard_tls: layout and lint contract of DEC-101, and the aws-lc-rs (C toolchain) exception
status: proposed
date: 2026-12-26
tags: [decision, workspace, lints, tls, rustls, aws-lc-rs, supply-chain]
related:
  - ./DEC-101-new-crates-layout-and-lints.md
  - ../plans/tls-identity-e2ee-plan.md
---

# DEC-102: `crypt_guard_tls`: DEC-101 contract and the aws-lc-rs exception

## Context

- `docs/plans/tls-identity-e2ee-plan.md` (sections 2, 3, 4, 8) specifies a
  transport crate: TLS 1.3 with the hybrid key exchange `X25519MLKEM768`,
  followed by a mutual ML-DSA-65 proof bound to the TLS exporter.
- Until now every crate of the workspace was pure Rust, and `deny.toml`
  banned `openssl` and `ring` with the reason "pure-Rust cryptography only".
  The README describes CryptGuard as a pure-Rust library.
- rustls does not implement cryptography itself; it needs a provider. The
  provider with `X25519MLKEM768` that rustls ships and tests is aws-lc-rs,
  which builds AWS-LC (C and assembly) through `aws-lc-sys`.
- DEC-101 defines layout, lint contract and error pattern for new crates.

## Decision

1. **DEC-101 applies to `crates/tls`** (`crypt_guard_tls`): own crate under
   `crates/`, `#![forbid(unsafe_code)]`, no `unwrap`/`expect`/`panic`/
   `todo`/`unreachable`/indexing/`print*`/`dbg!` outside tests (crate-level
   lint attributes, as the workspace has no `[workspace.lints]` yet), one
   hand-written `#[non_exhaustive]` error enum whose `Debug` delegates to
   `Display`, tests that return `Result`, English documentation.
2. **`crypt_guard_tls` may depend on rustls with the aws-lc-rs provider and
   on aws-lc-rs directly.** This is the only crate of the workspace with a
   C dependency. It needs a C compiler at build time (and CMake or NASM on
   some targets, see the aws-lc-rs build documentation).
3. **The exception is contained:**
   - the crate is not a feature of the `crypt_guard` facade and no other
     workspace crate depends on it; `scripts/check_dep_gates.sh` fails if
     `rustls`, `rustls-webpki`, `rustls-pki-types`, `aws-lc-rs`,
     `aws-lc-sys` or `tokio-rustls` appear in any facade build;
   - it does not depend on `crypt_guard_core` (no second ML-DSA
     implementation is linked into the transport, and the core stays free
     of the TLS stack). Its **tests** use the pure-Rust `ml-dsa` crate as a
     development dependency, as the independent implementation that the
     aws-lc-rs key derivation and signatures are compared with; that crate
     is not part of the library build;
   - `ring` and `openssl` stay banned in `deny.toml`, and the dependency
     gate checks that neither is in any build graph. (`ring` appears in
     `Cargo.lock` because it is an optional dependency of rustls; Cargo
     locks optional dependencies even when no feature enables them.)
   - rustls is built without its `tls12` feature by the library; the
     dependency gate checks that. The crate's own tests enable `tls12` on
     purpose to have a real TLS 1.2-only peer. That peer has no certificate
     and no key (the handshake ends on the version first), so no key file
     is kept in the repository.
   - the dependency gate fails closed (a cargo error is never read as "no
     forbidden dependency"); `scripts/test_check_dep_gates.sh` checks that.
4. **No rustls, aws-lc-rs or tokio-rustls type appears in the public API**
   of `crypt_guard_tls`. Their errors are carried as text. A major version
   bump of rustls is therefore not a breaking change of this crate.
5. **Version requirements are ordinary minimums, not exact pins**
   (`rustls >= 0.23.47`, `aws-lc-rs >= 1.18`, `tokio-rustls >= 0.26.4`): a
   library that pins its TLS stack exactly blocks security updates in the
   embedding program.
6. **The crate is `publish = false` and excluded from `cargo release`**
   until the maintainer decides otherwise. Its wire format is not covered
   by the 3.x stability promise.
7. **The TLS configuration is built only inside the crate, from an
   explicitly constructed provider.** The crate never installs or reads the
   process-wide default provider of rustls.

## Why

- Writing a TLS 1.3 stack or a hybrid key exchange for this crate would
  replace reviewed code with unreviewed code. rustls and AWS-LC have had
  external reviews; this crate has had none.
- The pure-Rust property matters most where it was promised: for the
  cryptographic core and the facade that existing users build. Keeping the
  TLS stack out of those build graphs, and checking that mechanically,
  preserves the promise for them.
- Using aws-lc-rs for the ML-DSA-65 proof as well (instead of
  `crypt_guard_core`) keeps the transport on one cryptographic library and
  keeps the two crates independent.

## Consequences

- The workspace as a whole is no longer pure Rust: `cargo build
  --workspace`, `cargo test --workspace` and `cargo clippy --workspace`
  need a C compiler. Building only `crypt_guard`, `crypt_guard_core`,
  `crypt_guard_service` or `crypt_guard_hyper` does not.
- The README states the exception. `deny.toml` keeps both bans with a
  reworded reason.
- CI has three more lanes (`tls`, `tls-no-tokio`, `tls-example`) and the
  workspace-wide clippy job now compiles AWS-LC.
- Targets without a working AWS-LC build (some embedded and WebAssembly
  targets) cannot build `crypt_guard_tls`. Android is expected to work
  with the NDK toolchain but has not been built or tested here.
- One deliberate difference from the transport whose wire format the crate
  matches: the server's replay cache has a per-client quota (default one
  sixteenth of the capacity) in addition to the shared capacity, so one
  known client cannot fill the cache for everyone. It is local policy and
  changes no byte on the wire.
- The fixed vectors of the proof encodings are mandatory in the test
  build: a missing vector file or checksum manifest fails the `tls` lanes.
- Not yet verified: the declared `rust-version` (1.87) with that exact
  toolchain, and `cargo deny check` with the new dependencies.

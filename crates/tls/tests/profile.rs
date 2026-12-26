//! Profile validation (plan section 3.4).

#[macro_use]
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{pins, TestResult, CLIENT_SEED};
use crypt_guard_tls::{
    Endpoint, Error, Freshness, PeerId, Profile, ProfileBuilder, ReplayOverflow, SeedSigner,
};

fn base() -> ProfileBuilder {
    Profile::builder()
        .alpn(b"example/1")
        .exporter_label(b"EXPORTER-example-v1")
        .transcript_domain(b"example/handshake/v1\0")
        .server_role_label(b"server-signs")
        .client_role_label(b"client-signs")
        .protocol_version(1)
        .freshness(Freshness::DEFAULT)
}

fn rejected(builder: ProfileBuilder) -> bool {
    matches!(builder.build(), Err(Error::InvalidProfile(_)))
}

#[test]
fn a_complete_explicit_profile_builds_with_the_documented_defaults() -> TestResult {
    let profile = base().build()?;
    ensure!(profile.alpn() == b"example/1", "alpn");
    ensure!(profile.exporter_label() == b"EXPORTER-example-v1", "label");
    ensure!(profile.exporter_context().is_empty(), "context default");
    ensure!(
        profile.transcript_domain() == b"example/handshake/v1\0",
        "domain"
    );
    ensure!(profile.protocol_version() == 1, "version");
    ensure!(
        profile.freshness() == Freshness::ClockSkew(Duration::from_secs(30)),
        "freshness"
    );
    let limits = profile.limits();
    ensure!(limits.max_frame_len() == 16 * 1024, "frame cap");
    ensure!(limits.max_peer_id_len() == 256, "id cap");
    ensure!(limits.max_signature_len() == 8 * 1024, "signature cap");
    ensure!(profile.replay_capacity() == 65_536, "replay capacity");
    ensure!(profile.replay_per_client() == 4_096, "replay quota");
    ensure!(
        profile.replay_overflow() == ReplayOverflow::FailClosed,
        "overflow"
    );
    Ok(())
}

#[test]
fn every_required_value_must_be_set() -> TestResult {
    let all = |skip: usize| {
        let mut builder = Profile::builder();
        if skip != 0 {
            builder = builder.alpn(b"example/1");
        }
        if skip != 1 {
            builder = builder.exporter_label(b"EXPORTER-example-v1");
        }
        if skip != 2 {
            builder = builder.transcript_domain(b"example/handshake/v1\0");
        }
        if skip != 3 {
            builder = builder.server_role_label(b"server-signs");
        }
        if skip != 4 {
            builder = builder.client_role_label(b"client-signs");
        }
        if skip != 5 {
            builder = builder.protocol_version(1);
        }
        if skip != 6 {
            builder = builder.freshness(Freshness::DEFAULT);
        }
        builder
    };
    for skip in 0..7 {
        ensure!(rejected(all(skip)), "value {skip} was not required");
    }
    ensure!(!rejected(all(7)), "complete profile refused");
    Ok(())
}

#[test]
fn alpn_and_exporter_rules() -> TestResult {
    ensure!(rejected(base().alpn(b"")), "empty alpn");
    ensure!(rejected(base().alpn(&[b'a'; 256])), "256-byte alpn");
    ensure!(
        !rejected(base().alpn(&[b'a'; 255])),
        "255-byte alpn refused"
    );
    ensure!(!rejected(base().alpn(b"h")), "1-byte alpn refused");

    ensure!(rejected(base().exporter_label(b"")), "empty exporter label");
    // rustls would silently truncate a longer label.
    ensure!(
        rejected(base().exporter_label(&[b'E'; 250])),
        "250-byte label"
    );
    ensure!(
        !rejected(base().exporter_label(&[b'E'; 249])),
        "249-byte label refused"
    );
    // The EXPORTER prefix is recommended, not required.
    ensure!(
        !rejected(base().exporter_label(b"my-label")),
        "label without prefix"
    );
    ensure!(
        !rejected(base().exporter_context(b"")),
        "empty context refused"
    );
    ensure!(
        !rejected(base().exporter_context(b"context")),
        "context refused"
    );
    Ok(())
}

#[test]
fn transcript_domain_rules() -> TestResult {
    ensure!(rejected(base().transcript_domain(b"")), "empty domain");
    ensure!(
        rejected(base().transcript_domain(b"example/v1")),
        "no final zero byte"
    );
    ensure!(
        rejected(base().transcript_domain(b"exa\0mple/v1\0")),
        "inner zero byte"
    );
    ensure!(
        rejected(base().transcript_domain(b"example/v1\0\0")),
        "two final zero bytes"
    );
    // Reserved for the library's own derivation.
    ensure!(
        rejected(base().transcript_domain(b"crypt_guard/tls/v1/x\0")),
        "reserved"
    );
    ensure!(
        rejected(base().transcript_domain(b"crypt_guard\0")),
        "reserved prefix only"
    );
    ensure!(
        rejected(base().transcript_domain(b"crypt_guard_other\0")),
        "reserved prefix"
    );
    ensure!(
        !rejected(base().transcript_domain(b"my_crypt_guard\0")),
        "not a prefix"
    );
    // The constant of the public project this crate is compatible with.
    ensure!(
        !rejected(base().transcript_domain(b"harw-node-transport/handshake/v1\0")),
        "compatible domain refused"
    );
    Ok(())
}

#[test]
fn role_label_rules() -> TestResult {
    ensure!(
        rejected(base().server_role_label(b"")),
        "empty server label"
    );
    ensure!(
        rejected(base().client_role_label(b"")),
        "empty client label"
    );
    ensure!(
        rejected(base().server_role_label(b"same").client_role_label(b"same")),
        "equal labels"
    );
    ensure!(
        !rejected(base().server_role_label(b"s").client_role_label(b"c")),
        "short distinct labels refused"
    );
    Ok(())
}

#[test]
fn limit_rules() -> TestResult {
    ensure!(rejected(base().max_peer_id_len(0)), "id cap 0");
    ensure!(
        rejected(base().max_peer_id_len(65_536)),
        "id cap above 65535"
    );
    ensure!(
        rejected(base().max_signature_len(3_308)),
        "signature cap below 3309"
    );
    ensure!(
        !rejected(base().max_signature_len(3_309)),
        "signature cap 3309 refused"
    );
    // Largest ServerHello = 49 + id cap + signature cap.
    ensure!(
        rejected(base().max_frame_len(49 + 256 + 8_192 - 1)),
        "frame cap below the largest ServerHello"
    );
    ensure!(
        !rejected(base().max_frame_len(49 + 256 + 8_192)),
        "exact frame cap refused"
    );
    // With large identifiers the ClientHello (two of them) is the largest.
    ensure!(
        rejected(
            base()
                .max_peer_id_len(65_535)
                .max_signature_len(3_309)
                .max_frame_len(47 + 2 * 65_535 - 1)
        ),
        "frame cap below the largest ClientHello"
    );
    ensure!(
        !rejected(
            base()
                .max_peer_id_len(65_535)
                .max_signature_len(3_309)
                .max_frame_len(47 + 2 * 65_535)
        ),
        "largest allowed identifier cap refused"
    );
    ensure!(
        rejected(base().max_frame_len(16 * 1024 * 1024 + 1)),
        "frame cap above 16 MiB"
    );
    ensure!(rejected(base().replay_capacity(0)), "replay capacity 0");
    ensure!(rejected(base().replay_per_client(0)), "replay quota 0");
    ensure!(
        rejected(base().replay_capacity(10).replay_per_client(11)),
        "quota above capacity"
    );
    let small = base().replay_capacity(10).build()?;
    ensure!(
        small.replay_per_client() == 1,
        "derived quota is at least 1"
    );
    ensure!(
        matches!(
            small
                .clone()
                .with_replay_cache(0, 1, ReplayOverflow::FailClosed),
            Err(Error::InvalidProfile(_))
        ),
        "with_replay_cache capacity 0"
    );
    ensure!(
        matches!(
            small.with_replay_cache(4, 5, ReplayOverflow::EvictOldest),
            Err(Error::InvalidProfile(_))
        ),
        "with_replay_cache quota above capacity"
    );
    Ok(())
}

#[test]
fn derived_profile_is_fixed_and_documented() -> TestResult {
    let profile = Profile::for_application("example.org/chat", Freshness::DEFAULT)?;
    ensure!(profile.alpn() == b"cgtls/1/example.org/chat", "alpn");
    ensure!(
        profile.exporter_label() == b"EXPORTER-crypt_guard-tls-v1/example.org/chat",
        "exporter label"
    );
    ensure!(profile.exporter_context().is_empty(), "exporter context");
    ensure!(
        profile.transcript_domain() == b"crypt_guard/tls/v1/example.org/chat\0",
        "transcript domain"
    );
    ensure!(
        profile.server_role_label() == b"server-signs",
        "server role"
    );
    ensure!(
        profile.client_role_label() == b"client-signs",
        "client role"
    );
    ensure!(profile.protocol_version() == 1, "version");
    // Deterministic, and different applications are separated in every label.
    ensure!(
        profile == Profile::for_application("example.org/chat", Freshness::DEFAULT)?,
        "derivation is not deterministic"
    );
    let other = Profile::for_application("example.org/chat2", Freshness::DEFAULT)?;
    ensure!(
        other.alpn() != profile.alpn()
            && other.exporter_label() != profile.exporter_label()
            && other.transcript_domain() != profile.transcript_domain(),
        "applications share a label"
    );
    // The longest application id still gives valid labels.
    let longest = "a".repeat(128);
    Profile::for_application(&longest, Freshness::DEFAULT)?;
    for bad in [
        "",
        " ",
        "with space",
        "tab\t",
        "nul\0",
        "umlaut-ä",
        &"a".repeat(129),
    ] {
        ensure!(
            matches!(
                Profile::for_application(bad, Freshness::DEFAULT),
                Err(Error::InvalidProfile(_))
            ),
            "application id accepted: {bad:?}"
        );
    }
    Ok(())
}

#[test]
fn local_identifier_is_checked_when_the_endpoint_is_configured() -> TestResult {
    let (client_pins, _) = pins()?;
    let profile = base().build()?;
    let long = PeerId::new(&"x".repeat(257))?;
    let result = Endpoint::new(
        profile,
        long.clone(),
        Arc::new(SeedSigner::from_seed(&CLIENT_SEED)?),
        client_pins.clone(),
    );
    ensure!(
        matches!(result, Err(Error::InvalidPeerId(_))),
        "an endpoint was configured with an identifier above the cap"
    );
    // With a larger cap (and a frame cap that fits) the same identifier is fine.
    let roomy = base().max_peer_id_len(300).build()?;
    Endpoint::new(
        roomy,
        long,
        Arc::new(SeedSigner::from_seed(&CLIENT_SEED)?),
        client_pins,
    )?;
    ensure!(PeerId::new(&"x".repeat(65_535)).is_ok(), "65535-byte id");
    ensure!(PeerId::new(&"x".repeat(65_536)).is_err(), "65536-byte id");
    Ok(())
}

/// Freshness values that would switch a check off without saying so, or
/// keep used nonces for ever, are refused when the profile is built.
#[test]
fn freshness_rules() -> TestResult {
    let day = Duration::from_secs(24 * 60 * 60);
    let accepted = [
        Freshness::DEFAULT,
        Freshness::ClockSkew(Duration::from_millis(1)),
        Freshness::ClockSkew(day),
        Freshness::NoClock {
            replay_window: Duration::from_millis(1),
        },
        Freshness::NoClock {
            replay_window: day * 30,
        },
    ];
    for freshness in accepted {
        ensure!(
            base().freshness(freshness).build().is_ok(),
            "{freshness:?} was refused by the builder"
        );
        ensure!(
            Profile::for_application("example.org/freshness", freshness).is_ok(),
            "{freshness:?} was refused by for_application"
        );
    }
    let refused = [
        // Every peer would be stale.
        Freshness::ClockSkew(Duration::ZERO),
        // Below the resolution of the timestamps: the same as zero.
        Freshness::ClockSkew(Duration::from_micros(999)),
        Freshness::ClockSkew(day + Duration::from_millis(1)),
        // Entries would never expire.
        Freshness::ClockSkew(Duration::MAX),
        // The replay cache would remember nothing.
        Freshness::NoClock {
            replay_window: Duration::ZERO,
        },
        Freshness::NoClock {
            replay_window: Duration::from_micros(999),
        },
        Freshness::NoClock {
            replay_window: day * 30 + Duration::from_millis(1),
        },
        Freshness::NoClock {
            replay_window: Duration::MAX,
        },
    ];
    for freshness in refused {
        ensure!(
            rejected(base().freshness(freshness)),
            "{freshness:?} was accepted by the builder"
        );
        ensure!(
            matches!(
                Profile::for_application("example.org/freshness", freshness),
                Err(Error::InvalidProfile(_))
            ),
            "{freshness:?} was accepted by for_application"
        );
    }
    Ok(())
}

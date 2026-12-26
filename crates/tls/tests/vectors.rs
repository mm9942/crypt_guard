//! Fixed vectors for the message encodings and the signed transcript bytes.
//!
//! The vectors are produced by an independent script (not by this crate)
//! and live in `tests/vectors/proof_vectors.json`, next to the checksum
//! manifest `SHA256SUMS`; the schema is in `tests/vectors/README.md`.
//!
//! **A missing vector file or manifest is a failure.** The one way to skip
//! is to say so: with the environment variable
//! `CG_TLS_ALLOW_MISSING_VECTORS` set (any value) a missing *vector file*
//! is reported as `SKIPPED` and passes. A file that exists is always
//! checked, including its checksum. `CG_TLS_VECTORS_DIR` names another
//! directory to load both files from.

#[macro_use]
mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{AcceptAll, TestError, TestResult};
use crypt_guard_tls::proof::{ClientProof, ServerProof};
use crypt_guard_tls::{Freshness, PeerId, Profile, ReplayCache};
use serde_json::Value;

fn hex(text: &str) -> Result<Vec<u8>, TestError> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return Err(format!("not a hex string: {text:?}").into());
    }
    (0..text.len())
        .step_by(2)
        .map(|at| {
            text.get(at..at + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(|| TestError(format!("not a hex string: {text:?}")))
        })
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn text<'a>(case: &'a Value, field: &str) -> Result<&'a str, TestError> {
    case.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| TestError(format!("field {field:?} missing or not a string")))
}

fn bytes(case: &Value, field: &str) -> Result<Vec<u8>, TestError> {
    hex(text(case, field)?)
}

fn array32(case: &Value, field: &str) -> Result<[u8; 32], TestError> {
    <[u8; 32]>::try_from(bytes(case, field)?)
        .map_err(|_| TestError(format!("field {field:?} must be 32 bytes")))
}

/// A `u64` given as a JSON number or as a decimal string.
fn number(case: &Value, field: &str) -> Result<u64, TestError> {
    let value = case
        .get(field)
        .ok_or_else(|| TestError(format!("field {field:?} missing")))?;
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        .ok_or_else(|| TestError(format!("field {field:?} is not an unsigned integer")))
}

/// The protocol version: a JSON number, or four hex digits (big-endian).
fn version(case: &Value) -> Result<u16, TestError> {
    let value = case
        .get("protocol_version")
        .ok_or("field \"protocol_version\" missing")?;
    if let Some(number) = value.as_u64() {
        return u16::try_from(number).map_err(|_| "protocol_version out of range".into());
    }
    match hex(value
        .as_str()
        .ok_or("protocol_version has the wrong type")?)?
    .as_slice()
    {
        [high, low] => Ok(u16::from_be_bytes([*high, *low])),
        _ => Err("protocol_version as hex must be two bytes".into()),
    }
}

fn expect(case: &Value, field: &str, actual: &[u8]) -> TestResult {
    let expected = bytes(case, field)?;
    if expected != actual {
        return Err(TestError(format!(
            "{field} differs\n  expected {}\n  actual   {}",
            to_hex(&expected),
            to_hex(actual)
        )));
    }
    Ok(())
}

fn check_case(case: &Value) -> TestResult {
    // Only the transcript-relevant values come from the vector; ALPN and the
    // exporter label have no influence on the bytes checked here.
    let profile = Profile::builder()
        .alpn(b"vectors")
        .exporter_label(b"EXPORTER-vectors")
        .transcript_domain(&bytes(case, "transcript_domain")?)
        .server_role_label(&bytes(case, "server_role_label")?)
        .client_role_label(&bytes(case, "client_role_label")?)
        .protocol_version(version(case)?)
        .freshness(Freshness::NoClock {
            replay_window: Duration::from_secs(60),
        })
        .build()?;
    let client = PeerId::new(text(case, "client_id")?)?;
    let server = PeerId::new(text(case, "server_id")?)?;
    let binding = array32(case, "binding")?;
    let client_time = number(case, "client_time_ms")?;
    let server_time = number(case, "server_time_ms")?;
    // Either one placeholder for both signature fields (`signature`), or
    // one per side (`server_signature`, `client_signature`).
    let (server_signature, client_signature) = if case.get("signature").is_some() {
        let both = bytes(case, "signature")?;
        (both.clone(), both)
    } else {
        (
            bytes(case, "server_signature")?,
            bytes(case, "client_signature")?,
        )
    };
    let verifier = AcceptAll::default();
    let replay = ReplayCache::for_profile(&profile);

    let (client_proof, client_hello) = ClientProof::start(
        &profile,
        &client,
        &server,
        binding,
        array32(case, "client_nonce")?,
        client_time,
    )?;
    expect(case, "client_hello", &client_hello)?;
    if case.get("client_hello_frame").is_some() {
        // The frame is the payload behind its `u32` big-endian length. (The
        // crate's own frame writer is checked against this field by the
        // in-crate test `tests::fixes::frame_writer_matches_the_vectors`.)
        let len = u32::try_from(client_hello.len()).map_err(|_| "client_hello too long")?;
        let framed = [len.to_be_bytes().as_slice(), client_hello.as_slice()].concat();
        expect(case, "client_hello_frame", &framed)?;
    }

    let request = ServerProof::on_client_hello(
        &profile,
        &server,
        binding,
        &client_hello,
        array32(case, "server_nonce")?,
        server_time,
        &verifier,
        &replay,
        None,
    )?;
    expect(
        case,
        "server_signing_bytes",
        request.transcript().as_bytes(),
    )?;
    let (awaiting_finish, server_hello) = request.finish(server_signature)?;
    expect(case, "server_hello", &server_hello)?;

    let request = client_proof.on_server_hello(&server_hello, &verifier, client_time)?;
    // What the client verified is what the server signed.
    expect(
        case,
        "server_signing_bytes",
        &verifier.last().ok_or("verifier not called")?,
    )?;
    expect(
        case,
        "client_signing_bytes",
        request.transcript().as_bytes(),
    )?;
    let (awaiting_accept, client_finish) = request.finish(client_signature)?;
    expect(case, "client_finish", &client_finish)?;

    let (peer, server_accept) =
        awaiting_finish.on_client_finish(&client_finish, &verifier, &replay, server_time)?;
    expect(
        case,
        "client_signing_bytes",
        &verifier.last().ok_or("verifier not called")?,
    )?;
    expect(case, "server_accept", &server_accept)?;
    ensure!(peer == client, "authenticated client differs");
    ensure!(
        awaiting_accept.on_server_accept(&server_accept)? == server,
        "authenticated server differs"
    );
    Ok(())
}

const VECTOR_FILE: &str = "proof_vectors.json";
const MANIFEST_FILE: &str = "SHA256SUMS";
const ALLOW_MISSING: &str = "CG_TLS_ALLOW_MISSING_VECTORS";
const VECTORS_DIR: &str = "CG_TLS_VECTORS_DIR";

fn vectors_dir() -> PathBuf {
    match std::env::var_os(VECTORS_DIR) {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors"),
    }
}

/// Checks `raw` against the SHA-256 the manifest in `dir` lists for the
/// vector file (`sha256sum` format: hex digest, blanks, optional `*`, name).
fn check_manifest(dir: &Path, raw: &[u8]) -> TestResult {
    let path = dir.join(MANIFEST_FILE);
    let manifest = std::fs::read_to_string(&path).map_err(|error| {
        TestError(format!(
            "cannot read the checksum manifest {}: {error}",
            path.display()
        ))
    })?;
    let listed = manifest
        .lines()
        .filter_map(|line| line.split_once(char::is_whitespace))
        .find(|(_, name)| name.trim().trim_start_matches('*') == VECTOR_FILE)
        .map(|(digest, _)| digest.to_ascii_lowercase())
        .ok_or_else(|| TestError(format!("{} has no entry for {VECTOR_FILE}", path.display())))?;
    let actual = to_hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, raw).as_ref());
    ensure!(
        listed == actual,
        "{VECTOR_FILE} does not match {}: listed {listed}, actual {actual}",
        path.display()
    );
    Ok(())
}

/// Loads and checks every case of the vector file in `dir`. Returns the
/// number of cases, or `None` if the file is missing and that was allowed.
fn run_vectors(dir: &Path, allow_missing: bool) -> Result<Option<usize>, TestError> {
    let path = dir.join(VECTOR_FILE);
    let raw = match std::fs::read(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && allow_missing => {
            eprintln!(
                "SKIPPED: {} does not exist and {ALLOW_MISSING} is set",
                path.display()
            );
            return Ok(None);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(TestError(format!(
                "{} does not exist. The fixed vectors are required; \
                 set {ALLOW_MISSING}=1 only to skip them on purpose",
                path.display()
            )));
        }
        Err(error) => {
            return Err(TestError(format!(
                "cannot read {}: {error}",
                path.display()
            )));
        }
    };
    check_manifest(dir, &raw)?;
    let document: Value = serde_json::from_slice(&raw)
        .map_err(|error| TestError(format!("{} is not JSON: {error}", path.display())))?;
    let cases = document
        .get("cases")
        .and_then(Value::as_array)
        .ok_or("the vector file has no \"cases\" array")?;
    ensure!(!cases.is_empty(), "the vector file contains no case");
    for (index, case) in cases.iter().enumerate() {
        let name = case
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unnamed");
        check_case(case).map_err(|error| TestError(format!("case {index} ({name}): {error:?}")))?;
    }
    Ok(Some(cases.len()))
}

#[test]
fn fixed_vectors_match() -> TestResult {
    let allow_missing = std::env::var_os(ALLOW_MISSING).is_some();
    if let Some(count) = run_vectors(&vectors_dir(), allow_missing)? {
        eprintln!("checked {count} vector case(s)");
    }
    Ok(())
}

/// One self-made case (not an independent vector) in the file layout.
fn self_made_document() -> String {
    let case = serde_json::json!({
        "name": "loader self-test",
        "transcript_domain": to_hex(b"example/handshake/v1\0"),
        "server_role_label": to_hex(b"S"),
        "client_role_label": to_hex(b"C"),
        "protocol_version": 1,
        "client_id": "c",
        "server_id": "s",
        "client_nonce": "01".repeat(32),
        "server_nonce": "02".repeat(32),
        "client_time_ms": 3,
        "server_time_ms": 4,
        "binding": "05".repeat(32),
        "server_signature": "aabb",
        "client_signature": "cc",
        "client_hello": format!("010001000163000173{}0000000000000003", "01".repeat(32)),
        "client_hello_frame": format!("00000031010001000163000173{}0000000000000003", "01".repeat(32)),
        "server_hello": format!("020001000173{}000000000000000400000002aabb", "02".repeat(32)),
        "client_finish": "0300000001cc",
        "server_accept": "04",
        "server_signing_bytes": format!(
            "{}00000001530001000000016300000001{}{}{}0000000000000003000000000000000400000020{}",
            to_hex(b"example/handshake/v1\0"), "73", "01".repeat(32), "02".repeat(32), "05".repeat(32)
        ),
        "client_signing_bytes": format!(
            "{}00000001430001000000016300000001{}{}{}0000000000000003000000000000000400000020{}",
            to_hex(b"example/handshake/v1\0"), "73", "01".repeat(32), "02".repeat(32), "05".repeat(32)
        ),
    });
    serde_json::json!({ "cases": [case] }).to_string()
}

/// The loader fails where it must: a missing vector file (unless skipping
/// was asked for), a missing manifest and a wrong checksum are failures,
/// never silent passes.
#[test]
fn missing_or_altered_vectors_are_a_failure() -> TestResult {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cg-tls-vector-loader-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;

    // No vector file.
    let missing = run_vectors(&dir, false);
    ensure!(
        matches!(&missing, Err(error) if error.0.contains("does not exist")),
        "a missing vector file must fail by default, got {missing:?}"
    );
    ensure!(
        run_vectors(&dir, true)?.is_none(),
        "an allowed missing file must be reported as skipped"
    );

    // A vector file without a manifest: a failure even when skipping a
    // missing file is allowed.
    let document = self_made_document();
    std::fs::write(dir.join(VECTOR_FILE), &document)?;
    for allow_missing in [false, true] {
        let no_manifest = run_vectors(&dir, allow_missing);
        ensure!(
            matches!(&no_manifest, Err(error) if error.0.contains("checksum manifest")),
            "a missing manifest must fail, got {no_manifest:?}"
        );
    }

    // A manifest with another digest.
    std::fs::write(
        dir.join(MANIFEST_FILE),
        format!("{}  {VECTOR_FILE}\n", "00".repeat(32)),
    )?;
    let wrong_digest = run_vectors(&dir, false);
    ensure!(
        matches!(&wrong_digest, Err(error) if error.0.contains("does not match")),
        "a wrong checksum must fail, got {wrong_digest:?}"
    );

    // The right digest (with a second, unrelated entry before it): one case.
    let digest =
        to_hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, document.as_bytes()).as_ref());
    std::fs::write(
        dir.join(MANIFEST_FILE),
        format!("{}  other-file\n{digest}  {VECTOR_FILE}\n", "11".repeat(32)),
    )?;
    ensure!(
        run_vectors(&dir, false)? == Some(1),
        "the self-made file was not checked"
    );

    // One changed byte in an expected value: the case fails.
    let altered = document.replace("0300000001cc", "0300000001cd");
    ensure!(
        altered != document,
        "the self-made case has no client_finish"
    );
    std::fs::write(dir.join(VECTOR_FILE), &altered)?;
    let digest =
        to_hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, altered.as_bytes()).as_ref());
    std::fs::write(
        dir.join(MANIFEST_FILE),
        format!("{digest}  {VECTOR_FILE}\n"),
    )?;
    let wrong_case = run_vectors(&dir, false);
    ensure!(
        matches!(&wrong_case, Err(error) if error.0.contains("client_finish differs")),
        "an altered expected value must fail, got {wrong_case:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn the_harness_detects_a_wrong_vector() -> TestResult {
    // A self-made case (not an independent vector): proves that the harness
    // accepts a correct case and fails on a single changed byte.
    let good = serde_json::json!({
        "name": "harness self-test",
        "transcript_domain": to_hex(b"example/handshake/v1\0"),
        "server_role_label": to_hex(b"S"),
        "client_role_label": to_hex(b"C"),
        "protocol_version": 1,
        "client_id": "c",
        "server_id": "s",
        "client_nonce": "01".repeat(32),
        "server_nonce": "02".repeat(32),
        "client_time_ms": 3,
        "server_time_ms": "4",
        "binding": "05".repeat(32),
        "signature": "aabb",
        "client_hello": format!("01000100016300017 3{}0000000000000003", "01".repeat(32)).replace(' ', ""),
        "server_hello": format!("0200010001 73{}0000000000000004 00000002 aabb", "02".repeat(32)).replace(' ', ""),
        "client_finish": "0300000002aabb",
        "server_accept": "04",
        "server_signing_bytes": format!(
            "{}00000001 53 0001 00000001 63 00000001 73 {}{} 0000000000000003 0000000000000004 00000020 {}",
            to_hex(b"example/handshake/v1\0"), "01".repeat(32), "02".repeat(32), "05".repeat(32)
        ).replace(' ', ""),
        "client_signing_bytes": format!(
            "{}00000001 43 0001 00000001 63 00000001 73 {}{} 0000000000000003 0000000000000004 00000020 {}",
            to_hex(b"example/handshake/v1\0"), "01".repeat(32), "02".repeat(32), "05".repeat(32)
        ).replace(' ', ""),
    });
    check_case(&good)?;
    for field in [
        "client_hello",
        "server_hello",
        "client_finish",
        "server_accept",
        "server_signing_bytes",
        "client_signing_bytes",
    ] {
        let mut bad = good.clone();
        let original = text(&good, field)?;
        let flipped = if original.ends_with('0') { "1" } else { "0" };
        let changed = format!(
            "{}{flipped}",
            original.get(..original.len() - 1).ok_or("empty field")?
        );
        *bad.get_mut(field).ok_or("field")? = Value::String(changed);
        ensure!(check_case(&bad).is_err(), "a wrong {field} was accepted");
    }
    // The hex version form is accepted too.
    let mut hex_version = good.clone();
    *hex_version.get_mut("protocol_version").ok_or("field")? = Value::String("0001".into());
    check_case(&hex_version)?;
    Ok(())
}

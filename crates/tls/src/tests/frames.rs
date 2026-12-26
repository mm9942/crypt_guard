//! Framing rules of plan section 3.3.

use std::io::Cursor;

use super::support::{ensure, TestResult};
use crate::channel::{read_frame, write_frame};
use crate::Error;

const CAP: usize = 16 * 1024;

#[test]
fn a_reader_consumes_exactly_one_frame() -> TestResult {
    let mut wire = Vec::new();
    write_frame(&mut wire, &[42u8; 8193], CAP)?;
    write_frame(&mut wire, b"next", CAP)?;
    wire.extend_from_slice(b"application bytes");
    let mut cursor = Cursor::new(wire);
    ensure!(
        read_frame(&mut cursor, CAP)? == vec![42u8; 8193],
        "first frame"
    );
    ensure!(read_frame(&mut cursor, CAP)? == b"next", "second frame");
    let position = usize::try_from(cursor.position()).map_err(|_| "position")?;
    let rest = cursor.get_ref().get(position..).ok_or("rest")?;
    ensure!(
        rest == b"application bytes",
        "bytes after the frame were consumed"
    );
    Ok(())
}

#[test]
fn oversized_frames_are_refused_on_write_and_before_allocation_on_read() -> TestResult {
    let mut wire = Vec::new();
    ensure!(
        matches!(
            write_frame(&mut wire, &vec![0u8; CAP + 1], CAP),
            Err(Error::FrameTooLarge(n)) if n == CAP + 1
        ),
        "oversized write accepted"
    );
    ensure!(wire.is_empty(), "bytes were written for a refused frame");
    // Only the prefix is present: a reader that allocated or read the
    // payload first would fail differently.
    let mut prefix_only = Cursor::new(vec![0xFF, 0xFF, 0xFF, 0xFF]);
    ensure!(
        matches!(
            read_frame(&mut prefix_only, CAP),
            Err(Error::FrameTooLarge(_))
        ),
        "oversized read accepted"
    );
    let mut just_over = Cursor::new(vec![0x00, 0x00, 0x40, 0x01]);
    ensure!(
        matches!(
            read_frame(&mut just_over, CAP),
            Err(Error::FrameTooLarge(16385))
        ),
        "cap + 1 accepted"
    );
    // Exactly the cap is fine.
    let mut wire = Vec::new();
    write_frame(&mut wire, &vec![7u8; CAP], CAP)?;
    ensure!(
        read_frame(&mut Cursor::new(wire), CAP)?.len() == CAP,
        "frame at the cap refused"
    );
    Ok(())
}

#[test]
fn clean_eof_is_rejection_and_eof_inside_a_frame_is_truncation() -> TestResult {
    let mut empty = Cursor::new(Vec::new());
    ensure!(
        matches!(read_frame(&mut empty, CAP), Err(Error::RejectedByPeer)),
        "clean eof before the prefix"
    );
    for raw in [&[0u8, 0][..], &[0, 0, 0, 2, 1][..]] {
        let mut cursor = Cursor::new(raw.to_vec());
        ensure!(
            matches!(
                read_frame(&mut cursor, CAP),
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof
            ),
            "truncation not reported for {raw:?}"
        );
    }
    Ok(())
}

#[test]
fn an_empty_frame_is_a_frame() -> TestResult {
    let mut wire = Vec::new();
    write_frame(&mut wire, &[], CAP)?;
    ensure!(wire == [0, 0, 0, 0], "empty frame encoding");
    ensure!(
        read_frame(&mut Cursor::new(wire), CAP)?.is_empty(),
        "empty frame"
    );
    Ok(())
}

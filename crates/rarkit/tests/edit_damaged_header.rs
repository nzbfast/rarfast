//! Spec G 4.1: editing reads an existing archive under every bound of
//! spec F, and "an edit never mends a header on the way through".
//!
//! An archive opened with `ReadOptions::read_damaged` reports a header
//! that failed its own checksum and reads on past it. An edit of it used
//! to re-emit that header's image under a FRESH checksum: after
//! `edit::lock` on an archive with one flipped bit in a member's name the
//! output opened with no damaged header, tested clean, and stored
//! `girst.bin` where the archive had `first.bin` (sweep of 9 Nov 2026,
//! item E2). Detectable damage became undetectable.
//!
//! The rule pinned here: an edit of an archive with any damaged header is
//! refused, `HeaderChecksum`, naming the header's offset (and the member,
//! for a member's header), before a byte of output. Both families, every
//! edit entry point, a member header and the main header. Control: the
//! same archive undamaged is edited as before.
//!
//! Width and memory: stored archives of a few kilobytes, default policy,
//! the calling thread.

use std::sync::Arc;

use rarkit::{
    edit, Archive, ErrorKind, HostOs, MemberSpec, Payload, RangeSource, Rar4Version, ReadOptions,
    WriteFormat, WriteMethod, WriteOptions, Writer,
};

const FORMATS: [WriteFormat; 2] = [WriteFormat::Rar5, WriteFormat::Rar4(Rar4Version::V40)];

fn archive(format: WriteFormat) -> Vec<u8> {
    let mut writer = Writer::new(WriteOptions {
        format,
        method: WriteMethod::Stored,
        filters: rarkit::FilterPolicy::Off,
        host_os: HostOs::Unix,
        ..WriteOptions::default()
    })
    .unwrap();
    let data: Vec<u8> = (0..3_000).map(|i| (i * 13 % 251) as u8).collect();
    for (name, len) in [(&b"first.bin"[..], 3_000usize), (b"second.bin", 2_000)] {
        let data = &data[..len];
        writer
            .add(MemberSpec {
                name,
                payload: Payload::Bytes(data),
                mtime: None,
                attributes: 0o100644,
                host_os: HostOs::Unix,
                is_directory: false,
            })
            .unwrap();
    }
    let mut out = Vec::new();
    writer.finish_into(&mut out).unwrap();
    out
}

fn open(bytes: &[u8]) -> Archive {
    Archive::open(
        Arc::new(bytes.to_vec()) as Arc<dyn RangeSource>,
        &ReadOptions::default().with_read_damaged(true),
    )
    .unwrap()
}

/// Every edit entry point, on `src`.
fn edits(src: &Archive) -> Vec<(&'static str, rarkit::Result<()>)> {
    let mut out = Vec::new();
    let mut sink = Vec::new();
    out.push(("lock", edit::lock(src, &mut sink)));
    out.push((
        "set_comment",
        edit::set_comment(src, Some(b"note"), &mut sink),
    ));
    out.push((
        "remove",
        edit::remove(src, &[b"second.bin"], &mut sink).map(|_| ()),
    ));
    out.push((
        "rename",
        edit::rename(src, b"second.bin", b"third.bin", &mut sink).map(|_| ()),
    ));
    out.push((
        "set_recovery",
        edit::set_recovery(src, Some(3), &mut sink).map(|_| ()),
    ));
    out
}

#[test]
fn an_edit_refuses_an_archive_with_a_header_that_failed_its_check() {
    for format in FORMATS {
        let good = archive(format);
        // Control: undamaged, every edit goes through.
        for (what, result) in edits(&open(&good)) {
            result.unwrap_or_else(|e| panic!("{format:?} {what}: {e}"));
        }

        let name = good
            .windows(9)
            .position(|w| w == b"first.bin")
            .expect("the first member's name");
        let mut bytes = good.clone();
        bytes[name] ^= 0x01;
        let src = open(&bytes);
        let damaged = src.damaged_headers().to_vec();
        assert_eq!(damaged.len(), 1, "{format:?}: the read reports the header");
        for (what, result) in edits(&src) {
            let error = match result {
                Ok(()) => panic!("{format:?} {what}: re-sealed a damaged member header"),
                Err(error) => error,
            };
            assert!(
                matches!(error.kind(), ErrorKind::HeaderChecksum),
                "{format:?} {what}: {error:?}"
            );
            assert_eq!(
                error.offset(),
                Some(damaged[0].range.start),
                "{format:?} {what}"
            );
            assert_eq!(error.member(), Some(&b"girst.bin"[..]), "{format:?} {what}");
        }
    }
}

#[test]
fn an_edit_refuses_an_archive_whose_main_header_failed_its_check() {
    for format in FORMATS {
        let good = archive(format);
        let mut bytes = good.clone();
        // The main header's checksum: its first byte, right behind the
        // signature (7 bytes in the RAR 4 family, 8 in RAR 5).
        let at = if format == WriteFormat::Rar5 { 8 } else { 7 };
        bytes[at] ^= 0x01;
        let src = open(&bytes);
        if src.damaged_headers().is_empty() {
            // A reader that does not read on past a damaged main header
            // has nothing to edit: the open itself is the refusal.
            continue;
        }
        for (what, result) in edits(&src) {
            let error = result.expect_err(what);
            assert!(
                matches!(error.kind(), ErrorKind::HeaderChecksum),
                "{format:?} {what}: {error:?}"
            );
        }
    }
}

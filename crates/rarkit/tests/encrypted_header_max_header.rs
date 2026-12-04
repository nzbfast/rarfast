//! Spec F 4.1, its first row, and 3.2.11: a RAR 5 header is held to the
//! `MemoryPolicy` header limit, `max_header`, and "the block walk of 3.2.2
//! then runs on DECRYPTED bytes ... and everything else in this section
//! applies unchanged". So an ENCRYPTED header is refused exactly where the
//! same header in the clear is, `LimitExceeded { resource: HeaderSize }`,
//! and not at a bound of its own. The RAR 4 family's headers are held to
//! the same limit, clear and encrypted.

use std::sync::Arc;

use rarkit::{
    Archive, ErrorKind, MemberSpec, Password, Payload, RangeSource, ReadOptions, Resource,
    WriteFormat, WriteMethod, WriteOptions, Writer,
};

const PASSWORD: &str = "held to the caller's figure";

/// One RAR 5 archive with one stored member whose name makes its header
/// a little over 300 bytes, its headers encrypted or not.
fn archive(encrypt_headers: bool) -> Vec<u8> {
    archive_as(WriteFormat::Rar5, encrypt_headers)
}

fn archive_as(format: WriteFormat, encrypt_headers: bool) -> Vec<u8> {
    let name = format!("{}.txt", "n".repeat(300));
    let mut writer = Writer::new(WriteOptions {
        format,
        method: WriteMethod::Stored,
        password: encrypt_headers.then(|| Password::new(PASSWORD)),
        encrypt_headers,
        entropy: rarkit::Entropy::Seeded([9u8; 32]),
        host_os: rarkit::HostOs::Unix,
        filters: match format {
            WriteFormat::Rar5 => WriteOptions::default().filters,
            WriteFormat::Rar4(_) => rarkit::FilterPolicy::Off,
        },
        ..WriteOptions::default()
    })
    .expect("options");
    writer
        .add(MemberSpec {
            name: name.as_bytes(),
            payload: Payload::Bytes(b"content"),
            mtime: None,
            attributes: 0o644,
            host_os: rarkit::HostOs::Unix,
            is_directory: false,
        })
        .expect("add");
    let mut out = Vec::new();
    writer.finish_into(&mut out).expect("finish");
    out
}

fn open(bytes: Vec<u8>, max_header: u64) -> rarkit::Result<Archive> {
    let mut opts = ReadOptions::default().with_password(Some(Password::new(PASSWORD)));
    opts.memory.max_header = max_header;
    Archive::open(Arc::new(bytes) as Arc<dyn RangeSource>, &opts)
}

fn header_size_refusal(result: rarkit::Result<Archive>) -> Option<(u64, u64)> {
    match result {
        Ok(_) => None,
        Err(err) => match err.kind() {
            ErrorKind::LimitExceeded {
                resource: Resource::HeaderSize,
                needed,
                limit,
            } => Some((*needed, *limit)),
            other => panic!("refused, but not for its header size: {other:?}"),
        },
    }
}

#[test]
fn an_encrypted_header_is_held_to_max_header_as_a_clear_one_is() {
    // Both open under the default limit.
    assert_eq!(open(archive(false), 1 << 20).unwrap().members().count(), 1);
    assert_eq!(open(archive(true), 1 << 20).unwrap().members().count(), 1);
    // Under 256 bytes the clear file header is refused by size ...
    let clear = header_size_refusal(open(archive(false), 256))
        .expect("the clear 300 byte header is over a 256 byte limit");
    assert_eq!(clear.1, 256);
    // ... and so is the same header encrypted. Its member is encrypted
    // too, so its header also carries the encryption record and is the
    // longer of the two; the limit named is the caller's.
    let sealed = header_size_refusal(open(archive(true), 256)).unwrap_or_else(|| {
        panic!("an encrypted 300 byte header opened under a 256 byte max_header")
    });
    assert_eq!(sealed.1, 256, "the caller's limit, not a bound of its own");
    assert!(sealed.0 >= clear.0, "{sealed:?} against {clear:?}");
}

#[test]
fn a_rar4_header_is_held_to_max_header_clear_and_encrypted() {
    let rar4 = WriteFormat::Rar4(rarkit::Rar4Version::V29);
    assert_eq!(
        open(archive_as(rar4, false), 1 << 20)
            .unwrap()
            .members()
            .count(),
        1
    );
    assert_eq!(
        open(archive_as(rar4, true), 1 << 20)
            .unwrap()
            .members()
            .count(),
        1
    );
    let clear = header_size_refusal(open(archive_as(rar4, false), 256))
        .expect("the clear RAR 4 300 byte header is over a 256 byte limit");
    assert_eq!(clear.1, 256);
    let sealed = header_size_refusal(open(archive_as(rar4, true), 256))
        .expect("the encrypted RAR 4 300 byte header is over a 256 byte limit");
    assert_eq!(sealed.1, 256);
}

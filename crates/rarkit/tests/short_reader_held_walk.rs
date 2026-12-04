//! A packed member whose reader ends before its declared size is
//! `Truncated` (spec G 3.7.2: "a reader that ends before its declared
//! size ... [is an error]"), on the HELD walk as on the streamed one, and
//! never a panic.
//!
//! On the held walk a short RAR 4
//! compressed member left windows staged in the encoder, and putting the
//! slack back then hit the debug assertion "a slack set with nothing
//! staged". The streamed walk already dropped what was staged first.
//!
//! The assertion is a debug one, so this test means most in a debug
//! build, which is what `cargo test` builds. `finish_into` a `Vec`
//! cannot patch, so every member here takes the held walk.

use std::io::Read;

use rarkit::{ErrorKind, MemberSpec, Payload, WriteFormat, WriteMethod, WriteOptions, Writer};

/// Serves `bytes` and then reads as ended, whatever size was declared.
struct Short<'a>(&'a [u8]);

impl Read for Short<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = buffer.len().min(self.0.len());
        buffer[..count].copy_from_slice(&self.0[..count]);
        self.0 = &self.0[count..];
        Ok(count)
    }
}

fn write_short(
    format: WriteFormat,
    dictionary: u64,
    solid: bool,
    declared: usize,
    served: usize,
    depth_one: bool,
) -> rarkit::Result<Vec<u8>> {
    let data = rarkit_testdata::chatter(9, declared);
    let small = rarkit_testdata::chatter(10, 30_000);
    let write = || {
        let mut writer = Writer::new(WriteOptions {
            format,
            method: WriteMethod::Compressed {
                level: 3,
                dictionary: Some(dictionary),
            },
            solid,
            filters: rarkit::FilterPolicy::Off,
            ..WriteOptions::default()
        })?;
        writer.add(MemberSpec {
            name: b"first.txt",
            payload: Payload::Bytes(&small),
            mtime: None,
            attributes: 0o644,
            host_os: rarkit::HostOs::Unix,
            is_directory: false,
        })?;
        let mut reader = Short(&data[..served]);
        writer.add(MemberSpec {
            name: b"short.txt",
            payload: Payload::Reader {
                reader: &mut reader,
                size: declared as u64,
                crc32: None,
            },
            mtime: None,
            attributes: 0o644,
            host_os: rarkit::HostOs::Unix,
            is_directory: false,
        })?;
        let mut out = Vec::new();
        writer.finish_into(&mut out)?;
        Ok(out)
    };
    if depth_one {
        rarkit::internals::writers::with_batch_depth(1, write)
    } else {
        write()
    }
}

#[test]
fn a_short_packed_reader_is_truncated_on_every_walk() {
    let mut wrong = Vec::new();
    for format in [
        WriteFormat::Rar4(rarkit::Rar4Version::V29),
        WriteFormat::Rar5,
    ] {
        // 2 MiB is the least dictionary at which a non-solid member's
        // walk widens the slack and must put it back.
        for dictionary in [128u64 << 10, 2 << 20, 4 << 20] {
            for solid in [false, true] {
                for depth_one in [false, true] {
                    // Short in its first window, in a later window, and
                    // one byte short of the end.
                    let declared = 3 * dictionary as usize + 1_000;
                    for served in [50_000, dictionary as usize + 500, declared - 1] {
                        let what = format!(
                            "{format:?} md {dictionary} solid {solid} depth one {depth_one} served {served}"
                        );
                        let outcome =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                write_short(format, dictionary, solid, declared, served, depth_one)
                            }));
                        match outcome {
                            Err(panic) => wrong.push(format!(
                                "{what}: panicked: {}",
                                panic
                                    .downcast_ref::<String>()
                                    .cloned()
                                    .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                                    .unwrap_or_default()
                            )),
                            Ok(Ok(_)) => wrong.push(format!("{what}: the write succeeded")),
                            Ok(Err(error)) if !matches!(error.kind(), ErrorKind::Truncated) => {
                                wrong.push(format!("{what}: ended in \"{error}\""))
                            }
                            Ok(Err(_)) => {}
                        }
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

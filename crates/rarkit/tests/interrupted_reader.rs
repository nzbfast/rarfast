//! A payload reader's `ErrorKind::Interrupted` is retried, never the end
//! of the write (spec G 3.7.2 reads a payload through `std::io::Read`,
//! whose contract makes `Interrupted` a read to try again).
//!
//! The write used to end as `Caller` on the first `Interrupted` a pull
//! loop met. Every shape here pulls through a different loop: stored and
//! packed, small and sampled, held and windowed, solid, encrypted, RAR 4,
//! a member at a time and batched, checksum given and not.

use std::io::Read;
use std::sync::Arc;

use rarkit::{
    extract, Disposition, MemberInfo, MemberOutcome, MemberSpec, Password, Payload, RangeSource,
    ReadOptions, Sink, WriteFormat, WriteMethod, WriteOptions, Writer,
};

/// Serves `bytes` a little at a time, and answers every other read with
/// `Interrupted` and no bytes.
struct Interrupting<'a> {
    bytes: &'a [u8],
    calls: usize,
    interrupted: usize,
}

impl Read for Interrupting<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.calls += 1;
        if self.calls % 2 == 1 {
            self.interrupted += 1;
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        let count = buffer.len().min(self.bytes.len()).min(100_003);
        buffer[..count].copy_from_slice(&self.bytes[..count]);
        self.bytes = &self.bytes[count..];
        Ok(count)
    }
}

#[derive(Default)]
struct Collect(Vec<(Vec<u8>, Vec<u8>)>);

impl Sink for Collect {
    type Out = Vec<u8>;

    fn open(&mut self, member: &MemberInfo<'_>) -> rarkit::Result<Disposition<Vec<u8>>> {
        self.0.push((member.name.to_vec(), Vec::new()));
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(
        &mut self,
        _member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> rarkit::Result<()> {
        assert_eq!(outcome.checksum_ok, Some(true), "checksum");
        if let (Some(bytes), Some(last)) = (out, self.0.last_mut()) {
            last.1.extend(bytes);
        }
        Ok(())
    }
}

struct NoProgress;

impl rarkit::Progress for NoProgress {}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A shape's name and its options.
type Named = (&'static str, fn() -> WriteOptions);

struct Shape {
    what: &'static str,
    options: fn() -> WriteOptions,
    crc_given: bool,
    batch_depth_one: bool,
}

fn compressed(level: u8, dictionary: u64) -> WriteMethod {
    WriteMethod::Compressed {
        level,
        dictionary: Some(dictionary),
    }
}

fn shapes() -> Vec<Shape> {
    let mut out = Vec::new();
    let table: [Named; 8] = [
        ("rar5 stored", || WriteOptions {
            method: WriteMethod::Stored,
            ..WriteOptions::default()
        }),
        ("rar5 level 3", || WriteOptions {
            method: compressed(3, 2 << 20),
            ..WriteOptions::default()
        }),
        ("rar5 level 3 windowed", || WriteOptions {
            method: compressed(3, 128 << 10),
            ..WriteOptions::default()
        }),
        ("rar5 level 3 solid", || WriteOptions {
            method: compressed(3, 2 << 20),
            solid: true,
            ..WriteOptions::default()
        }),
        ("rar5 stored encrypted", || WriteOptions {
            method: WriteMethod::Stored,
            password: Some(Password::from("p")),
            ..WriteOptions::default()
        }),
        ("rar5 level 3 encrypted", || WriteOptions {
            method: compressed(3, 2 << 20),
            password: Some(Password::from("p")),
            ..WriteOptions::default()
        }),
        ("rar4 level 3", || WriteOptions {
            format: WriteFormat::Rar4(rarkit::Rar4Version::V29),
            method: compressed(3, 1 << 20),
            filters: rarkit::FilterPolicy::Off,
            ..WriteOptions::default()
        }),
        ("rar4 stored", || WriteOptions {
            format: WriteFormat::Rar4(rarkit::Rar4Version::V29),
            method: WriteMethod::Stored,
            filters: rarkit::FilterPolicy::Off,
            ..WriteOptions::default()
        }),
    ];
    for (what, options) in table {
        for crc_given in [false, true] {
            for batch_depth_one in [false, true] {
                out.push(Shape {
                    what,
                    options,
                    crc_given,
                    batch_depth_one,
                });
            }
        }
    }
    out
}

#[test]
fn an_interrupted_pull_is_retried_in_every_shape() {
    // Small members, one the store rule samples (at least 1 MiB), and one
    // long enough to be windowed at a 128 KiB dictionary.
    let members: Vec<(String, Vec<u8>)> = vec![
        ("a.txt".into(), rarkit_testdata::chatter(1, 20_000)),
        ("big.txt".into(), rarkit_testdata::chatter(2, 1_300_000)),
        ("c.txt".into(), rarkit_testdata::chatter(3, 70_001)),
        ("empty".into(), Vec::new()),
    ];
    let mut failed = Vec::new();
    for shape in shapes() {
        let what = format!(
            "{}, crc given {}, batch depth one {}",
            shape.what, shape.crc_given, shape.batch_depth_one
        );
        let options = (shape.options)();
        let password = options.password.clone();
        let mut readers: Vec<Interrupting<'_>> = members
            .iter()
            .map(|(_, data)| Interrupting {
                bytes: data,
                calls: 0,
                interrupted: 0,
            })
            .collect();
        let write = || {
            let mut writer = Writer::new(options).expect("options");
            for ((name, data), reader) in members.iter().zip(readers.iter_mut()) {
                writer.add(MemberSpec {
                    name: name.as_bytes(),
                    payload: Payload::Reader {
                        reader,
                        size: data.len() as u64,
                        crc32: shape.crc_given.then(|| crc32(data)),
                    },
                    mtime: None,
                    attributes: 0o644,
                    host_os: rarkit::HostOs::Unix,
                    is_directory: false,
                })?;
            }
            let mut out = Vec::new();
            writer.finish_into(&mut out)?;
            Ok::<_, rarkit::Error>(out)
        };
        let outcome = if shape.batch_depth_one {
            rarkit::internals::writers::with_batch_depth(1, write)
        } else {
            write()
        };
        let archive = match outcome {
            Ok(archive) => archive,
            Err(error) => {
                failed.push(format!("{what}: the write ended in \"{error}\""));
                continue;
            }
        };
        assert!(
            readers
                .iter()
                .zip(&members)
                .all(|(r, (_, data))| data.is_empty() || r.interrupted > 0),
            "{what}: a reader was never interrupted, so the shape tests nothing"
        );
        let sources: Vec<Arc<dyn RangeSource>> = vec![Arc::new(archive)];
        let mut sink = Collect::default();
        extract(
            sources,
            &ReadOptions::default().with_password(password),
            &mut sink,
            &mut NoProgress,
        )
        .unwrap_or_else(|e| panic!("{what}: read back: {e}"));
        for (name, data) in &members {
            let got = sink
                .0
                .iter()
                .find(|(got, _)| got[..] == *name.as_bytes())
                .unwrap_or_else(|| panic!("{what}: {name} missing"));
            assert!(got.1 == *data, "{what}: {name} came back different");
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

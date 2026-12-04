//! `Payload::Reader` payloads are read in archive order, each to its end
//! before the next is touched (API 7.1 and spec G 3.7.3 item 8; decided
//! 1 Dec 2026, on the release review).
//!
//! The level 5 weighing of a solid run (SPEC-H3 8.1) read the heads of
//! the run's largest members before the run's first byte: with a 2 MiB
//! and a 3 MiB reader added in that order, the 3 MiB one gave up its
//! first megabyte while the 2 MiB one was still untouched. The weighing
//! now skips Reader payloads, which weigh as members it does not read;
//! Bytes and Seekable payloads are sampled as before.
//!
//! Each reader here logs every `read` call it is given, by its id. The
//! order of those calls is asserted alone, at every level, solid and
//! not, in both formats, at one worker and, at level 5, four; what the
//! archive holds is asserted in its own test.
//!
//! Width and memory: one and four workers; inputs of 2 and 3 MiB, a
//! 4 MiB dictionary.

use std::io::Read;
use std::sync::{Arc, Mutex};

use rarkit::{
    extract, Disposition, HostOs, MemberInfo, MemberOrder, MemberSpec, Payload, RangeSource,
    Rar4Version, ReadOptions, Result, Sink, WriteFormat, WriteMethod, WriteOptions, Writer,
};

/// Every `read` call any reader of one write was given: the reader's id
/// and the bytes the call returned.
type Log = Arc<Mutex<Vec<(usize, usize)>>>;

struct Logged {
    id: usize,
    data: Vec<u8>,
    at: usize,
    log: Log,
}

impl Read for Logged {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.data.len() - self.at);
        buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
        self.at += n;
        self.log.lock().unwrap().push((self.id, n));
        Ok(n)
    }
}

const FORMATS: [WriteFormat; 2] = [WriteFormat::Rar5, WriteFormat::Rar4(Rar4Version::V40)];

/// The review's pair: a 2 MiB and a 3 MiB reader, added in that order.
fn inputs() -> Vec<Vec<u8>> {
    vec![
        rarkit_testdata::chatter(0x0701, 2 << 20),
        rarkit_testdata::chatter(0x0702, 3 << 20),
    ]
}

/// Non-solid; solid with the store rule (the default, whose samples pull
/// each reader whole in turn); and solid without it, where the review's
/// run was weighed before any member was pulled.
const SHAPES: [(bool, bool); 3] = [(false, false), (true, true), (true, false)];

fn method(level: u8) -> WriteMethod {
    if level == 0 {
        WriteMethod::Stored
    } else {
        WriteMethod::Compressed {
            level,
            dictionary: Some(4 << 20),
        }
    }
}

/// Write `inputs` as Reader payloads in that order: the archive and the
/// log of read calls.
fn write(
    inputs: &[Vec<u8>],
    format: WriteFormat,
    level: u8,
    solid: bool,
    solid_store: bool,
    workers: usize,
) -> (Vec<u8>, Vec<(usize, usize)>) {
    let log: Log = Arc::default();
    let mut readers: Vec<Logged> = inputs
        .iter()
        .enumerate()
        .map(|(id, data)| Logged {
            id,
            data: data.clone(),
            at: 0,
            log: log.clone(),
        })
        .collect();
    let names: Vec<Vec<u8>> = (0..inputs.len())
        .map(|id| format!("reader{id}.txt").into_bytes())
        .collect();
    let mut writer = Writer::new(WriteOptions {
        format,
        method: method(level),
        solid,
        order: MemberOrder::AsAdded,
        workers: Some(workers),
        host_os: HostOs::Unix,
        filters: rarkit::FilterPolicy::Off,
        solid_store,
        ..WriteOptions::default()
    })
    .expect("options");
    for (reader, name) in readers.iter_mut().zip(&names) {
        let size = reader.data.len() as u64;
        writer
            .add(MemberSpec {
                name,
                payload: Payload::Reader {
                    reader,
                    size,
                    crc32: None,
                },
                mtime: None,
                attributes: 0o100644,
                host_os: HostOs::Unix,
                is_directory: false,
            })
            .expect("add");
    }
    let mut out = Vec::new();
    writer.finish_into(&mut out).expect("finish");
    let calls = log.lock().unwrap().clone();
    (out, calls)
}

/// Whether `calls` read each reader to its end before the next was
/// touched: the ids never go back, and when a later id first appears
/// every earlier reader has given all its bytes. `Err` says where not.
fn in_order(calls: &[(usize, usize)], sizes: &[usize]) -> std::result::Result<(), String> {
    let mut given = vec![0usize; sizes.len()];
    let mut current = 0usize;
    for (at, &(id, n)) in calls.iter().enumerate() {
        if id < current {
            return Err(format!(
                "call {at}: reader {id} read after reader {current}"
            ));
        }
        if id > current {
            for earlier in 0..id {
                if given[earlier] != sizes[earlier] {
                    return Err(format!(
                        "call {at}: reader {id} touched with reader {earlier} at {} of {}",
                        given[earlier], sizes[earlier]
                    ));
                }
            }
            current = id;
        }
        given[id] += n;
    }
    if given != sizes {
        return Err(format!("read {given:?} of {sizes:?}"));
    }
    Ok(())
}

#[test]
fn readers_are_read_in_archive_order_at_every_level() {
    let inputs = inputs();
    let sizes: Vec<usize> = inputs.iter().map(Vec::len).collect();
    let mut faults = Vec::new();
    for format in FORMATS {
        for level in 0..=5u8 {
            for (solid, solid_store) in SHAPES {
                // Four workers where the weighing runs; one elsewhere.
                let widths: &[usize] = if level == 5 { &[1, 4] } else { &[1] };
                for &workers in widths {
                    let (_, calls) = write(&inputs, format, level, solid, solid_store, workers);
                    if let Err(fault) = in_order(&calls, &sizes) {
                        faults.push(format!(
                            "{format:?} level {level} solid {solid} store {solid_store} \
                             workers {workers}: {fault}"
                        ));
                    }
                }
            }
        }
    }
    assert!(faults.is_empty(), "{faults:#?}");
}

/// The case the review found, alone: level 5, solid, no store rule, one
/// worker. It read 1 MiB of reader 1 before reader 0 was touched.
#[test]
fn level_5_solid_reads_the_first_reader_whole_before_the_second() {
    let inputs = inputs();
    let (_, calls) = write(&inputs, WriteFormat::Rar5, 5, true, false, 1);
    let first_of_1 = calls
        .iter()
        .position(|&(id, _)| id == 1)
        .expect("reader 1 read");
    let of_0: usize = calls[..first_of_1].iter().map(|&(_, n)| n).sum();
    assert_eq!(of_0, 2 << 20, "reader 1 was touched before reader 0 ended");
    assert!(calls[first_of_1..].iter().all(|&(id, _)| id == 1));
}

#[derive(Default)]
struct Collect {
    members: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Sink for Collect {
    type Out = Vec<u8>;

    fn open(&mut self, member: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        self.members.push((member.name.to_vec(), Vec::new()));
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(
        &mut self,
        _member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        _outcome: &rarkit::MemberOutcome,
    ) -> Result<()> {
        if let (Some(bytes), Some(last)) = (out, self.members.last_mut()) {
            last.1 = bytes;
        }
        Ok(())
    }
}

/// What the archives hold, apart from how they were read: the members in
/// `add` order, byte for byte.
#[test]
fn reader_archives_hold_their_members_in_add_order() {
    let inputs = inputs();
    for format in FORMATS {
        for level in [0u8, 3, 5] {
            for (solid, solid_store) in SHAPES {
                let (archive, _) = write(&inputs, format, level, solid, solid_store, 1);
                let sources: Vec<Arc<dyn RangeSource>> = vec![Arc::new(archive)];
                let mut sink = Collect::default();
                extract(sources, &ReadOptions::default(), &mut sink, &mut ())
                    .unwrap_or_else(|e| panic!("{format:?} level {level} solid {solid}: {e}"));
                let want: Vec<(Vec<u8>, Vec<u8>)> = inputs
                    .iter()
                    .enumerate()
                    .map(|(id, data)| (format!("reader{id}.txt").into_bytes(), data.clone()))
                    .collect();
                assert!(
                    sink.members == want,
                    "{format:?} level {level} solid {solid}: members differ"
                );
            }
        }
    }
}

/// More readers than the pair, in an order the weighing would sort
/// differently (the largest third, one under a megabyte): level 5, where
/// the weighing runs, in every shape and at both widths.
#[test]
fn many_readers_at_level_5_are_read_in_archive_order() {
    let inputs = vec![
        rarkit_testdata::chatter(0x0711, 1_500_000),
        rarkit_testdata::chatter(0x0712, 300_000),
        rarkit_testdata::chatter(0x0713, 3 << 20),
        rarkit_testdata::chatter(0x0714, 1 << 20),
    ];
    let sizes: Vec<usize> = inputs.iter().map(Vec::len).collect();
    let mut faults = Vec::new();
    for format in FORMATS {
        for (solid, solid_store) in SHAPES {
            for workers in [1usize, 4] {
                let (_, calls) = write(&inputs, format, 5, solid, solid_store, workers);
                if let Err(fault) = in_order(&calls, &sizes) {
                    faults.push(format!(
                        "{format:?} solid {solid} store {solid_store} workers {workers}: {fault}"
                    ));
                }
            }
        }
    }
    assert!(faults.is_empty(), "{faults:#?}");
}

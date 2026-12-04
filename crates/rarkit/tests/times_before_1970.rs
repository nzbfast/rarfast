//! Member times at and before 1970, through the `Writer`, `Archive::open`
//! and `extract` (1.0.0 known issue of the 18 Nov review: a file dated
//! before 1970 was archived with no modification time).
//!
//! RAR 5 (spec G 3.4.2, SPEC-F 3.2.6.1): a time the header's 32 bit Unix
//! field cannot say, any time before 1970 among them, goes in a time
//! record of the WINDOWS form, a FILETIME of 100 ns units from 1601,
//! which the technote defines and which holds every time from 1601 on.
//! The fraction is kept to its 100 ns. A time before 1601 is written as
//! 1601-01-01 00:00:00, the nearest the record can say, as spec G
//! section 4 rules for the RAR 4 field's bound.
//!
//! RAR 4 (spec G 3.14.4 and section 4's limits row): the header's DOS
//! field starts at 1980-01-01, and the extended time area adds only a
//! fraction and an odd second to it, so a time before 1980 is written as
//! 1980-01-01 00:00:00.
//!
//! Width and memory: every member is STORED and a few bytes long, under
//! the default memory policy; nothing follows the machine.

use std::sync::Arc;

use rarkit::{
    Archive, Disposition, HostOs, MemberInfo, MemberOutcome, MemberSpec, Payload, RangeSource,
    Rar4Version, ReadOptions, Result, Sink, Timestamp, WriteFormat, WriteMethod, WriteOptions,
    Writer,
};

const RAR4: WriteFormat = WriteFormat::Rar4(Rar4Version::V40);

/// 1601-01-01T00:00:00Z, the FILETIME epoch.
const Y1601: i64 = -11_644_473_600;
/// 1900-01-01T00:00:00Z.
const Y1900: i64 = -2_208_988_800;
/// 1500-01-01T00:00:00Z, before the FILETIME epoch.
const Y1500: i64 = -14_831_769_600;
/// 1980-01-01T00:00:00Z, the first second of the RAR 4 DOS field.
const Y1980: i64 = 315_532_800;

fn at(unix_seconds: i64, nanos: u32) -> Timestamp {
    Timestamp {
        unix_seconds,
        nanos,
    }
}

/// The times put to each format, with a name for the failure message.
fn times() -> Vec<(&'static str, Timestamp)> {
    vec![
        ("the epoch", at(0, 0)),
        ("one second before it", at(-1, 0)),
        ("half a second before it", at(-1, 500_000_000)),
        ("100 ns before it", at(-1, 999_999_900)),
        ("1969-12-30 00:00:12", at(-172_788, 0)),
        ("1968 to the 100 ns", at(-34_560_001, 876_543_200)),
        ("1968 to the ns", at(-34_560_001, 876_543_211)),
        ("1900", at(Y1900, 0)),
        ("1601, the FILETIME epoch", at(Y1601, 0)),
        ("1601 and 100 ns", at(Y1601, 100)),
        ("1601 less a second", at(Y1601 - 1, 0)),
        ("1500", at(Y1500, 0)),
        ("1979, an odd second", at(Y1980 - 86_400 * 3 + 1, 0)),
        ("1980, as a control", at(Y1980, 0)),
    ]
}

/// What a RAR 5 archive gives back for `time`: itself, to its 100 ns
/// below the Unix field's range, and 1601 where the record cannot go.
fn rar5_kept(time: Timestamp) -> Timestamp {
    if time.unix_seconds < Y1601 {
        return at(Y1601, 0);
    }
    // From 1970 on a Unix host writes the Unix form, kept to the ns; a
    // time before 1970 is a FILETIME, kept to the 100 ns.
    if time.unix_seconds >= 0 {
        return time;
    }
    at(time.unix_seconds, time.nanos / 100 * 100)
}

/// What a RAR 4 archive gives back: 1980 for anything before it.
fn rar4_kept(time: Timestamp) -> Timestamp {
    if time.unix_seconds < Y1980 {
        return at(Y1980, 0);
    }
    at(time.unix_seconds, time.nanos / 100 * 100)
}

fn archive_of(format: WriteFormat, host: HostOs, times: &[(&str, Timestamp)]) -> Vec<u8> {
    let mut w = Writer::new(WriteOptions {
        format,
        method: WriteMethod::Stored,
        filters: rarkit::FilterPolicy::Off,
        host_os: host,
        ..WriteOptions::default()
    })
    .expect("options");
    let names: Vec<String> = (0..times.len()).map(|i| format!("m{i}.txt")).collect();
    for (name, (_, time)) in names.iter().zip(times) {
        w.add(MemberSpec {
            name: name.as_bytes(),
            payload: Payload::Bytes(b"payload"),
            mtime: Some(*time),
            attributes: 0o100_644,
            host_os: host,
            is_directory: false,
        })
        .expect("add");
    }
    let mut out = Vec::new();
    w.finish_into(&mut out).expect("finish");
    out
}

fn source(archive: &[u8]) -> Arc<dyn RangeSource> {
    Arc::new(archive.to_vec())
}

/// The times `Archive::open` reports, in member order.
fn opened_times(archive: &[u8]) -> Vec<Option<Timestamp>> {
    Archive::open(source(archive), &ReadOptions::default())
        .expect("open")
        .members()
        .map(|m| m.mtime)
        .collect()
}

/// A sink that keeps each member's time as `extract` hands it over, and
/// whether its data checked.
#[derive(Default)]
struct Times(Vec<(Option<Timestamp>, Option<bool>)>);

impl Sink for Times {
    type Out = Vec<u8>;
    fn open(&mut self, _member: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }
    fn close(
        &mut self,
        member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> Result<()> {
        assert_eq!(out.as_deref(), Some(&b"payload"[..]), "the member's data");
        self.0.push((member.mtime, outcome.checksum_ok));
        Ok(())
    }
}

fn extracted_times(archive: &[u8]) -> Vec<Option<Timestamp>> {
    let mut sink = Times::default();
    rarkit::extract(
        vec![source(archive)],
        &ReadOptions::default(),
        &mut sink,
        &mut (),
    )
    .expect("extract");
    sink.0
        .into_iter()
        .map(|(time, ok)| {
            assert_eq!(ok, Some(true), "the member's checksum");
            time
        })
        .collect()
}

/// RAR 5, either host: every time comes back from `Archive::open` and
/// from `extract` as given, to its 100 ns before 1970 and to 1601 at the
/// least. None comes back absent.
#[test]
fn rar5_times_at_and_before_1970_are_recorded_and_read_back() {
    let times = times();
    for host in [HostOs::Unix, HostOs::Windows] {
        let archive = archive_of(WriteFormat::Rar5, host, &times);
        let opened = opened_times(&archive);
        let extracted = extracted_times(&archive);
        assert_eq!(opened.len(), times.len());
        for (i, (what, time)) in times.iter().enumerate() {
            // The Windows host writes every time as a FILETIME, so its
            // fractions after 1970 are kept to the 100 ns as well.
            let mut want = rar5_kept(*time);
            if host == HostOs::Windows {
                want.nanos = want.nanos / 100 * 100;
            }
            assert_eq!(opened[i], Some(want), "{host:?}, {what}: Archive::open");
            assert_eq!(extracted[i], Some(want), "{host:?}, {what}: extract");
        }
    }
}

/// RAR 4: the DOS field cannot go below 1980, so a time before it is
/// written as 1980-01-01 00:00:00 (spec G section 4) and never left out.
#[test]
fn rar4_times_before_1980_are_written_as_1980() {
    let times = times();
    let archive = archive_of(RAR4, HostOs::Unix, &times);
    let opened = opened_times(&archive);
    let extracted = extracted_times(&archive);
    for (i, (what, time)) in times.iter().enumerate() {
        let want = rar4_kept(*time);
        assert_eq!(opened[i], Some(want), "{what}: Archive::open");
        assert_eq!(extracted[i], Some(want), "{what}: extract");
    }
}

/// The RAR 5 record for a time before 1970 is the WINDOWS form (flags
/// 0x02, one 8 byte FILETIME), and the header has no Unix time field:
/// the bytes of one second before the epoch are pinned.
#[test]
fn rar5_a_time_before_1970_is_a_windows_form_record() {
    let archive = archive_of(WriteFormat::Rar5, HostOs::Unix, &[("", at(-1, 0))]);
    // 116,444,735,990,000,000 ticks: the epoch's FILETIME less 10^7.
    let record = [
        0x02, 0x80, 0xe9, 0xa5, 0xd4, 0xde, 0xb1, 0x9d, 0x01, //
    ];
    let found = archive
        .windows(record.len())
        .filter(|w| *w == record)
        .count();
    assert_eq!(found, 1, "the record's body, once");
}

/// Where `unrar` is on PATH: the archives test good, and its listing of
/// each time is pinned. Reference unrar 7.23 for macOS lists a FILETIME
/// before 1970 about 584 years too late (1969-12-31 23:59:59 as
/// 2554-07-21 23:34:32), and no form of the record avoids that: the Unix
/// form has no negative seconds, and rar 7.23's own records of such a
/// file hold a wrapped time that both tools list wrong. rarkit's own reading is the tests
/// above; the difference is the reference's (report of 1 Dec 2026).
#[test]
fn unrar_tests_the_archives_and_lists_the_times_it_can() {
    use std::process::Command;
    if Command::new("unrar").output().is_err() {
        eprintln!("unrar is not on PATH; skipped");
        return;
    }
    let dir = std::env::temp_dir().join(format!("rarkit-pre1970-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch");
    let rar5 = [
        ("the epoch", at(0, 0), "1970-01-01 00:00:00,000000000"),
        (
            "one second before it",
            at(-1, 0),
            "2554-07-21 23:34:32,000000000",
        ),
    ];
    let times: Vec<(&str, Timestamp)> = rar5.iter().map(|(w, t, _)| (*w, *t)).collect();
    for (format, tag) in [(WriteFormat::Rar5, "5"), (RAR4, "4")] {
        let path = dir.join(format!("t{tag}.rar"));
        std::fs::write(&path, archive_of(format, HostOs::Unix, &times)).expect("write");
        let t = Command::new("unrar")
            .args(["t", "-idq"])
            .arg(&path)
            .output()
            .expect("unrar t");
        assert_eq!(t.status.code(), Some(0), "RAR {tag}: unrar t");
        assert!(
            t.stderr.is_empty(),
            "RAR {tag}: unrar t said {:?}",
            t.stderr
        );
        let lt = Command::new("unrar")
            .arg("lt")
            .arg(&path)
            .env("TZ", "UTC")
            .output()
            .expect("unrar lt");
        assert_eq!(lt.status.code(), Some(0), "RAR {tag}: unrar lt");
        let listed: Vec<String> = String::from_utf8_lossy(&lt.stdout)
            .lines()
            .filter_map(|l| l.trim().strip_prefix("mtime: ").map(str::to_owned))
            .collect();
        let want: Vec<&str> = if tag == "5" {
            rar5.iter().map(|(_, _, l)| *l).collect()
        } else {
            vec!["1980-01-01 00:00:00,000000000"; 2]
        };
        assert_eq!(listed, want, "RAR {tag}: unrar lt's mtime lines");
    }
    std::fs::remove_dir_all(&dir).ok();
}

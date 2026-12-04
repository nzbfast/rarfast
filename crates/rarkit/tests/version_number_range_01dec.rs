//! Spec F 3.2.6.4 V9 (stated 9 Nov 2026): a version record's number is
//! taken by its low 32 bits, from a vint of up to eleven bytes; one of
//! twelve bytes or more is version 0; and NOTHING is refused on account
//! of the number. Before 1 Dec 2026 rarkit refused the whole archive for
//! a number of 2^32 - 1 or more (the 9 Nov sweep's finding 19), because
//! it kept 2^32 - 1 as its own marker for a RAR 4 member whose version is
//! in its name, which V8 forbids ("it must not do it by a number a
//! version record can carry").
//!
//! Every row of V9's table is an arm here, built by
//! `support/verrecord.rs`, and read through `Archive::open` (the listing),
//! `extract` with and without versions, `extract_parallel`, and `extract`
//! from the opened archives (the replayed walk). Where reference `unrar`
//! is on PATH each arm is also handed to it, so the table is checked
//! against the reference on this machine as well as against the spec's
//! recorded answers. The archive the sweep found it with,
//! `docs/bug-sweep-09nov/container/t3/ver_max.rar`, is read too.

use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use rarkit::{
    extract, extract_parallel, Archive, Disposition, FileVersion, MemberInfo, MemberOutcome,
    ParallelSink, RangeSource, ReadOptions, Sink,
};

#[path = "support/verrecord.rs"]
mod verrecord;
use verrecord::{archive, arms, MEMBERS};

type Shown = (String, Vec<u8>);

fn shown_name(member: &MemberInfo<'_>) -> String {
    String::from_utf8_lossy(&member.versioned_name()).into_owned()
}

#[derive(Default)]
struct Keep(Vec<Shown>);

impl Sink for Keep {
    type Out = Vec<u8>;

    fn open(&mut self, _: &MemberInfo<'_>) -> rarkit::Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(
        &mut self,
        member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> rarkit::Result<()> {
        assert_eq!(outcome.checksum_ok, Some(true), "{}", shown_name(member));
        self.0.push((shown_name(member), out.unwrap_or_default()));
        Ok(())
    }
}

#[derive(Default)]
struct KeepParallel(Mutex<Vec<Shown>>);

impl ParallelSink for KeepParallel {
    type Out = Vec<u8>;

    fn open(&self, _: &MemberInfo<'_>) -> rarkit::Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(
        &self,
        member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> rarkit::Result<()> {
        assert_eq!(outcome.checksum_ok, Some(true), "{}", shown_name(member));
        self.0
            .lock()
            .unwrap()
            .push((shown_name(member), out.unwrap_or_default()));
        Ok(())
    }
}

/// What every driver hands a sink, which must be one answer: the raw
/// serial walk, the pool of four, and the walk replayed from the opened
/// archive.
fn extracted(bytes: &[u8], versions: bool) -> Vec<Shown> {
    let sources = || vec![Arc::new(bytes.to_vec()) as Arc<dyn RangeSource>];
    let opts = ReadOptions::default().with_versions(versions);
    let mut serial = Keep::default();
    extract(sources(), &opts, &mut serial, &mut ()).expect("extract");
    let pooled = KeepParallel::default();
    extract_parallel(sources(), &opts, &pooled, 4).expect("extract_parallel");
    let opened = [Archive::open(sources().remove(0), &opts).expect("open")];
    let mut replayed = Keep::default();
    extract(&opened[..], &opts, &mut replayed, &mut ()).expect("extract from opened");
    let mut pooled = pooled.0.into_inner().unwrap();
    pooled.sort();
    let mut sorted = serial.0.clone();
    sorted.sort();
    assert_eq!(sorted, pooled, "the pool differs from the serial walk");
    assert_eq!(serial.0, replayed.0, "the replayed walk differs");
    serial.0
}

fn listed(bytes: &[u8]) -> Vec<(String, Option<FileVersion>)> {
    let src: Arc<dyn RangeSource> = Arc::new(bytes.to_vec());
    let archive = Archive::open(src, &ReadOptions::default()).expect("Archive::open");
    archive
        .members()
        .map(|m| (shown_name(&m), m.file_version))
        .collect()
}

/// The first member's name as the reference shows it for `version`.
fn first_name(version: Option<u32>) -> String {
    match version {
        Some(n) => format!("a.txt;{n}"),
        None => "a.txt".to_owned(),
    }
}

/// Reference `unrar`, when this machine has it.
fn unrar() -> Option<()> {
    let ran = Command::new("unrar").arg("-iver").output().ok()?;
    ran.status.success().then_some(())
}

/// The names `unrar t` (with `-ver` when asked) reports `OK`, and its
/// exit code.
fn reference_tested(dir: &Path, bytes: &[u8], versions: bool) -> (Option<i32>, Vec<String>) {
    let path = dir.join("arm.rar");
    std::fs::write(&path, bytes).unwrap();
    let mut command = Command::new("unrar");
    command.arg("t").arg("-idc");
    if versions {
        command.arg("-ver");
    }
    let out = command.arg(&path).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let names = text
        .lines()
        .filter_map(|line| line.strip_prefix("Testing "))
        .filter(|rest| rest.trim_end().ends_with("OK"))
        .filter_map(|rest| rest.split_whitespace().next())
        .map(str::to_owned)
        .collect();
    (out.status.code(), names)
}

/// Every row of V9's table: listed with its version, passed over by
/// default when it is one, extracted as `name;n` with versions, and the
/// other two members always read. Nothing is refused.
#[test]
fn every_row_of_the_v9_table_reads_as_the_reference_does() {
    let dir = std::env::temp_dir().join(format!("rarkit-v9-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let reference = unrar();
    if reference.is_none() {
        eprintln!("reference unrar is not on PATH: the arms are checked against the table alone");
    }
    for arm in arms() {
        let bytes = archive(Some(&arm.number));
        let label = arm.label;
        let first = first_name(arm.version);

        let list = listed(&bytes);
        let want_list: Vec<(String, Option<FileVersion>)> = vec![
            (first.clone(), arm.version.map(FileVersion::Numbered)),
            ("b.txt".to_owned(), None),
            ("c.txt".to_owned(), None),
        ];
        assert_eq!(list, want_list, "{label}: the listing");

        let plain = extracted(&bytes, false);
        let with = extracted(&bytes, true);
        let all: Vec<Shown> = MEMBERS
            .iter()
            .enumerate()
            .map(|(i, (name, data))| {
                let name = if i == 0 {
                    first.clone()
                } else {
                    (*name).to_owned()
                };
                (name, data.to_vec())
            })
            .collect();
        let current = if arm.version.is_some() {
            all[1..].to_vec()
        } else {
            all.clone()
        };
        assert_eq!(plain, current, "{label}: extract without versions");
        assert_eq!(with, all, "{label}: extract with versions");

        if reference.is_some() {
            // The reference's own reading of this arm: the rule's, except
            // where `verrecord::arms` records the eleven byte difference.
            let theirs = arm.reference.unwrap_or(arm.version);
            let mut all: Vec<String> = all.iter().map(|(name, _)| name.clone()).collect();
            all[0] = first_name(theirs);
            let current = if theirs.is_some() {
                all[1..].to_vec()
            } else {
                all.clone()
            };
            assert_eq!(
                reference_tested(&dir, &bytes, false),
                (Some(0), current),
                "{label}: unrar t"
            );
            assert_eq!(
                reference_tested(&dir, &bytes, true),
                (Some(0), all),
                "{label}: unrar t -ver"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The control: the same archive with no version record at all.
#[test]
fn the_archive_without_a_record_is_three_current_files() {
    let bytes = archive(None);
    assert!(listed(&bytes).iter().all(|(_, version)| version.is_none()));
    assert_eq!(extracted(&bytes, false).len(), 3);
}

/// The archive the sweep found it with: `a.txt` carries version
/// 4294967295 and `b.txt` is a current file. `unrar 7.23 t` says "All
/// OK" and tests `b.txt`; `lt` shows `a.txt;4294967295`.
#[test]
fn the_sweeps_ver_max_archive_opens_and_reads() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/bug-sweep-09nov/container/t3/ver_max.rar"
    );
    let bytes = std::fs::read(path).unwrap();
    let list = listed(&bytes);
    assert_eq!(
        list,
        vec![
            (
                "a.txt;4294967295".to_owned(),
                Some(FileVersion::Numbered(u32::MAX))
            ),
            ("b.txt".to_owned(), None),
        ]
    );
    let plain = extracted(&bytes, false);
    assert_eq!(
        plain.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
        ["b.txt"]
    );
    let with = extracted(&bytes, true);
    assert_eq!(
        with.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
        ["a.txt;4294967295", "b.txt"]
    );
}

//! Spec G 3.6.6 (the quick-open block) with 3.12 (encryption): under
//! `Layout::Reference { quick_open: true }` with a password and no header
//! encryption, a directory member carries no file encryption record
//! (it has no data to encrypt), so the locator's offsets, planned before
//! the members are written, must not count one for it.
//!
//! The plan used to count an encryption
//! record for EVERY member while the write gave a directory none, so every
//! cached header past the directory, and the quick-open block itself, sat
//! at another offset than the locator said. `finish` returned Ok;
//! reference `unrar t` and rarkit's reader both reported a corrupt header.
//!
//! Judged by rarkit's reader and by reference `unrar t` (both streams),
//! where it is on PATH.

use std::io::Write as _;
use std::process::Command;
use std::sync::Arc;

use rarkit::{
    extract, Disposition, Layout, MemberInfo, MemberOutcome, MemberSpec, Password, Payload,
    RangeSource, ReadOptions, Sink, WriteMethod, WriteOptions, Writer,
};

const PASSWORD: &str = "quick-open-dir";

/// A member: name, bytes, and whether it is a directory.
type Member = (&'static str, Vec<u8>, bool);

fn data(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn write(members: &[Member], quick_open: bool) -> Vec<u8> {
    let options = WriteOptions {
        layout: Layout::Reference { quick_open },
        method: WriteMethod::Stored,
        password: Some(Password::from(PASSWORD)),
        host_os: rarkit::HostOs::Unix,
        ..WriteOptions::default()
    };
    let mut writer = Writer::new(options).expect("options");
    for (name, bytes, is_directory) in members {
        writer
            .add(MemberSpec {
                name: name.as_bytes(),
                payload: Payload::Bytes(bytes),
                mtime: None,
                attributes: if *is_directory { 0o40755 } else { 0o100644 },
                host_os: rarkit::HostOs::Unix,
                is_directory: *is_directory,
            })
            .expect("add");
    }
    let mut out = Vec::new();
    writer.finish_into(&mut out).expect("finish");
    out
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
        assert_ne!(outcome.checksum_ok, Some(false), "rarkit: checksum");
        if let (Some(bytes), Some(last)) = (out, self.0.last_mut()) {
            last.1.extend(bytes);
        }
        Ok(())
    }
}

struct NoProgress;

impl rarkit::Progress for NoProgress {}

fn rarkit_reads(archive: &[u8], members: &[Member]) -> Result<(), String> {
    let sources: Vec<Arc<dyn RangeSource>> = vec![Arc::new(archive.to_vec())];
    let mut sink = Collect::default();
    let options = ReadOptions::default().with_password(Some(Password::from(PASSWORD)));
    extract(sources, &options, &mut sink, &mut NoProgress).map_err(|e| format!("rarkit: {e}"))?;
    for (name, bytes, is_directory) in members {
        if *is_directory {
            continue;
        }
        let got = sink
            .0
            .iter()
            .find(|(got, _)| got[..] == *name.as_bytes())
            .ok_or(format!("rarkit: {name} missing"))?;
        if got.1 != *bytes {
            return Err(format!("rarkit: {name} came back different"));
        }
    }
    Ok(())
}

fn unrar_on_path() -> bool {
    Command::new("unrar")
        .arg("-iver")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

fn unrar_tests_clean(archive: &[u8], what: &str) -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!(
        "rarkit-qo-dir-{}-{}",
        what.replace(|c: char| !c.is_ascii_alphanumeric(), "-"),
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a work directory");
    let path = dir.join("q.rar");
    std::fs::File::create(&path)
        .and_then(|mut f| f.write_all(archive))
        .expect("the archive");
    let run = Command::new("unrar")
        .arg("t")
        .arg(format!("-p{PASSWORD}"))
        .arg(&path)
        .output()
        .expect("unrar runs");
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    if run.status.success() && stdout.contains("All OK") && stderr.trim().is_empty() {
        Ok(())
    } else {
        Err(format!(
            "unrar t exit {:?}\n{stdout}\n{stderr}",
            run.status.code()
        ))
    }
}

/// The shapes: a directory before, between and after members large
/// enough to be cached in the quick-open block (over 4,096 bytes), and
/// two directories together; with quick open on and, as the control, off.
#[test]
fn a_directory_under_a_password_keeps_the_quick_open_offsets_true() {
    let big = |seed| data(10_000, seed);
    let shapes: Vec<(&str, Vec<Member>)> = vec![
        (
            "directory first",
            vec![
                ("d", vec![], true),
                ("d/a", big(1), false),
                ("b", big(2), false),
            ],
        ),
        (
            "directory between",
            vec![
                ("a", big(1), false),
                ("d", vec![], true),
                ("b", big(2), false),
            ],
        ),
        (
            "directory last",
            vec![
                ("a", big(1), false),
                ("b", big(2), false),
                ("d", vec![], true),
            ],
        ),
        (
            "two directories",
            vec![
                ("d", vec![], true),
                ("e", vec![], true),
                ("a", big(1), false),
                ("empty", vec![], false),
                ("b", big(2), false),
            ],
        ),
    ];
    let unrar = unrar_on_path();
    if !unrar {
        eprintln!("reference unrar is not on PATH: rarkit's reader only");
    }
    let mut failed = Vec::new();
    for quick_open in [true, false] {
        for (what, members) in &shapes {
            let what = format!("{what}, quick open {quick_open}");
            let archive = write(members, quick_open);
            if let Err(e) = rarkit_reads(&archive, members) {
                failed.push(format!("{what}: {e}"));
            }
            if unrar {
                if let Err(e) = unrar_tests_clean(&archive, &what) {
                    failed.push(format!("{what}: {e}"));
                }
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

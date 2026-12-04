//! Files dated at and before 1970 through `rarfast a`, `lt` and `x`
//! (1.0.0 known issue of the 18 Nov review): a file dated before 1970 was
//! archived with no modification time, its data stored correctly. The
//! file walk turned the time into seconds since 1970 and gave up on a
//! time before it.
//!
//! Now the time is recorded (spec G 3.4.2: a time the 32 bit Unix field
//! cannot say goes in a Windows form record), listed, and restored on the
//! extracted file. Only times the file system here can hold are put to
//! it: APFS keeps nothing before 1677-09-21 and ext4 nothing before 1901,
//! so 1601 and earlier are pinned through the library alone
//! (`crates/rarkit/tests/times_before_1970.rs`).
//!
//! Where `rar` and `unrar` 7.23 are on PATH: `unrar t` passes rarfast's
//! archive; and over an archive `rar` made of the same files, `rarfast x`
//! sets on each file what `unrar x` sets. rar 7.23 for macOS records a
//! wrapped time for such a file (1969-12-30 is listed as 2010-02-20), and
//! unrar 7.23 lists a pre-1970 FILETIME centuries late; neither is
//! rarkit's to mend, and the library test pins unrar's listing.
//!
//! Unix only, for `TZ`. Assumes: members of a few bytes, `-mt1`, under
//! 16 MiB of memory.

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[path = "support/exe_copy.rs"]
mod exe_copy;
use exe_copy::{output_of, rarfast};

/// Each file: its name, the instant as seconds and nanoseconds (the
/// fraction counted forward), and the `mtime` line `lt` prints under
/// `TZ=UTC`.
const FILES: [(&str, i64, u32, &str); 6] = [
    ("epoch.txt", 0, 0, "1970-01-01 00:00:00,000000000"),
    ("one-before.txt", -1, 0, "1969-12-31 23:59:59,000000000"),
    (
        "half-before.txt",
        -1,
        500_000_000,
        "1969-12-31 23:59:59,500000000",
    ),
    ("old.txt", -172_788, 0, "1969-12-30 00:00:12,000000000"),
    // A FILETIME keeps 100 ns: the last two digits are not kept.
    (
        "frac.txt",
        -34_560_001,
        876_543_211,
        "1968-11-26 23:59:59,876543200",
    ),
    (
        "y1902.txt",
        -2_145_916_800,
        0,
        "1902-01-01 00:00:00,000000000",
    ),
];

fn instant(seconds: i64, nanos: u32) -> SystemTime {
    let whole = Duration::from_secs(seconds.unsigned_abs());
    let base = if seconds >= 0 {
        UNIX_EPOCH + whole
    } else {
        UNIX_EPOCH - whole
    };
    base + Duration::from_nanos(u64::from(nanos))
}

/// The instant as kept in the archive: to the 100 ns before 1970.
fn kept(seconds: i64, nanos: u32) -> SystemTime {
    let nanos = if seconds < 0 {
        nanos / 100 * 100
    } else {
        nanos
    };
    instant(seconds, nanos)
}

struct Bench {
    dir: PathBuf,
}

impl Bench {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("rarfast-pre1970-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        for (name, seconds, nanos, _) in FILES {
            let path = dir.join("src").join(name);
            std::fs::write(&path, name).unwrap();
            let file = std::fs::File::options().write(true).open(&path).unwrap();
            file.set_modified(instant(seconds, nanos)).unwrap();
            drop(file);
            assert_eq!(
                modified(&path),
                instant(seconds, nanos),
                "{name}: the file system holds the time put to it"
            );
        }
        Bench { dir }
    }

    /// `TZ=UTC <exe> <args>` run in the sources directory.
    fn run(&self, exe: &Path, args: &[&str]) -> Output {
        output_of(
            Command::new(exe)
                .args(args)
                .env("TZ", "UTC")
                .current_dir(self.dir.join("src"))
                .stdin(Stdio::null()),
        )
        .expect("the command runs")
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn modified(path: &Path) -> SystemTime {
    std::fs::metadata(path).unwrap().modified().unwrap()
}

fn said(out: &Output) -> String {
    format!(
        "exit {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn names() -> Vec<&'static str> {
    FILES.iter().map(|f| f.0).collect()
}

fn on_path(exe: &str) -> bool {
    Command::new(exe).arg("-?").output().is_ok()
}

/// `a` records every time, `lt` lists it, and `x` restores it on the
/// file, to the 100 ns.
#[test]
fn a_lt_and_x_keep_times_at_and_before_1970() {
    let bench = Bench::new("own");
    let archive = bench.path("t.rar");
    let mut args = vec!["a", "-idq", "-mt1", archive.as_str()];
    args.extend(names());
    let out = bench.run(&rarfast(), &args);
    assert_eq!(out.status.code(), Some(0), "{}", said(&out));

    let out = bench.run(&rarfast(), &["lt", archive.as_str()]);
    assert_eq!(out.status.code(), Some(0), "{}", said(&out));
    let text = String::from_utf8_lossy(&out.stdout);
    let listed: Vec<&str> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("mtime: "))
        .collect();
    let want: Vec<&str> = FILES.iter().map(|f| f.3).collect();
    assert_eq!(listed, want, "lt's mtime lines\n{}", said(&out));

    let into = bench.path("x");
    let into_arg = format!("{into}/");
    let out = bench.run(
        &rarfast(),
        &["x", "-idq", "-mt1", archive.as_str(), into_arg.as_str()],
    );
    assert_eq!(out.status.code(), Some(0), "{}", said(&out));
    assert!(
        out.stdout.is_empty() && out.stderr.is_empty(),
        "{}",
        said(&out)
    );
    for (name, seconds, nanos, _) in FILES {
        let path = Path::new(&into).join(name);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            name.as_bytes(),
            "{name}: data"
        );
        assert_eq!(
            modified(&path),
            kept(seconds, nanos),
            "{name}: the restored time"
        );
    }

    if on_path("unrar") {
        let out = output_of(Command::new("unrar").args(["t", "-idq", archive.as_str()]))
            .expect("unrar t");
        assert_eq!(out.status.code(), Some(0), "unrar t\n{}", said(&out));
        assert!(
            out.stdout.is_empty() && out.stderr.is_empty(),
            "unrar t\n{}",
            said(&out)
        );
    }
}

/// Over an archive `rar` made of the same files, `rarfast x` restores
/// what `unrar x` restores: the time rar recorded, whatever it is.
#[test]
fn x_of_an_archive_by_rar_restores_what_unrar_restores() {
    if !on_path("rar") || !on_path("unrar") {
        eprintln!("rar or unrar is not on PATH; skipped");
        return;
    }
    let bench = Bench::new("rar");
    let archive = bench.path("r.rar");
    let mut args = vec!["a", "-idq", archive.as_str()];
    args.extend(names());
    let out = bench.run(Path::new("rar"), &args);
    assert_eq!(out.status.code(), Some(0), "rar a\n{}", said(&out));

    let theirs = bench.path("by-unrar");
    let ours = bench.path("by-rarfast");
    let theirs_arg = format!("{theirs}/");
    let ours_arg = format!("{ours}/");
    let out = bench.run(
        Path::new("unrar"),
        &["x", "-idq", archive.as_str(), theirs_arg.as_str()],
    );
    assert_eq!(out.status.code(), Some(0), "unrar x\n{}", said(&out));
    let out = bench.run(
        &rarfast(),
        &["x", "-idq", "-mt1", archive.as_str(), ours_arg.as_str()],
    );
    assert_eq!(out.status.code(), Some(0), "rarfast x\n{}", said(&out));
    assert!(
        out.stdout.is_empty() && out.stderr.is_empty(),
        "{}",
        said(&out)
    );
    for name in names() {
        let a = modified(&Path::new(&theirs).join(name));
        let b = modified(&Path::new(&ours).join(name));
        assert_eq!(b, a, "{name}: rarfast x against unrar x");
    }
}

//! A file copy member (`-oi`, spec F 3.8.5) is written with its OWN mode
//! and time, from its own header, whatever its target's are.
//!
//! THE ARCHIVES (`file-copy-modes/`), made with rar 7.23 `-oi1:1 -m0` on
//! macOS, 11 Nov 2026: `modes.rar` is `a.bin` (0755, 2020-01-01) and three
//! copies of it, `b.bin` 0644 2021-02-02, `c.bin` 0444 2022-03-03,
//! `d.bin` 0600 2023-04-04; `read-only-target.rar` is `a.bin` (0444,
//! 2020-01-01) and its copy `b.bin` (0644, 2021-02-02).
//!
//! MEASURED against unrar 7.23 on macOS (arm64) that day: every member
//! has the mode and time its own header gives. rarfast copied the
//! target's file with its permissions and reopened the copy by name to set
//! its own: every copy of the 0755 target stayed 0755, and the copy of the
//! 0444 target, which could not be opened for writing, stayed 0444 with
//! the target's time.
//!
//! Unix only: modes. Width and memory: `-mt1`, members of a few bytes.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, UNIX_EPOCH};

fn rarfast() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rarfast"))
}

struct Work(PathBuf);

impl Drop for Work {
    fn drop(&mut self) {
        // A 0444 file in a directory the test owns is removed all the same.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn extract(tag: &str, name: &str) -> (Work, PathBuf) {
    let work =
        Work(std::env::temp_dir().join(format!("rarfast-copymode-{}-{tag}", std::process::id())));
    let _ = std::fs::remove_dir_all(&work.0);
    std::fs::create_dir_all(&work.0).unwrap();
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/file-copy-modes")
        .join(name);
    let done = Command::new(rarfast())
        .current_dir(&work.0)
        .args(["x", "-mt1", archive.to_str().unwrap(), "out/"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        done.status.code(),
        Some(0),
        "{}{}",
        String::from_utf8_lossy(&done.stdout),
        String::from_utf8_lossy(&done.stderr)
    );
    let out = work.0.join("out");
    (work, out)
}

/// `(mode, seconds since the epoch)` of `path`.
fn mode_and_time(path: &Path) -> (u32, u64) {
    let meta = std::fs::metadata(path).unwrap();
    let time = meta
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    (meta.permissions().mode() & 0o7777, time)
}

#[test]
fn every_copy_has_its_own_mode() {
    let (_work, out) = extract("modes", "modes.rar");
    let bytes = std::fs::read(out.join("a.bin")).unwrap();
    for (name, mode) in [
        ("a.bin", 0o755),
        ("b.bin", 0o644),
        ("c.bin", 0o444),
        ("d.bin", 0o600),
    ] {
        assert_eq!(std::fs::read(out.join(name)).unwrap(), bytes, "{name}");
        let got = mode_and_time(&out.join(name)).0;
        assert_eq!(got, mode, "{name}: {got:o}");
    }
    // Each its own time: a year apart from the next.
    let times: Vec<u64> = ["a.bin", "b.bin", "c.bin", "d.bin"]
        .iter()
        .map(|name| mode_and_time(&out.join(name)).1)
        .collect();
    for pair in times.windows(2) {
        assert!(pair[1] > pair[0] + 300 * 86_400, "times {times:?}");
    }
}

#[test]
fn a_copy_of_a_read_only_target_has_its_own_mode_and_time() {
    let (_work, out) = extract("ro", "read-only-target.rar");
    let (target_mode, target_time) = mode_and_time(&out.join("a.bin"));
    let (copy_mode, copy_time) = mode_and_time(&out.join("b.bin"));
    assert_eq!(target_mode, 0o444);
    assert_eq!(copy_mode, 0o644, "the copy's mode: {copy_mode:o}");
    assert!(
        copy_time > target_time + 300 * 86_400,
        "the copy took {copy_time}, the target has {target_time}"
    );
    assert_eq!(
        std::fs::read(out.join("b.bin")).unwrap(),
        std::fs::read(out.join("a.bin")).unwrap()
    );
}

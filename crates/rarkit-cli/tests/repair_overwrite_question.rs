//! `rarfast r`'s question about a file at its output's name takes the
//! answers the tool's question takes everywhere (`rc` has had them): `q`
//! ends the run, `Program aborted`, exit 255; `r` reads a new name and
//! writes there; a line that is no answer asks again; and a symbolic link
//! at the name, one that leads nowhere included, is a taken name and is
//! asked about. Measured on rar 7.23, 11 Nov 2026: `q` exits 255, an
//! unknown line asks again, `r` writes the name typed. Until then `q`,
//! `r` and an unknown line were all `n`, `Done`, exit 0, and a link that
//! led nowhere was replaced unasked.
//!
//! The archive is rar 7.23's own, kept in `tests/repair-remaining-arms/`.
//! One process at a time, 16 KiB.

#![cfg(unix)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// One member of 6,000 bytes under a record of 150 percent.
const RECORD: &[u8] = include_bytes!("repair-remaining-arms/inner150.rar");

fn work(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rarfast-r-question-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // 40 bytes of the member changed, so that there is something to mend
    // and the output is written.
    let mut bytes = RECORD.to_vec();
    for byte in &mut bytes[1_074..1_114] {
        *byte ^= 0x5a;
    }
    std::fs::write(dir.join("inner.rar"), bytes).unwrap();
    dir
}

/// `rarfast r inner.rar` with `input` on standard input (`None`: the
/// null device).
fn repair(dir: &Path, input: Option<&str>) -> (Option<i32>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rarfast"))
        .args(["r", "inner.rar"])
        .current_dir(dir)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = input {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    let done = child.wait_with_output().unwrap();
    (
        done.status.code(),
        String::from_utf8_lossy(&done.stdout).into_owned(),
        String::from_utf8_lossy(&done.stderr).into_owned(),
    )
}

const OLD: &[u8] = b"old\n";

#[test]
fn q_ends_the_run_with_255_and_keeps_the_file() {
    let dir = work("q");
    std::fs::write(dir.join("fixed.inner.rar"), OLD).unwrap();
    let (code, stdout, stderr) = repair(&dir, Some("q\n"));
    let kept = std::fs::read(dir.join("fixed.inner.rar")).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(255), "{stdout}{stderr}");
    assert!(stdout.contains("Program aborted"), "{stdout}");
    assert!(!stdout.contains("Done"), "{stdout}");
    assert!(kept == OLD);
}

#[test]
fn a_line_that_is_no_answer_asks_again() {
    let dir = work("again");
    std::fs::write(dir.join("fixed.inner.rar"), OLD).unwrap();
    let (code, stdout, stderr) = repair(&dir, Some("zz\nn\n"));
    let kept = std::fs::read(dir.join("fixed.inner.rar")).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert_eq!(stderr.matches("[Q]uit").count(), 2, "{stderr}");
    assert!(kept == OLD);
}

#[test]
fn r_writes_under_the_name_typed() {
    let dir = work("rename");
    std::fs::write(dir.join("fixed.inner.rar"), OLD).unwrap();
    let (code, stdout, stderr) = repair(&dir, Some("r\nnew.rar\n"));
    let kept = std::fs::read(dir.join("fixed.inner.rar")).unwrap();
    let made = std::fs::metadata(dir.join("new.rar")).map(|meta| meta.len());
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(stdout.contains("Building new.rar"), "{stdout}");
    assert!(kept == OLD);
    assert!(made.is_ok_and(|len| len > 0), "new.rar was not written");
}

#[test]
fn a_link_that_leads_nowhere_is_asked_about() {
    let dir = work("dangling");
    std::os::unix::fs::symlink("nowhere/target", dir.join("fixed.inner.rar")).unwrap();
    let (code, stdout, stderr) = repair(&dir, None);
    let still_link = std::fs::symlink_metadata(dir.join("fixed.inner.rar"))
        .is_ok_and(|meta| meta.file_type().is_symlink());
    let _ = std::fs::remove_dir_all(&dir);
    // Nobody can answer: the question's own end, exit 12, nothing written.
    assert_eq!(code, Some(12), "{stdout}{stderr}");
    assert!(stderr.contains("Overwrite fixed.inner.rar?"), "{stderr}");
    assert!(still_link, "the link was replaced unasked");
}

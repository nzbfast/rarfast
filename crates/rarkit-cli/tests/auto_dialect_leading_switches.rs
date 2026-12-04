//! Under its own name `rarfast` finds the command word past any switches
//! that come before it, as the parsers do and as rar 7.23 does (measured
//! 11 Nov 2026: `rar -y a arc.rar f.txt`, `rar -idq a ...` and `rar -- a
//! ...` all create the archive, exit 0). Until then only the first
//! argument was looked at, so `rarfast -y a arc.rar f.txt` went to the
//! reading dialect, printed its usage and exited 7, and `-y d` and `-idq
//! d` never reached the creator. A read command behind switches still
//! reads. One process at a time over a file of 100 bytes.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn run(dir: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let done = Command::new(env!("CARGO_BIN_EXE_rarfast"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        done.status.code(),
        String::from_utf8_lossy(&done.stdout).into_owned(),
        String::from_utf8_lossy(&done.stderr).into_owned(),
    )
}

fn work(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rarfast-auto-lead-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("f.txt"), vec![b'f'; 100]).unwrap();
    std::fs::write(dir.join("g.txt"), vec![b'g'; 100]).unwrap();
    dir
}

#[test]
fn a_creator_command_behind_switches_creates() {
    for lead in [
        &["-y"][..],
        &["-idq"],
        &["--"],
        &["-y", "-idq"],
        &["-m0", "--"],
    ] {
        let dir = work(&lead.join("").replace('-', "_"));
        let mut args = lead.to_vec();
        args.extend(["a", "arc.rar", "f.txt", "g.txt"]);
        let (code, stdout, stderr) = run(&dir, &args);
        let made = dir.join("arc.rar").exists();
        // And an edit command behind switches edits.
        let mut delete = lead.to_vec();
        delete.extend(["d", "arc.rar", "g.txt"]);
        let (deleted, _, delete_err) = run(&dir, &delete);
        let (_, listed, _) = run(&dir, &["lb", "arc.rar"]);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, Some(0), "{lead:?}: {stdout}{stderr}");
        assert!(made, "{lead:?}: no archive");
        assert_eq!(deleted, Some(0), "{lead:?} d: {delete_err}");
        assert_eq!(listed, "f.txt\n", "{lead:?}");
    }
}

#[test]
fn a_read_command_behind_switches_still_reads() {
    let dir = work("read");
    let (code, _, stderr) = run(&dir, &["a", "-idq", "arc.rar", "f.txt"]);
    assert_eq!(code, Some(0), "{stderr}");
    // (`-idq` silences `lb` in the reference too, so it is not one of
    // these.)
    for lead in [&["-y"][..], &["--"], &["-y", "--"]] {
        let mut args = lead.to_vec();
        args.extend(["lb", "arc.rar"]);
        let (code, stdout, stderr) = run(&dir, &args);
        assert_eq!(code, Some(0), "{lead:?}: {stderr}");
        assert_eq!(stdout, "f.txt\n", "{lead:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

//! `rarfast rv` over a recovery volume that is already there asks the
//! tool's one overwrite question before it writes anything, and keeps the
//! old file on any answer but yes. Measured on rar 7.23, 11 Nov 2026,
//! over `arc.part1.rev` already standing: `rv1 -o-` prints `Program
//! aborted`, exits 255 and keeps it; `rv1` with standing input at its end
//! asks, exits 12 and keeps it; answered `n` it exits 255 and keeps it.
//! Until then rarfast replaced it unasked under every switch.
//! One process at a time, a few hundred KiB.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Seeded bytes that do not compress.
fn noise(seed: u32, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

fn run(dir: &Path, args: &[&str], input: Option<&str>) -> (Option<i32>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rarfast"))
        .args(args)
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

const OLD: &[u8] = b"an older recovery volume\n";

/// A three-volume set with an old `arc.part1.rev` beside it.
fn a_set(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("rarfast-rv-question-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("f.bin"), noise(3, 300_000)).unwrap();
    let (code, _, stderr) = run(
        &dir,
        &["a", "-idq", "-m0", "-v120k", "arc.rar", "f.bin"],
        None,
    );
    assert_eq!(code, Some(0), "{stderr}");
    std::fs::write(dir.join("arc.part1.rev"), OLD).unwrap();
    dir
}

#[test]
fn an_answer_other_than_yes_keeps_the_old_file_and_ends_the_run() {
    for (switches, input, exit) in [
        (&["-o-"][..], None, 255),
        (&[], None, 12),
        (&[], Some("n\n"), 255),
        (&[], Some("q\n"), 255),
    ] {
        let dir = a_set(&format!(
            "{}{}",
            switches.join(""),
            input.map_or(0, str::len)
        ));
        let mut args = vec!["rv1"];
        args.extend(switches);
        args.push("arc.part1.rar");
        let (code, stdout, stderr) = run(&dir, &args, input);
        let kept = std::fs::read(dir.join("arc.part1.rev")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, Some(exit), "{args:?} {input:?}: {stdout}{stderr}");
        assert!(kept == OLD, "{args:?} {input:?}: the old .rev was replaced");
        assert!(
            stdout.contains("Program aborted"),
            "{args:?} {input:?}: {stdout}"
        );
        assert!(!stdout.contains("Creating"), "{args:?} {input:?}: {stdout}");
    }
}

#[test]
fn yes_replaces_it() {
    for (switches, input) in [(&[][..], Some("y\n")), (&["-o+"], None), (&["-y"], None)] {
        let dir = a_set(&format!("yes{}", switches.join("")));
        let mut args = vec!["rv1"];
        args.extend(switches);
        args.push("arc.part1.rar");
        let (code, stdout, stderr) = run(&dir, &args, input);
        let now = std::fs::read(dir.join("arc.part1.rev")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, Some(0), "{args:?}: {stdout}{stderr}");
        assert!(now.starts_with(b"Rar!\x1a"), "{args:?}: not replaced");
    }
}

#[test]
fn rename_writes_the_row_under_the_name_typed() {
    let dir = a_set("rename");
    let (code, stdout, stderr) = run(&dir, &["rv1", "arc.part1.rar"], Some("r\nother.rev\n"));
    let kept = std::fs::read(dir.join("arc.part1.rev")).unwrap();
    let made = std::fs::read(dir.join("other.rev")).ok();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(kept == OLD);
    assert!(
        made.is_some_and(|bytes| bytes.starts_with(b"Rar!\x1a")),
        "{stdout}{stderr}"
    );
    assert!(stdout.contains("Creating other.rev"), "{stdout}");
}

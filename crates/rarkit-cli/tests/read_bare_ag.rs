//! A bare `-ag` on a read command names the archive as `a -ag` would name
//! it at that moment: SPEC-CLI 15.3 G1.
//!
//! Measured on unrar and rar 7.23 for macOS arm64 (G1): `unrar t -ag
//! e.rar` looks for `e<YYYYMMDDHHMMSS>.rar`, `Cannot open` it and the
//! system's reason on standard error, exit 10, for `t`, `l`, `lb`, `x`,
//! `e`, `p` and `v`, and `rar t` the same; an archive made by `rar a -ag
//! e.rar` in the same second is the one read; `noext` is read as
//! `noext<stamp>.rar`. Before this the switch was read and ignored on the
//! read side under the `unrar` name and rarfast's own, so `e.rar` itself
//! was opened.

#[path = "support/exe_copy.rs"]
mod exe_copy;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn work(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rarfast-read-ag-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(exe: &Path, dir: &Path, args: &[&str]) -> Output {
    exe_copy::output_of(
        Command::new(exe)
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::null()),
    )
    .unwrap_or_else(|err| panic!("{} could not be run: {err}", exe.display()))
}

/// Whether `text` holds `Cannot open <stem><14 digits>.rar`.
fn names_stamped(text: &str, stem: &str) -> bool {
    let lead = format!("Cannot open {stem}");
    text.match_indices(&lead).any(|(at, _)| {
        let rest = &text[at + lead.len()..];
        rest.len() >= 18
            && rest.as_bytes()[..14].iter().all(u8::is_ascii_digit)
            && rest[14..].starts_with(".rar")
    })
}

/// A plain `e.rar` stands beside the stamped name, so a run that ignores
/// the switch opens it and passes: the stamped name is not there, exit 10.
#[test]
fn a_bare_ag_opens_the_stamped_name() {
    let dir = work("missing");
    std::fs::write(dir.join("f.txt"), b"bytes\n").unwrap();
    let made = run(
        &exe_copy::rarfast(),
        &dir,
        &["a", "-idq", "-m0", "e.rar", "f.txt"],
    );
    assert_eq!(made.status.code(), Some(0), "e.rar: {made:?}");
    let unrar = exe_copy::tool_named(&dir, "unrar");
    exe_copy::copy_executable(&exe_copy::rarfast(), &unrar);
    let rar = exe_copy::tool_named(&dir, "rar");
    exe_copy::copy_executable(&exe_copy::rarfast(), &rar);
    let tools = [
        (
            "rarfast",
            exe_copy::rarfast(),
            &["t", "l", "lb", "x", "e", "p", "v"][..],
        ),
        ("unrar", unrar, &["t", "l", "lb", "x", "e", "p", "v"][..]),
        ("rar", rar, &["t"][..]),
    ];
    for (tool, exe, commands) in &tools {
        for command in *commands {
            let row = format!("{tool} {command} -ag e.rar");
            let out = run(exe, &dir, &[command, "-ag", "e.rar"]);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(
                out.status.code(),
                Some(10),
                "{row}: exit; stdout {:?} stderr {stderr:?}",
                String::from_utf8_lossy(&out.stdout)
            );
            assert!(names_stamped(&stderr, "e"), "{row}: stderr {stderr:?}");
        }
    }
    let out = run(&exe_copy::rarfast(), &dir, &["t", "-ag", "noext"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(10),
        "t -ag noext: stderr {stderr:?}"
    );
    assert!(
        names_stamped(&stderr, "noext"),
        "t -ag noext: stderr {stderr:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An archive made with `a -ag` is read by `t -ag` in the same second
/// (`ag-read-made-with-ag`). A second may turn between the two runs, so
/// the pair is tried a few times, each in a fresh directory.
#[test]
fn an_archive_made_with_ag_is_read_with_ag() {
    let base = work("made");
    let mut last = None;
    for attempt in 0..5 {
        let dir = base.join(attempt.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f.txt"), b"bytes\n").unwrap();
        let made = run(
            &exe_copy::rarfast(),
            &dir,
            &["a", "-idq", "-m0", "-ag", "e.rar", "f.txt"],
        );
        assert_eq!(made.status.code(), Some(0), "a -ag: {made:?}");
        let out = run(&exe_copy::rarfast(), &dir, &["t", "-ag", "e.rar"]);
        if out.status.code() == Some(0) {
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        last = Some(out);
    }
    panic!("t -ag never read the archive a -ag made: {last:?}");
}

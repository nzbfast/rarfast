//! `rn` with an argument that ends in `/` (or whose last part is `.` or
//! `..`) is refused, exit 2, nothing written (SPEC-CLI 11.4 point 5, the
//! holding rule on B8), WHEREVER the argument stands. Until 11 Nov 2026 a
//! LAST such argument was taken off the command line as a destination
//! before `rn` saw it (`rn arc.rar a.txt q/` renamed nothing and said
//! `Done`, exit 0), and one standing as the mask of a pair was not looked
//! at. One process at a time over two files of a few bytes.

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

fn work() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rarfast-rn-no-name-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.txt"), b"a\n").unwrap();
    std::fs::write(dir.join("b.txt"), b"b\n").unwrap();
    let (code, _, stderr) = run(&dir, &["a", "-idq", "arc.rar", "a.txt", "b.txt"]);
    assert_eq!(code, Some(0), "{stderr}");
    dir
}

#[test]
fn an_argument_that_is_no_name_refuses_the_command() {
    let dir = work();
    let before = std::fs::read(dir.join("arc.rar")).unwrap();
    for args in [
        &["rn", "arc.rar", "a.txt", "q/"][..],
        &["rn", "arc.rar", "q/", "a.txt"],
        &["rn", "arc.rar", "a.txt", "z.txt", "b.txt", "q/"],
        &["rn", "arc.rar", "a.txt", "."],
        &["rn", "arc.rar", "..", "z.txt"],
    ] {
        let (code, stdout, stderr) = run(&dir, args);
        assert_eq!(code, Some(2), "{args:?}: {stdout}{stderr}");
        assert!(
            std::fs::read(dir.join("arc.rar")).unwrap() == before,
            "{args:?}: the archive changed"
        );
    }
    // A plain pair still renames.
    let (code, stdout, stderr) = run(&dir, &["rn", "arc.rar", "a.txt", "z.txt"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert_eq!(run(&dir, &["lb", "arc.rar"]).1, "z.txt\nb.txt\n");
    let _ = std::fs::remove_dir_all(&dir);
}

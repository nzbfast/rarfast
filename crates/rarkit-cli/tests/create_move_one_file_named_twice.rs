//! `m` (and `-df`, `-dw`) over one file named twice in two spellings
//! (`a/f.txt ./a/f.txt`). Both are archived, as rar 7.23 stores them
//! (`select::dedupe` keeps the paths as walked); the file is then deleted
//! ONCE and the run is clean. Measured on rar 7.23, 11 Nov 2026: two
//! members, the file gone, exit 0. Until then rarfast's second delete
//! found nothing there and the run ended `Cannot delete`, exit 1.
//! One process at a time over one file of a few bytes.

use std::path::Path;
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

#[test]
fn a_file_named_twice_is_archived_twice_and_deleted_once() {
    for command in [&["m"][..], &["a", "-df"], &["a", "-dw"]] {
        let dir = std::env::temp_dir().join(format!(
            "rarfast-named-twice-{}-{}",
            std::process::id(),
            command.join("")
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("a")).unwrap();
        std::fs::write(dir.join("a/f.txt"), b"once\n").unwrap();
        let mut args = command.to_vec();
        args.extend(["-idq", "arc.rar", "a/f.txt", "./a/f.txt"]);
        let (code, stdout, stderr) = run(&dir, &args);
        let gone = !dir.join("a/f.txt").exists();
        let (_, listed, _) = run(&dir, &["lb", "arc.rar"]);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, Some(0), "{command:?}: {stdout}{stderr}");
        assert!(gone, "{command:?}: the file was kept");
        // On Windows a listing prints the separator inside a name as a
        // backslash (SPEC-CLI 9.8).
        let name = format!("a{}f.txt", std::path::MAIN_SEPARATOR);
        assert_eq!(listed, format!("{name}\n{name}\n"), "{command:?}");
        assert!(!stderr.contains("Cannot delete"), "{command:?}: {stderr}");
    }
}

//! `-sm<size>` with a fraction leaves the files under it where they are.
//!
//! rar 7.23 reads `-sm1.5m` as 1.5 MiB (measured 11 Nov 2026 over files
//! of 100 and 1,600,000 bytes: only the second is archived). rarkit read
//! it as one byte, so `m -sm1.5m`, `a -df -sm1.5m` and `a -dw -sm1.5m`
//! archived the small file too and then deleted (or wiped) it, exit 0.
//! One process at a time over two files, a few MiB.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn run(dir: &Path, args: &[&str]) -> (Option<i32>, String) {
    let done = Command::new(env!("CARGO_BIN_EXE_rarfast"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        done.status.code(),
        String::from_utf8_lossy(&done.stderr).into_owned(),
    )
}

fn work(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("rarfast-sm-fraction-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("small.txt"), vec![b's'; 100]).unwrap();
    std::fs::write(dir.join("large.bin"), vec![b'l'; 1_600_000]).unwrap();
    dir
}

#[test]
fn a_fractional_floor_keeps_the_files_below_it() {
    for command in [&["m"][..], &["a", "-df"], &["a", "-dw"]] {
        for floor in ["-sm1.5m", "-sm1.m", "-sm0.5m"] {
            let tag = format!("{}{floor}", command.join(""));
            let dir = work(&tag);
            let mut args = command.to_vec();
            args.extend(["-idq", "-m0", floor, "arc.rar", "small.txt", "large.bin"]);
            let (code, stderr) = run(&dir, &args);
            let small = std::fs::read(dir.join("small.txt")).ok();
            let large_gone = !dir.join("large.bin").exists();
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(code, Some(0), "{command:?} {floor}: {stderr}");
            assert_eq!(
                small,
                Some(vec![b's'; 100]),
                "{command:?} {floor}: the file under the floor was taken ({stderr:?})"
            );
            assert!(
                large_gone,
                "{command:?} {floor}: the file over the floor was kept"
            );
        }
    }
}

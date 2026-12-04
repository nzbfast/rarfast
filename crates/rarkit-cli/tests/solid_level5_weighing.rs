//! A solid `-m5` archive of files of a megabyte and more through `rarfast`
//! (SPEC-H3 8.1, "A SOLID RUN TAKES THE CLASS THAT MOST OF ITS BYTES
//! TAKE"): the run is weighed from the heads of its members before its
//! first byte, so files after the first are read ahead of their turn.
//! `rarfast` hands the library files it may LOOK at only away from their
//! start, and the first build of the weighing read such a file's head and
//! sought back, which the file refused: every such archive failed with
//! "the caller's own code failed: unsupported". Each archive here is
//! written, tested and extracted back to its files' bytes.

use std::path::{Path, PathBuf};
use std::process::Command;

fn rarfast() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rarfast"))
}

fn work(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rarfast-solid-weighing-{}-{tag}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One of the class-reading vectors (`specs/vectors-H/h3-class-reading`).
fn vector(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../specs/vectors-H/h3-class-reading/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn run(dir: &Path, args: &[&str]) {
    let out = Command::new(rarfast())
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "rarfast {args:?}: {out:?}");
}

#[test]
fn a_solid_level_5_archive_of_large_files_is_written_and_reads_back() {
    // Tree-class text first, then chains-class members: the shape whose
    // later heads are read before the first member is encoded.
    let files = [
        ("a_lines.bin", vector("e-lines.bin")),
        ("b_period.bin", vector("d-short-period.bin")),
        ("c_blocks.bin", vector("f-blocks.bin")),
        ("d_long.bin", vector("c-long-period.bin")),
    ];
    for width in [None, Some("-mt1"), Some("-mt4")] {
        let dir = work(width.unwrap_or("default").trim_start_matches('-'));
        let set = dir.join("set");
        std::fs::create_dir_all(&set).unwrap();
        for (name, bytes) in &files {
            std::fs::write(set.join(name), bytes).unwrap();
        }
        let mut create = vec!["a", "-idq", "-ma5", "-m5", "-s"];
        create.extend(width);
        create.extend(["out.rar", "set"]);
        run(&dir, &create);
        run(&dir, &["t", "-idq", "out.rar"]);
        let back = dir.join("back");
        std::fs::create_dir_all(&back).unwrap();
        run(&dir, &["x", "-idq", "-o+", "out.rar", "back/"]);
        for (name, bytes) in &files {
            let got = std::fs::read(back.join("set").join(name)).unwrap();
            assert!(&got == bytes, "{width:?}: {name} reads back");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

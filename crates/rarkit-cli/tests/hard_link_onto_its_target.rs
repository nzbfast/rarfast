//! A hard link member whose output path IS the file this run wrote for its
//! target is already satisfied: the bytes stay and the link is reported OK.
//!
//! **The fault.** Found by a review on 9 Nov 2026: over
//! an archive of `dir1/data.bin` and a hard link `dir2/data.bin` to it,
//! `rarfast e -y` flattens both onto `data.bin`. It printed `data.bin ...
//! OK` for the file, then, for the link, REMOVED the name it was about to
//! link from (the one file it had just written) and failed `Cannot create
//! hard link data.bin`, exit 9, the destination EMPTY. The same at `-mt1`,
//! `-mt4` and `-o+`; and on a case-insensitive volume `x` over a file
//! `dir1/data.bin` and a hard link `dir1/DATA.BIN` to it, two names of one
//! file there.
//!
//! **The rule** (decided 9 Nov 2026, beside spec F 3.8.4): a hard
//! link whose output path is the file this run wrote for its target,
//! compared by file identity (device and inode) and not by name, is
//! already satisfied: keep the bytes, report the link OK, never unlink. A
//! file copy member had the same check already (spec F 3.8.5).
//!
//! **Fixtures** (`tests/hard-link-onto-target/`), made with reference
//! `rar` 7.23 (Homebrew, macOS arm64, 9 Nov 2026) over 16,384 bytes of
//! `(i * 7 + 3) % 251` for `i` from 0, with `dir2/data.bin` a hard link
//! (`ln`) to `dir1/data.bin`:
//!
//! - `hl.rar`: `rar a -m0 -oh hl.rar dir1/data.bin dir2/data.bin`, a file
//!   and a hard link member naming it;
//! - `hl-case.rar`: a copy of it after `rar rn hl-case.rar dir2/data.bin
//!   dir1/DATA.BIN`; `unrar lt` shows the link's target still
//!   `dir1/data.bin`.
//!
//! Reference unrar 7.23 over `hl.rar`, `e -y`: the same two lines as
//! rarfast before the fix (`You need to unpack the link target first` as
//! the reason), exit 9, the destination empty. The rule parts from it.

#[path = "support/exe_copy.rs"]
mod exe_copy;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/hard-link-onto-target")
        .join(name)
}

/// The bytes the archived file holds.
fn data() -> Vec<u8> {
    (0..16_384_u32).map(|i| ((i * 7 + 3) % 251) as u8).collect()
}

fn work(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rarfast-hl-self-{}-{tag}", std::process::id()));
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

/// rarfast under its own name and as `unrar`.
fn tools(dir: &Path) -> [(&'static str, PathBuf); 2] {
    let unrar = exe_copy::tool_named(dir, "unrar");
    exe_copy::copy_executable(&exe_copy::rarfast(), &unrar);
    [("rarfast", exe_copy::rarfast()), ("unrar", unrar)]
}

/// The run succeeded, reported both members OK, and left `file` holding
/// the archived bytes.
fn assert_kept(row: &str, out: &Output, file: &Path) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{row}: exit; stdout {stdout:?} stderr {stderr:?}"
    );
    assert!(
        !stderr.contains("Cannot create hard link"),
        "{row}: the link failed; stderr {stderr:?}"
    );
    let oks = stdout
        .lines()
        .filter(|line| line.starts_with("Extracting  ") && line.trim_end().ends_with("OK"))
        .count();
    assert_eq!(oks, 2, "{row}: both members OK; stdout {stdout:?}");
    assert!(
        std::fs::read(file).ok() == Some(data()),
        "{row}: {} does not hold the archived bytes",
        file.display()
    );
}

/// `e` flattens the file and its link onto one name, at every width and
/// under both overwrite switches.
#[test]
fn a_flattened_link_onto_its_own_target_keeps_the_file() {
    let base = work("e");
    let tools = tools(&base);
    let forms: [&[&str]; 5] = [
        &["-y", "-mt1"],
        &["-y"],
        &["-y", "-mt4"],
        &["-o+"],
        &["-o+", "-mt4"],
    ];
    for (tool, exe) in &tools {
        for form in forms {
            let row = format!("{tool} e {}", form.join(" "));
            let dir = base.join(format!("{tool}{}", form.join("")));
            std::fs::create_dir_all(&dir).unwrap();
            let archive = fixture("hl.rar");
            let mut args = vec!["e"];
            args.extend(form);
            args.push(archive.to_str().unwrap());
            let out = run(exe, &dir, &args);
            assert_kept(&row, &out, &dir.join("data.bin"));
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// `x` keeps the two names apart, and they are one file: the ordinary
/// hard link is not changed by the rule.
#[test]
fn a_link_under_its_own_name_is_still_a_hard_link() {
    let dir = work("x");
    let out = run(
        &exe_copy::rarfast(),
        &dir,
        &["x", "-y", fixture("hl.rar").to_str().unwrap()],
    );
    assert_kept("x -y", &out, &dir.join("dir2/data.bin"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let a = std::fs::metadata(dir.join("dir1/data.bin")).unwrap();
        let b = std::fs::metadata(dir.join("dir2/data.bin")).unwrap();
        assert_eq!(
            (a.dev(), a.ino()),
            (b.dev(), b.ino()),
            "x -y: two files, not one"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// On a case-insensitive volume `dir1/DATA.BIN` is `dir1/data.bin`.
/// Skipped where the volume tells the two names apart.
#[test]
fn a_link_differing_by_case_on_a_case_insensitive_volume() {
    let base = work("case");
    std::fs::write(base.join("case-probe"), b"").unwrap();
    if !base.join("CASE-PROBE").exists() {
        eprintln!("skipped: {} is case-sensitive", base.display());
        let _ = std::fs::remove_dir_all(&base);
        return;
    }
    let tools = tools(&base);
    let forms: [&[&str]; 4] = [&["-y", "-mt1"], &["-y"], &["-y", "-mt4"], &["-o+"]];
    for (tool, exe) in &tools {
        for form in forms {
            let row = format!("{tool} x {}", form.join(" "));
            let dir = base.join(format!("{tool}{}", form.join("")));
            std::fs::create_dir_all(&dir).unwrap();
            let archive = fixture("hl-case.rar");
            let mut args = vec!["x"];
            args.extend(form);
            args.push(archive.to_str().unwrap());
            let out = run(exe, &dir, &args);
            assert_kept(&row, &out, &dir.join("dir1/data.bin"));
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}

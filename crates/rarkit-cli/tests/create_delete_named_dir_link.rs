//! Nothing is deleted or wiped through a directory link at or below the
//! folder the command runs in (SPEC-CLI section 8, K3 and K4; the
//! owner's rule of 27 Oct 2026), however the path behind it was named:
//! the link itself (`tree/dirlink`, `tree/dirlink/`), a mask through it
//! (`tree/dirlink/*`) or one file through it (`tree/dirlink/one.bin`).
//! What lies behind the link is archived and left; the link is removed
//! as a link, and the run says so in its one line. A linked folder ABOVE
//! the run (`/tmp` on macOS) is an ordinary path and is never refused.
//!
//! On 471661fda `a -df -r arc.rar tree/dirlink/` deleted every file
//! behind the link and answered 0 with nothing said; on 37f777cbc the
//! mask and the one-file forms still did.
//!
//! No case reaches past the one directory made for it: the "outside"
//! directory lies inside it, beside the tree. Each run is `-mt2` over a
//! few files of a few bytes: a pool two threads wide and a few KiB of
//! memory.

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const BYTES: &[u8] = b"KNOWN-BYTES-0123456789abcdef\n";

/// The one line a run prints when it left a link's target in place.
const LEFT: &str = "left in place";

fn work(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rarfast-delete-named-dir-link-{}-{tag}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `tree/dirlink` leads to `outside`, a directory beside the tree holding
/// a file and a subdirectory with a second.
fn tree_with_a_directory_link(tag: &str) -> PathBuf {
    let dir = work(tag);
    std::fs::create_dir_all(dir.join("tree")).unwrap();
    std::fs::create_dir_all(dir.join("outside/sub")).unwrap();
    std::fs::write(dir.join("tree/own.bin"), BYTES).unwrap();
    std::fs::write(dir.join("outside/one.bin"), BYTES).unwrap();
    std::fs::write(dir.join("outside/sub/three.bin"), b"three\n").unwrap();
    std::os::unix::fs::symlink("../outside", dir.join("tree/dirlink")).unwrap();
    dir
}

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

fn gone(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_err()
}

/// Every way of naming what lies behind `tree/dirlink`, under `-df` and
/// `m`: nothing behind the link is deleted, the link is removed as a
/// link, and the one line is said once.
#[test]
fn nothing_behind_a_directory_link_is_deleted_however_it_is_named() {
    for command in [&["a", "-df"][..], &["m"]] {
        for name in ["dirlink", "dirlink/", "dirlink/*", "dirlink/one.bin"] {
            let tag = format!("{}{}", command.join(""), name.replace(['/', '*', '.'], "_"));
            let dir = tree_with_a_directory_link(&tag);
            let named = format!("tree/{name}");
            let mut args = command.to_vec();
            args.extend(["-r", "-idq", "-mt2", "arc.rar", &named]);
            let (code, stderr) = run(&dir, &args);
            let behind = [
                std::fs::read(dir.join("outside/one.bin")).ok(),
                std::fs::read(dir.join("outside/sub/three.bin")).ok(),
            ];
            let link_gone = gone(&dir.join("tree/dirlink"));
            let own = std::fs::read(dir.join("tree/own.bin")).ok();
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(code, Some(0), "{command:?} {name}: {stderr}");
            assert_eq!(
                behind,
                [Some(BYTES.to_vec()), Some(b"three\n".to_vec())],
                "{command:?} {name}: a file behind the link was deleted ({stderr:?})"
            );
            assert!(link_gone, "{command:?} {name}: the link was left");
            assert_eq!(
                own,
                Some(BYTES.to_vec()),
                "{command:?} {name}: a file the run did not name was deleted"
            );
            assert_eq!(
                stderr.matches(LEFT).count(),
                1,
                "{command:?} {name}: the one line: {stderr:?}"
            );
        }
    }
}

/// The control: the command runs under a LEADING linked folder (`top`, a
/// link to `real`), as a run under `/tmp` does on macOS. A file named
/// below it, and one named by an absolute path spelled through it, are
/// ordinary paths and are deleted; nothing is said of a link.
#[test]
fn a_linked_folder_above_the_run_is_an_ordinary_path() {
    let dir = work("above");
    std::fs::create_dir_all(dir.join("real/tree")).unwrap();
    std::fs::write(dir.join("real/tree/a.bin"), BYTES).unwrap();
    std::fs::write(dir.join("real/tree/b.bin"), BYTES).unwrap();
    std::os::unix::fs::symlink("real", dir.join("top")).unwrap();
    let through = dir.join("top/tree/b.bin");
    let through = through.to_str().unwrap();
    let (code, stderr) = run(
        &dir.join("top"),
        &["a", "-df", "-idq", "-mt2", "arc.rar", "tree/a.bin", through],
    );
    let left = [
        dir.join("real/tree/a.bin").exists(),
        dir.join("real/tree/b.bin").exists(),
    ];
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        left,
        [false, false],
        "a file under the run was kept: {stderr:?}"
    );
    assert!(!stderr.contains(LEFT), "{stderr:?}");
}

/// An ordinary `-df -r` with no link anywhere deletes the whole tree.
#[test]
fn an_ordinary_delete_still_deletes() {
    let dir = work("plain");
    std::fs::create_dir_all(dir.join("tree/sub")).unwrap();
    std::fs::write(dir.join("tree/a.bin"), BYTES).unwrap();
    std::fs::write(dir.join("tree/sub/b.bin"), BYTES).unwrap();
    let (code, stderr) = run(&dir, &["a", "-df", "-r", "-idq", "-mt2", "arc.rar", "tree"]);
    let tree_gone = gone(&dir.join("tree"));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(tree_gone, "the tree was left: {stderr:?}");
    assert_eq!(stderr, "");
}

/// `tree/link` leads to `outside`, which holds `victim`; `sub` is a real
/// directory beside the tree.
fn a_link_and_a_real_directory(tag: &str) -> PathBuf {
    let dir = work(tag);
    std::fs::create_dir_all(dir.join("tree")).unwrap();
    std::fs::create_dir_all(dir.join("outside")).unwrap();
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("tree/own.bin"), BYTES).unwrap();
    std::fs::write(dir.join("outside/victim"), BYTES).unwrap();
    std::os::unix::fs::symlink("../outside", dir.join("tree/link")).unwrap();
    dir
}

/// The spellings of `tree/link/victim` that are not the plain one: through
/// a real directory and back (`..`), and absolute. The run's folder is a
/// temporary one, which on macOS lies under `/var`, itself a link to
/// `/private/var`: the absolute spellings go through that system link,
/// and the folder the system says the run is in does not.
fn spellings(dir: &Path, below: &str) -> Vec<String> {
    let absolute = dir.to_str().unwrap();
    let real = std::fs::canonicalize(dir).unwrap();
    let real = real.to_str().unwrap();
    let mut all = vec![
        format!("sub/../{below}"),
        format!("./sub/../{below}"),
        format!("{absolute}/{below}"),
        format!("{absolute}/sub/../{below}"),
        format!("{real}/sub/../{below}"),
    ];
    // Up out of the run and back in by its own name.
    let name = dir.file_name().unwrap().to_str().unwrap();
    all.push(format!("../{name}/sub/../{below}"));
    all
}

/// SPEC-CLI 8.2 K1 to K4 however the path through the link is spelled:
/// `m`, `mf`, `a -df` and `a -dw` over `tree/link/victim` named through
/// `..` or by an absolute path archive the file and keep `outside/victim`
/// with its bytes, say the one line, and remove the link (but `mf`, which
/// leaves every directory). Reproduced 11 Nov 2026: `m ...
/// sub/../tree/link/victim` deleted `outside/victim`, left the link, said
/// nothing and exited 0.
#[test]
fn a_path_through_a_directory_link_is_protected_however_it_is_spelled() {
    for command in [&["m"][..], &["mf"], &["a", "-df"], &["a", "-dw"]] {
        let probe = work("spell-probe");
        let spelled = spellings(&probe, "tree/link/victim");
        let _ = std::fs::remove_dir_all(&probe);
        for (at, _) in spelled.iter().enumerate() {
            let tag = format!("spell-{}-{at}", command.join(""));
            let dir = a_link_and_a_real_directory(&tag);
            let named = &spellings(&dir, "tree/link/victim")[at];
            let mut args = command.to_vec();
            args.extend(["-m0", "-idq", "-mt2", "-y", "arc.rar", named.as_str()]);
            let (code, stderr) = run(&dir, &args);
            let victim = std::fs::read(dir.join("outside/victim")).ok();
            let link_gone = gone(&dir.join("tree/link"));
            let archived = std::fs::metadata(dir.join("arc.rar")).is_ok();
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(code, Some(0), "{command:?} {named}: {stderr}");
            assert!(archived, "{command:?} {named}: no archive");
            assert_eq!(
                victim,
                Some(BYTES.to_vec()),
                "{command:?} {named}: the file behind the link was deleted or wiped ({stderr:?})"
            );
            assert_eq!(
                link_gone,
                command != ["mf"],
                "{command:?} {named}: the link ({stderr:?})"
            );
            assert_eq!(
                stderr.matches(LEFT).count(),
                1,
                "{command:?} {named}: the one line: {stderr:?}"
            );
        }
    }
}

/// The control for the spellings above: a REAL file reached through `..`
/// or by an absolute path is an ordinary path of the run and is deleted,
/// with nothing said of a link.
#[test]
fn a_real_file_spelled_through_parent_or_absolute_is_still_deleted() {
    for command in [&["m"][..], &["a", "-df"], &["a", "-dw"]] {
        let probe = work("real-probe");
        let count = spellings(&probe, "tree/own.bin").len();
        let _ = std::fs::remove_dir_all(&probe);
        for at in 0..count {
            let tag = format!("real-{}-{at}", command.join(""));
            let dir = a_link_and_a_real_directory(&tag);
            let named = &spellings(&dir, "tree/own.bin")[at];
            let mut args = command.to_vec();
            args.extend(["-m0", "-idq", "-mt2", "-y", "arc.rar", named.as_str()]);
            let (code, stderr) = run(&dir, &args);
            let own_gone = gone(&dir.join("tree/own.bin"));
            let victim = std::fs::read(dir.join("outside/victim")).ok();
            let link_kept = !gone(&dir.join("tree/link"));
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(code, Some(0), "{command:?} {named}: {stderr}");
            assert!(
                own_gone,
                "{command:?} {named}: the file was kept ({stderr:?})"
            );
            assert_eq!(victim, Some(BYTES.to_vec()), "{command:?} {named}");
            assert!(
                link_kept,
                "{command:?} {named}: a link the run did not reach"
            );
            assert!(!stderr.contains(LEFT), "{command:?} {named}: {stderr:?}");
        }
    }
}

/// `tree/link` leads to `outside`, which holds `victim.bin`; `elsewhere`
/// is a folder beside the tree, where the run is.
fn a_link_seen_from_beside(tag: &str) -> PathBuf {
    let dir = work(tag);
    std::fs::create_dir_all(dir.join("tree")).unwrap();
    std::fs::create_dir_all(dir.join("outside")).unwrap();
    std::fs::create_dir_all(dir.join("elsewhere")).unwrap();
    std::fs::write(dir.join("tree/own.bin"), BYTES).unwrap();
    std::fs::write(dir.join("outside/victim.bin"), BYTES).unwrap();
    std::os::unix::fs::symlink("../outside", dir.join("tree/link")).unwrap();
    dir
}

/// SPEC-CLI 8.2 K1, K3 and K4 from a folder that is NOT above the tree:
/// the run is in `elsewhere`, beside `tree`, and names what lies behind
/// `tree/link` by `..` or by an absolute path, as a mask under `-r`, as
/// the link with a trailing slash, and as one file through the link. The
/// file behind the link keeps its bytes, the link is removed (but by
/// `mf`), and the one line is said. Reproduced 19 Nov 2026 (sweep item
/// CLI-2): every one of these wiped or deleted `outside/victim.bin`, left
/// the link, said nothing and answered 0.
#[test]
fn a_directory_link_outside_the_runs_folder_is_protected() {
    for command in [&["m"][..], &["mf"], &["a", "-df"], &["a", "-dw"]] {
        for at in 0..5 {
            let tag = format!("beside-{}-{at}", command.join(""));
            let dir = a_link_seen_from_beside(&tag);
            let real = std::fs::canonicalize(&dir).unwrap();
            let named = match at {
                0 => "../tree/*.bin".to_string(),
                1 => format!("{}/tree/*.bin", dir.to_str().unwrap()),
                2 => format!("{}/tree/*.bin", real.to_str().unwrap()),
                3 => "../tree/link/".to_string(),
                _ => "../tree/link/victim.bin".to_string(),
            };
            let mut args = command.to_vec();
            args.extend(["-r", "-m0", "-idq", "-mt2", "-y", "arc.rar", named.as_str()]);
            let (code, stderr) = run(&dir.join("elsewhere"), &args);
            let victim = std::fs::read(dir.join("outside/victim.bin")).ok();
            let link_gone = gone(&dir.join("tree/link"));
            let archived = std::fs::metadata(dir.join("elsewhere/arc.rar")).is_ok();
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(code, Some(0), "{command:?} {named}: {stderr}");
            assert!(archived, "{command:?} {named}: no archive");
            assert_eq!(
                victim,
                Some(BYTES.to_vec()),
                "{command:?} {named}: the file behind the link was deleted or wiped ({stderr:?})"
            );
            assert_eq!(
                link_gone,
                command != ["mf"],
                "{command:?} {named}: the link ({stderr:?})"
            );
            assert_eq!(
                stderr.matches(LEFT).count(),
                1,
                "{command:?} {named}: the one line: {stderr:?}"
            );
        }
    }
}

/// The control for the case above: a REAL file of the tree named from the
/// folder beside it, by `..` or by an absolute path (on macOS through
/// `/var`, a link in the root of the file system), is deleted, and
/// nothing is said of a link.
#[test]
fn a_real_file_named_from_beside_the_tree_is_still_deleted() {
    for command in [&["m"][..], &["a", "-df"], &["a", "-dw"]] {
        for at in 0..3 {
            let tag = format!("beside-real-{}-{at}", command.join(""));
            let dir = a_link_seen_from_beside(&tag);
            let real = std::fs::canonicalize(&dir).unwrap();
            let named = match at {
                0 => "../tree/own.bin".to_string(),
                1 => format!("{}/tree/own.bin", dir.to_str().unwrap()),
                _ => format!("{}/tree/own.bin", real.to_str().unwrap()),
            };
            let mut args = command.to_vec();
            args.extend(["-m0", "-idq", "-mt2", "-y", "arc.rar", named.as_str()]);
            let (code, stderr) = run(&dir.join("elsewhere"), &args);
            let own_gone = gone(&dir.join("tree/own.bin"));
            let link_kept = !gone(&dir.join("tree/link"));
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(code, Some(0), "{command:?} {named}: {stderr}");
            assert!(own_gone, "{command:?} {named}: kept ({stderr:?})");
            assert!(
                link_kept,
                "{command:?} {named}: a link the run did not reach"
            );
            assert!(!stderr.contains(LEFT), "{command:?} {named}: {stderr:?}");
        }
    }
}

/// A link in the root of the file system is an ordinary part of a path
/// from any folder: the run is in the build's own temporary folder, which
/// is not under the system's, and names a file in the system's temporary
/// folder by its path (on macOS `/var/...`, through `/var`, a link to
/// `/private/var`). The file is deleted and nothing is said of a link.
#[test]
fn a_link_in_the_root_is_an_ordinary_path_from_anywhere() {
    let dir = work("root-link");
    std::fs::write(dir.join("plain.bin"), BYTES).unwrap();
    let run_in = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rarfast-root-link-{}", std::process::id()));
    std::fs::create_dir_all(&run_in).unwrap();
    let archive = dir.join("arc.rar");
    let named = dir.join("plain.bin");
    for command in [&["m"][..], &["a", "-dw"]] {
        std::fs::write(&named, BYTES).unwrap();
        let _ = std::fs::remove_file(&archive);
        let mut args = command.to_vec();
        args.extend([
            "-m0",
            "-idq",
            "-mt2",
            "-y",
            archive.to_str().unwrap(),
            named.to_str().unwrap(),
        ]);
        let (code, stderr) = run(&run_in, &args);
        let kept = named.exists();
        assert_eq!(code, Some(0), "{command:?}: {stderr}");
        assert!(!kept, "{command:?}: the file was kept ({stderr:?})");
        assert!(!stderr.contains(LEFT), "{command:?}: {stderr:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&run_in);
}

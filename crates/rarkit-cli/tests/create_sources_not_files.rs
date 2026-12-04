//! Sources that are not files: a dangling link, a FIFO, a socket.
//! SPEC-CLI 15.4 S1, S2, S4 and S5.
//!
//! Measured on rar 7.23 for macOS arm64 (rows `dangling-*`, `fifo-*`,
//! `socket-*` of `specs/vectors-CLI/sweep-09nov/`), over `src/a.txt`,
//! `src/sub/b.txt` and one more entry in `src`:
//!
//! - S1, a dangling symbolic link met in the walk of `src`: `Cannot open
//!   src/dang` and the system's reason on standard error, the rest
//!   archived, exit 6, with and without `-r`; under `-df` and `m` the
//!   archived files go, the link is left and so is `src`, with `Cannot
//!   delete src`, still exit 6.
//! - S2, the link named as the mask: `Cannot open src/dang`, `WARNING: No
//!   files`, no archive, exit 10.
//! - S4, a FIFO or a socket met in the walk: not stored, nothing said,
//!   exit 0; `-df` and `m` leave it, and `src` with it (`Cannot delete
//!   src`), exit 0.
//! - S5, one named as the mask: `WARNING: No files`, nothing on standard
//!   error, no archive, exit 10. A FIFO is never opened, so the run does
//!   not wait on it.
//!
//! Before this rarfast exited 10 for S1, and stored a FIFO or a socket as
//! an EMPTY file, reported it OK, then deleted it under `-df` and `m`.
//! S3 (`-ol`) is not here: a create refuses `-ol` by name today.

#![cfg(unix)]

#[path = "support/exe_copy.rs"]
mod exe_copy;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// A run that has not ended by then is waiting on a FIFO.
const DEADLINE: Duration = Duration::from_secs(60);

fn work(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rf-nf-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs `exe` in `dir`, standard input closed, killed at [`DEADLINE`].
fn run(exe: &Path, dir: &Path, args: &[&str]) -> Output {
    let mut child = Command::new(exe)
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| panic!("{} could not be run: {err}", exe.display()));
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{args:?} did not end: it waits on something it opened");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Odd {
    Dangling,
    Fifo,
    Socket,
}

impl Odd {
    fn name(self) -> &'static str {
        match self {
            Self::Dangling => "dang",
            Self::Fifo => "ff",
            Self::Socket => "so",
        }
    }
}

/// `src/a.txt`, `src/sub/b.txt` and the odd entry, in a fresh `dir`.
fn tree(dir: &Path, odd: Odd) {
    std::fs::create_dir_all(dir.join("src/sub")).unwrap();
    std::fs::write(dir.join("src/a.txt"), b"a file\n").unwrap();
    std::fs::write(dir.join("src/sub/b.txt"), b"b\n").unwrap();
    let at = dir.join("src").join(odd.name());
    match odd {
        Odd::Dangling => std::os::unix::fs::symlink("nowhere", &at).unwrap(),
        Odd::Fifo => {
            let made = Command::new("mkfifo").arg(&at).status().unwrap();
            assert!(made.success(), "mkfifo {}", at.display());
        }
        Odd::Socket => {
            // The listener is dropped and the socket file stays.
            drop(std::os::unix::net::UnixListener::bind(&at).unwrap());
        }
    }
}

/// Everything under `dir/src`, as sorted relative paths, `src` itself
/// included when it is there.
fn left(dir: &Path) -> Vec<String> {
    fn walk(root: &Path, at: &Path, out: &mut Vec<String>) {
        let rel = at
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        out.push(rel);
        let meta = std::fs::symlink_metadata(at).unwrap();
        if meta.is_dir() {
            for entry in std::fs::read_dir(at).unwrap() {
                walk(root, &entry.unwrap().path(), out);
            }
        }
    }
    let mut out = Vec::new();
    if std::fs::symlink_metadata(dir.join("src")).is_ok() {
        walk(dir, &dir.join("src"), &mut out);
    }
    out.sort();
    out
}

/// The member names `e.rar` holds, by rarfast's own bare listing.
fn members(dir: &Path) -> Vec<String> {
    let out = run(&exe_copy::rarfast(), dir, &["lb", "e.rar"]);
    assert_eq!(out.status.code(), Some(0), "lb e.rar: {out:?}");
    let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    names.sort();
    names
}

fn tools(dir: &Path) -> [(&'static str, PathBuf); 2] {
    let rar = exe_copy::tool_named(dir, "rar");
    exe_copy::copy_executable(&exe_copy::rarfast(), &rar);
    [("rarfast", exe_copy::rarfast()), ("rar", rar)]
}

const ALL: [Odd; 3] = [Odd::Dangling, Odd::Fifo, Odd::Socket];

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// S1 and S4 without a delete: the rest is archived, the odd entry is
/// not, nothing on disk changes.
#[test]
fn an_odd_entry_met_in_a_walk_is_not_stored() {
    let base = work("walk");
    let tools = tools(&base);
    for (tool, exe) in &tools {
        for odd in ALL {
            for recurse in [false, true] {
                let row = format!("{tool} a{} {odd:?}", if recurse { " -r" } else { "" });
                let dir = base.join(format!("{tool}-{}-{recurse}", odd.name()));
                tree(&dir, odd);
                let before = left(&dir);
                let mut args = vec!["a"];
                if recurse {
                    args.push("-r");
                }
                args.extend(["-m0", "e.rar", "src"]);
                let out = run(exe, &dir, &args);
                let stderr = text(&out.stderr);
                let (code, said) = match odd {
                    Odd::Dangling => (6, format!("Cannot open src/{}", odd.name())),
                    _ => (0, String::new()),
                };
                assert_eq!(
                    out.status.code(),
                    Some(code),
                    "{row}: exit; stderr {stderr:?}"
                );
                if said.is_empty() {
                    assert_eq!(stderr, "", "{row}: something was said");
                } else {
                    assert!(stderr.contains(&said), "{row}: stderr {stderr:?}");
                }
                assert_eq!(
                    members(&dir),
                    ["src", "src/a.txt", "src/sub", "src/sub/b.txt"],
                    "{row}: the members"
                );
                assert_eq!(left(&dir), before, "{row}: the sources changed");
            }
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// S1 and S4 under `-df` and `m`: the archived files go; the odd entry is
/// left, and with it `src`.
#[test]
fn a_delete_leaves_the_odd_entry_and_its_directory() {
    let base = work("del");
    let tools = tools(&base);
    for (tool, exe) in &tools {
        for odd in ALL {
            for form in [&["a", "-df"][..], &["m"][..]] {
                let row = format!("{tool} {} {odd:?}", form.join(" "));
                let dir = base.join(format!("{tool}-{}-{}", odd.name(), form.join("")));
                tree(&dir, odd);
                let mut args = form.to_vec();
                args.extend(["-m0", "e.rar", "src"]);
                let out = run(exe, &dir, &args);
                let stderr = text(&out.stderr);
                let code = match odd {
                    Odd::Dangling => 6,
                    _ => 0,
                };
                assert_eq!(
                    out.status.code(),
                    Some(code),
                    "{row}: exit; stderr {stderr:?}"
                );
                assert!(
                    stderr.contains("Cannot delete src"),
                    "{row}: stderr {stderr:?}"
                );
                assert_eq!(
                    left(&dir),
                    ["src".to_owned(), format!("src/{}", odd.name())],
                    "{row}: what is left"
                );
            }
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// S2 and S5: named as the mask, nothing is written, exit 10.
#[test]
fn an_odd_entry_named_as_the_mask_writes_nothing() {
    let base = work("named");
    let tools = tools(&base);
    for (tool, exe) in &tools {
        for odd in ALL {
            let row = format!("{tool} a src/{}", odd.name());
            let dir = base.join(format!("{tool}-{}", odd.name()));
            tree(&dir, odd);
            let before = left(&dir);
            let mask = format!("src/{}", odd.name());
            let out = run(exe, &dir, &["a", "-m0", "e.rar", &mask]);
            let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
            assert_eq!(
                out.status.code(),
                Some(10),
                "{row}: exit; stderr {stderr:?}"
            );
            assert!(
                stdout.contains("WARNING: No files"),
                "{row}: stdout {stdout:?}"
            );
            match odd {
                Odd::Dangling => assert!(
                    stderr.contains(&format!("Cannot open {mask}")),
                    "{row}: stderr {stderr:?}"
                ),
                _ => assert_eq!(stderr, "", "{row}: something was said"),
            }
            assert!(!dir.join("e.rar").exists(), "{row}: an archive was written");
            assert_eq!(left(&dir), before, "{row}: the sources changed");
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}

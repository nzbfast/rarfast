//! `x -or` (rename a member whose name is taken) over an archive large
//! enough for files to be made ahead of the walk.
//!
//! THE RULE (SPEC-CLI's rename rule): names are settled in archive order.
//! With `out/a.txt` there before the run and members `a.txt` ("FIRST")
//! then `a(1).txt` ("SECOND"), the first takes `a(1).txt` and the second,
//! finding that taken, takes `a(1)(1).txt`. MEASURED against unrar 7.23
//! on macOS (arm64), 11 Nov 2026, `-mt1` and `-mt4`, 80 stored members:
//! exactly that, every run.
//!
//! Until then rarfast's helpers, which make a plain member's file ahead
//! of the walk (`extract/ahead.rs`, Linux and macOS, 64 members or more),
//! were armed under `-or`: a helper could make `a(1).txt` for the second
//! member before the walk renamed the first, which then found the name
//! taken and went to `a(2).txt`, and the second wrote into the file made
//! for it: `a(1).txt` read SECOND. Counted on an Apple M5 Max that day,
//! 20 runs a width: 8 at `-mt2`, 5 at `-mt4`, 2 at the default width.
//!
//! Width and memory: each run states its width; 80 members of a few
//! stored bytes.

#[path = "../../rarkit/tests/redirection/rewrite.rs"]
mod rewrite;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn rarfast() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rarfast"))
}

struct Work(PathBuf);

impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn block(body: &[u8], out: &mut Vec<u8>) {
    let mut sized = rewrite::vint(body.len() as u64);
    sized.extend_from_slice(body);
    out.extend_from_slice(&rewrite::crc32(&sized).to_le_bytes());
    out.extend_from_slice(&sized);
}

/// A RAR 5 archive of stored files, in the order given (spec F 3.2.2,
/// 3.2.6).
fn archive(members: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    block(&[1, 0, 0], &mut out);
    for (name, data) in members {
        let mut body = rewrite::vint(2);
        body.extend(rewrite::vint(0x2)); // a data area
        body.extend(rewrite::vint(data.len() as u64));
        body.extend(rewrite::vint(0x4)); // a CRC32 is stored
        body.extend(rewrite::vint(data.len() as u64));
        body.extend(rewrite::vint(0o100_644));
        body.extend_from_slice(&rewrite::crc32(data).to_le_bytes());
        body.extend(rewrite::vint(0)); // stored
        body.extend(rewrite::vint(1)); // Unix
        body.extend(rewrite::vint(name.len() as u64));
        body.extend_from_slice(name.as_bytes());
        block(&body, &mut out);
        out.extend_from_slice(data);
    }
    block(&[5, 0, 0], &mut out);
    out
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(rarfast())
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn renamed_names_are_settled_in_archive_order() {
    let work = Work(std::env::temp_dir().join(format!("rarfast-or-ahead-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&work.0);
    std::fs::create_dir_all(&work.0).unwrap();
    // One member first, so the destination is settled before `a.txt` is
    // reached and the helpers may run ahead of it.
    let mut members = vec![("n00.txt".to_owned(), b"00\n".to_vec())];
    members.push(("a.txt".to_owned(), b"FIRST\n".to_vec()));
    members.push(("a(1).txt".to_owned(), b"SECOND\n".to_vec()));
    members.extend((3..80).map(|n| (format!("n{n:02}.txt"), format!("{n:02}\n").into_bytes())));
    std::fs::write(work.0.join("arc.rar"), archive(&members)).unwrap();
    let out = work.0.join("out");
    for width in ["-mt1", "-mt2", "-mt4"] {
        for round in 0..20 {
            let _ = std::fs::remove_dir_all(&out);
            std::fs::create_dir(&out).unwrap();
            std::fs::write(out.join("a.txt"), b"OLD\n").unwrap();
            let done = run(&work.0, &["x", "-or", width, "arc.rar", "out/"]);
            let said = format!(
                "{width} round {round}: exit {:?}\n{}{}",
                done.status.code(),
                String::from_utf8_lossy(&done.stdout),
                String::from_utf8_lossy(&done.stderr)
            );
            assert_eq!(done.status.code(), Some(0), "{said}");
            let read = |name: &str| std::fs::read_to_string(out.join(name)).ok();
            assert_eq!(read("a.txt").as_deref(), Some("OLD\n"), "{said}");
            assert_eq!(read("a(1).txt").as_deref(), Some("FIRST\n"), "{said}");
            assert_eq!(read("a(1)(1).txt").as_deref(), Some("SECOND\n"), "{said}");
            assert_eq!(read("a(2).txt"), None, "{said}");
        }
    }
}

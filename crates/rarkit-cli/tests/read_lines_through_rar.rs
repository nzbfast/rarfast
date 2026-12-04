//! A read command (`x`) typed under the `rar` name, and under rarfast's
//! own name with `-mm<size>`, is read as the decoder reads it.
//!
//! Until 11 Nov 2026 both lines went through the creator's parser: the
//! `rar` name always, and rarfast's own name whenever `-mm<size>` was on
//! the line, because the decoder's parser refused `-mm`. That parser
//! honours none of these on a read, and each was measured against rar
//! 7.23 for macOS arm64 that day:
//!
//! - `-ol-`: rar extracts no link; rarfast extracted it.
//! - `@empty.lst`, a list file with nothing in it: rar says `No files to
//!   extract`, exit 10, and writes nothing; rarfast extracted everything.
//! - a destination that is an existing directory, given with no trailing
//!   separator: rar extracts into it; rarfast took it for a mask, exit 10.
//! - a UTF-16 list file (byte order mark, CR LF): rar reads its names;
//!   rarfast refused it, exit 6.
//! - `-ep1`: rar drops the mask's own path from the names written;
//!   rarfast ignored it and wrote the whole path, exit 0. The decoder
//!   does not honour `-ep1` yet and refuses it by name, exit 7, nothing
//!   written, as it refuses `-ep`: never a silent difference.
//!
//! Unix only: the archive holds a symbolic link. Width and memory: the
//! members are a few bytes.
#![cfg(unix)]

#[path = "support/exe_copy.rs"]
mod exe_copy;

#[path = "../../rarkit/tests/redirection/rewrite.rs"]
mod rewrite;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Work(PathBuf);

impl Work {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("rarfast-readrar-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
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

fn said(out: &Output) -> String {
    format!(
        "exit {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn block(body: &[u8], out: &mut Vec<u8>) {
    let mut sized = rewrite::vint(body.len() as u64);
    sized.extend_from_slice(body);
    out.extend_from_slice(&rewrite::crc32(&sized).to_le_bytes());
    out.extend_from_slice(&sized);
}

/// A member: its name, its bytes, and a link's target where it is one.
type Member<'a> = (&'a str, &'a [u8], Option<&'a [u8]>);

/// A RAR 5 archive of stored Unix members, built from spec F 3.2.2 and
/// 3.2.6 (a link's record from 3.2.6.2).
fn archive(members: &[Member]) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    block(&[1, 0, 0], &mut out);
    for (name, data, link) in members {
        let (attr, extra) = match link {
            Some(target) => (
                0o120_777,
                rewrite::area(&[(5, rewrite::redirect(1, 0, target))]),
            ),
            None => (0o100_644, Vec::new()),
        };
        let mut flags = 0;
        if !extra.is_empty() {
            flags |= 0x1;
        }
        if !data.is_empty() {
            flags |= 0x2;
        }
        let mut body = rewrite::vint(2);
        body.extend(rewrite::vint(flags));
        if !extra.is_empty() {
            body.extend(rewrite::vint(extra.len() as u64));
        }
        if !data.is_empty() {
            body.extend(rewrite::vint(data.len() as u64));
        }
        body.extend(rewrite::vint(0x4)); // a CRC32 is stored
        body.extend(rewrite::vint(data.len() as u64));
        body.extend(rewrite::vint(attr));
        body.extend_from_slice(&rewrite::crc32(data).to_le_bytes());
        body.extend(rewrite::vint(0)); // stored
        body.extend(rewrite::vint(1)); // Unix
        body.extend(rewrite::vint(name.len() as u64));
        body.extend_from_slice(name.as_bytes());
        body.extend(extra);
        block(&body, &mut out);
        out.extend_from_slice(data);
    }
    block(&[5, 0, 0], &mut out);
    out
}

/// `d/e/f.txt`, `g.txt` and a link `lnk -> g.txt`; the list files beside
/// the archive.
fn setup(work: &Path) {
    let members: [Member; 3] = [
        ("d/e/f.txt", b"one\n", None),
        ("g.txt", b"two\n", None),
        ("lnk", b"", Some(b"g.txt")),
    ];
    std::fs::write(work.join("arc.rar"), archive(&members)).unwrap();
    std::fs::write(work.join("empty.lst"), b"").unwrap();
    std::fs::write(
        work.join("u16.lst"),
        b"\xff\xfeg\x00.\x00t\x00x\x00t\x00\r\x00\n\x00",
    )
    .unwrap();
}

/// Every path under `dir`, relative to it, links not followed.
fn tree(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(at) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&at) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            out.push(
                path.strip_prefix(dir)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
            );
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                stack.push(path);
            }
        }
    }
    out.sort();
    out
}

/// One read line under each name: `(name, exe, the switches the name
/// adds)`.
///
/// Since 19 Nov 2026 also a line with `-hp<pwd>` (which the decoder's
/// parser did not read, so the line went to the creator's: CLI-3), with
/// a creator's own switch the decoder refuses (`-m3`, `-htb`), and with
/// `-HP<pwd>` under the `unrar` name, which refused it, exit 7. The
/// archive is not encrypted; a password it does not need changes nothing.
fn tools(work: &Path) -> Vec<(&'static str, PathBuf, Vec<&'static str>)> {
    let rar = exe_copy::tool_named(work, "rar");
    exe_copy::copy_executable(&exe_copy::rarfast(), &rar);
    let unrar = exe_copy::tool_named(work, "unrar");
    exe_copy::copy_executable(&exe_copy::rarfast(), &unrar);
    vec![
        ("rar", rar.clone(), Vec::new()),
        ("rarfast -mm256m", exe_copy::rarfast(), vec!["-mm256m"]),
        ("rar -hpsecret", rar.clone(), vec!["-hpsecret"]),
        ("rarfast -hpsecret", exe_copy::rarfast(), vec!["-hpsecret"]),
        ("rarfast -m3", exe_copy::rarfast(), vec!["-m3"]),
        ("rar -m3 -htb", rar, vec!["-m3", "-htb"]),
        ("unrar -HPsecret", unrar, vec!["-HPsecret"]),
    ]
}

fn line<'a>(added: &[&'a str], args: &[&'a str]) -> Vec<&'a str> {
    let mut line = vec![args[0]];
    line.extend_from_slice(added);
    line.extend_from_slice(&args[1..]);
    line
}

#[test]
fn a_read_line_under_the_rar_name_is_read_as_the_decoder_reads_it() {
    let work = Work::new("rows");
    setup(&work.0);
    let all = ["d", "d/e", "d/e/f.txt", "g.txt", "lnk"];
    for (name, exe, added) in tools(&work.0) {
        let fresh = |dir: &str| {
            let _ = std::fs::remove_dir_all(work.0.join(dir));
        };

        fresh("out");
        let done = run(
            &exe,
            &work.0,
            &line(&added, &["x", "-y", "-ol-", "arc.rar", "out/"]),
        );
        assert_eq!(done.status.code(), Some(0), "{name} -ol-: {}", said(&done));
        assert_eq!(
            tree(&work.0.join("out")),
            ["d", "d/e", "d/e/f.txt", "g.txt"],
            "{name} -ol- extracted a link"
        );

        fresh("out");
        let done = run(
            &exe,
            &work.0,
            &line(&added, &["x", "-y", "arc.rar", "@empty.lst", "out/"]),
        );
        assert_eq!(
            done.status.code(),
            Some(10),
            "{name} @empty.lst: {}",
            said(&done)
        );
        assert!(!work.0.join("out").exists(), "{name} @empty.lst extracted");

        fresh("exist");
        std::fs::create_dir(work.0.join("exist")).unwrap();
        let done = run(
            &exe,
            &work.0,
            &line(&added, &["x", "-y", "arc.rar", "exist"]),
        );
        assert_eq!(
            done.status.code(),
            Some(0),
            "{name} bare dir: {}",
            said(&done)
        );
        assert_eq!(tree(&work.0.join("exist")), all, "{name} bare dir");

        fresh("out");
        let done = run(
            &exe,
            &work.0,
            &line(&added, &["x", "-y", "arc.rar", "@u16.lst", "out/"]),
        );
        assert_eq!(
            done.status.code(),
            Some(0),
            "{name} UTF-16 list: {}",
            said(&done)
        );
        assert_eq!(tree(&work.0.join("out")), ["g.txt"], "{name} UTF-16 list");

        fresh("out");
        let done = run(
            &exe,
            &work.0,
            &line(&added, &["x", "-y", "-ep1", "arc.rar", "d/e/f.txt", "out/"]),
        );
        assert_eq!(done.status.code(), Some(7), "{name} -ep1: {}", said(&done));
        assert!(!work.0.join("out").exists(), "{name} -ep1 wrote");
    }
}

/// A read switch's letters in upper or mixed case do what the lower case
/// does, under every name (CLI-1). Measured against unrar 7.23 and rar
/// 7.23 on 19 Nov 2026: `-O-` keeps a file that is there, `-oR` writes
/// beside it, `-OL-` writes no link, `-OP<path>` extracts into the path,
/// `-X` and `-N` exclude and include, and `-Y` replaces without asking.
/// Until then each was swallowed by a lenient first letter: `-O-` and
/// `-oR` replaced the file, `-OL-` wrote the link, `-OPsub` wrote into
/// the working directory, and `-Y` asked and exited 12.
#[test]
fn a_read_switch_s_letters_are_read_in_either_case() {
    let work = Work::new("case");
    setup(&work.0);
    let unrar = exe_copy::tool_named(&work.0, "unrar");
    exe_copy::copy_executable(&exe_copy::rarfast(), &unrar);
    let rar = exe_copy::tool_named(&work.0, "rar");
    exe_copy::copy_executable(&exe_copy::rarfast(), &rar);
    let out = work.0.join("out");
    let taken = || {
        let _ = std::fs::remove_dir_all(&out);
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join("g.txt"), b"old").unwrap();
    };
    let g = || std::fs::read(out.join("g.txt")).unwrap();
    for (name, exe) in [
        ("rarfast", exe_copy::rarfast()),
        ("unrar", unrar),
        ("rar", rar),
    ] {
        let ran = |args: &[&str]| {
            let done = run(&exe, &work.0, args);
            assert_eq!(
                done.status.code(),
                Some(0),
                "{name} {args:?}: {}",
                said(&done)
            );
        };
        taken();
        ran(&["x", "-O-", "arc.rar", "out/"]);
        assert_eq!(g(), b"old", "{name} -O- replaced the file");

        for spell in ["-oR", "-OR"] {
            taken();
            ran(&["x", "-y", spell, "arc.rar", "out/"]);
            assert_eq!(g(), b"old", "{name} {spell} replaced the file");
            assert_eq!(
                std::fs::read(out.join("g(1).txt")).ok().as_deref(),
                Some(&b"two\n"[..]),
                "{name} {spell}"
            );
        }

        taken();
        ran(&["x", "-Y", "arc.rar", "out/"]);
        assert_eq!(g(), b"two\n", "{name} -Y");

        for spell in ["-oL-", "-OL-"] {
            let _ = std::fs::remove_dir_all(&out);
            ran(&["x", "-y", spell, "arc.rar", "out/"]);
            assert_eq!(
                tree(&out),
                ["d", "d/e", "d/e/f.txt", "g.txt"],
                "{name} {spell}"
            );
        }

        let _ = std::fs::remove_dir_all(&out);
        ran(&["x", "-y", "-Xg.txt", "-Xlnk", "arc.rar", "out/"]);
        assert_eq!(tree(&out), ["d", "d/e", "d/e/f.txt"], "{name} -X");

        let _ = std::fs::remove_dir_all(&out);
        ran(&["x", "-y", "-Ng.txt", "arc.rar", "out/"]);
        assert_eq!(tree(&out), ["g.txt"], "{name} -N");

        let sub = work.0.join("sub");
        let _ = std::fs::remove_dir_all(&sub);
        ran(&["x", "-y", "-OPsub", "-ol-", "arc.rar"]);
        assert_eq!(
            tree(&sub),
            ["d", "d/e", "d/e/f.txt", "g.txt"],
            "{name} -OPsub"
        );
        assert!(!work.0.join("g.txt").exists(), "{name} -OPsub wrote here");
        let _ = std::fs::remove_dir_all(&sub);
    }
}

/// `-mm<size>` under rarfast's own name is a ceiling the decoder reads
/// itself: a size it takes runs, a spelling it does not is refused with
/// the decoder's `Unknown option`, exit 7, as before.
#[test]
fn the_decoder_reads_mm_under_rarfast_s_own_name() {
    let work = Work::new("mm");
    setup(&work.0);
    for spell in ["-mm256m", "-mm1g", "-mm64", "-mm+", "-mm-"] {
        let done = run(&exe_copy::rarfast(), &work.0, &["t", spell, "arc.rar"]);
        assert_eq!(done.status.code(), Some(0), "{spell}: {}", said(&done));
    }
    for spell in ["-mm", "-mm0", "-mmx", "-mm1.5m"] {
        let done = run(&exe_copy::rarfast(), &work.0, &["t", spell, "arc.rar"]);
        assert_eq!(done.status.code(), Some(7), "{spell}: {}", said(&done));
    }
}

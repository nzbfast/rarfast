//! `-qo`, `-qo+` and `-qo-` on the commands that write (SPEC-G 3.6.6).
//!
//! Measured against rar 7.23 on macOS arm64, 1 Dec 2026, each archive
//! read with reference `unrar lta` for its `QO` service block:
//!
//! - **Create, `a -m0`.** No switch and `-qo` index each member whose
//!   data area is longer than 4,096 bytes and write no block when none
//!   is; `-qo+` indexes EVERY member, directories included; `-qo-` writes
//!   no block and no locator. rarfast read `-qo+` as `-qo`, so `a -m0
//!   -qo+` over two small files wrote no index where rar writes one of
//!   both. The archive sizes below are rar's, and rarfast's archives are
//!   now its bytes exactly.
//! - **Edit.** `k`, `rn`, `ch`, `d` and `c` with `-qo-` over an archive
//!   holding an index write it without one; rarfast kept it.
//!
//! NOT pinned, because SPEC-G 3.15 does not state it yet: rar
//! rebuilds an edited archive's index under the edit's own `-qo` switch,
//! so an edit with no switch ADDS an index to an archive that had none
//! when a member earns one, and `-qo+` on an edit forces every entry.
//! rarfast keeps an index exactly where the source had one.
//!
//! Set `RARKIT_REFERENCE_RAR` to a reference `rar` 7.23 and each create
//! row is compared byte for byte with rar's archive of the same files,
//! and each edit row with rar's edit of the same seed.

#[path = "support/exe_copy.rs"]
mod exe_copy;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

fn work(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rarfast-qo-{}-{tag}", std::process::id()));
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

fn reference() -> Option<PathBuf> {
    std::env::var_os("RARKIT_REFERENCE_RAR").map(PathBuf::from)
}

/// The `QO` block's data size, or `None` for no block, by rarkit's
/// reader; the archive must read with no damaged header.
fn quick_open(archive: &Path) -> Option<u64> {
    let bytes = std::fs::read(archive).expect("the archive");
    let source: Arc<dyn rarkit::RangeSource> = Arc::new(bytes);
    let opened = rarkit::Archive::open(source, &rarkit::ReadOptions::default())
        .unwrap_or_else(|err| panic!("{}: {err}", archive.display()));
    assert!(opened.damaged_headers().is_empty(), "{}", archive.display());
    let mut services = opened.services();
    services
        .find(|svc| svc.header.name == b"QO")
        .map(|svc| svc.header.packed_size)
}

/// Writes `files` (a name ending in `/` is a directory) under `dir`, every
/// one dated 1 Jan 2026, so that two tools' archives can be compared.
fn tree(dir: &Path, files: &[(&str, &[u8])]) {
    let when = SystemTime::UNIX_EPOCH + Duration::from_secs(1_767_225_600);
    for (name, data) in files {
        let path = dir.join(name);
        if name.ends_with('/') {
            std::fs::create_dir_all(&path).unwrap();
        } else {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, data).unwrap();
        }
    }
    // Directories last, so that writing their files does not move them.
    let mut names: Vec<&str> = files.iter().map(|(name, _)| *name).collect();
    names.sort_by_key(|name| !name.ends_with('/'));
    names.reverse();
    for name in names {
        for_times(&dir.join(name)).set_modified(when).unwrap();
    }
}

/// A handle that may set a file's or a directory's times.
#[cfg(not(windows))]
fn for_times(path: &Path) -> std::fs::File {
    std::fs::File::open(path).unwrap()
}

/// On Windows a directory opens only with backup semantics, and setting
/// a time needs the right to write attributes: until 1 Dec 2026 this test
/// opened every path plainly, and on Windows it failed on its first
/// directory before any row ran.
#[cfg(windows)]
fn for_times(path: &Path) -> std::fs::File {
    use std::os::windows::fs::OpenOptionsExt as _;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    std::fs::OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .unwrap()
}

fn big() -> Vec<u8> {
    (0..9000u32).map(|i| (i * 7 + 3) as u8).collect()
}

/// A create row: the files, the arguments after `a -m0 -idq <switch>
/// ../x.rar`, and per switch (none, `-qo`, `-qo+`, `-qo-`) rar's archive
/// size and whether it carries a `QO` block. The sizes are a unix
/// host's; `windows` holds `Rar.exe` 7.23's on Windows 11 (1 Dec 2026),
/// whose headers are longer, and rarfast's archives there are its bytes
/// exactly.
struct Create {
    files: Vec<(&'static str, Vec<u8>)>,
    args: &'static [&'static str],
    rows: [(u64, bool); 4],
    windows: [u64; 4],
}

const SWITCHES: [&str; 4] = ["", "-qo", "-qo+", "-qo-"];

#[test]
fn create_writes_the_index_each_switch_asks_for() {
    let cases = [
        // Two small files: an index only under `-qo+`.
        Create {
            files: vec![("s1.txt", b"abc".to_vec()), ("s2.txt", b"abcd".to_vec())],
            args: &["s1.txt", "s2.txt"],
            rows: [(104, false), (104, false), (205, true), (97, false)],
            windows: [116, 116, 229, 109],
        },
        // A small file and a large one: the large one is indexed by
        // default, both under `-qo+`.
        Create {
            files: vec![("s1.txt", b"abc".to_vec()), ("big.bin", big())],
            args: &["s1.txt", "big.bin"],
            rows: [(9168, true), (9168, true), (9210, true), (9096, false)],
            windows: [9186, 9186, 9234, 9108],
        },
        // A directory and its file: `-qo+` indexes the directory too.
        Create {
            files: vec![("d/", Vec::new()), ("d/in.txt", b"x".to_vec())],
            args: &["-r", "d"],
            rows: [(89, false), (89, false), (181, true), (82, false)],
            windows: [101, 101, 205, 94],
        },
    ];
    let base = work("create");
    let rar = exe_copy::tool_named(&base, "rar");
    exe_copy::copy_executable(&exe_copy::rarfast(), &rar);
    let mut wrong = Vec::new();
    for (at, case) in cases.iter().enumerate() {
        let dir = base.join(format!("case{at}"));
        let src = dir.join("src");
        std::fs::create_dir_all(&src).unwrap();
        let files: Vec<(&str, &[u8])> = case.files.iter().map(|(n, d)| (*n, &d[..])).collect();
        tree(&src, &files);
        for (at, (switch, (size, has))) in SWITCHES.iter().zip(case.rows).enumerate() {
            let size = if cfg!(windows) {
                case.windows[at]
            } else {
                size
            };
            let name = format!("../out{}.rar", switch.replace('+', "p"));
            let mut args = vec!["a", "-m0", "-idq"];
            if !switch.is_empty() {
                args.push(switch);
            }
            args.push(&name);
            args.extend(case.args);
            let out = run(&rar, &src, &args);
            let archive = src.join(&name);
            let got = (
                out.status.code(),
                std::fs::metadata(&archive).map(|m| m.len()).ok(),
                quick_open(&archive).is_some(),
            );
            if got != (Some(0), Some(size), has) {
                wrong.push(format!(
                    "{args:?}: got {got:?}, want (0, {size}, {has}); stderr {:?}",
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            if let Some(reference) = reference() {
                let theirs = format!("../ref{}.rar", switch.replace('+', "p"));
                args.iter_mut()
                    .filter(|arg| **arg == name)
                    .for_each(|arg| *arg = &theirs);
                let out = run(&reference, &src, &args);
                assert_eq!(out.status.code(), Some(0), "reference {args:?}");
                if std::fs::read(src.join(&theirs)).unwrap() != std::fs::read(&archive).unwrap() {
                    wrong.push(format!("{args:?}: not the reference's bytes"));
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(&base);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn an_edit_with_qo_minus_drops_the_index() {
    let base = work("edit");
    let rar = exe_copy::tool_named(&base, "rar");
    exe_copy::copy_executable(&exe_copy::rarfast(), &rar);
    let src = base.join("src");
    std::fs::create_dir_all(&src).unwrap();
    let data = big();
    tree(
        &src,
        &[
            ("s1.txt", b"abc"),
            ("big.bin", &data),
            ("s2.txt", b"zz"),
            ("cm.txt", b"note"),
        ],
    );
    let seed = src.join("seed.rar");
    let made = run(
        &rar,
        &src,
        &[
            "a", "-m0", "-idq", "seed.rar", "s1.txt", "big.bin", "s2.txt",
        ],
    );
    assert_eq!(made.status.code(), Some(0), "seed: {made:?}");
    assert!(quick_open(&seed).is_some(), "the seed holds an index");

    let edits: [&[&str]; 5] = [
        &["k"],
        &["rn", "@", "s1.txt", "t1.txt"],
        &["ch"],
        &["d", "@", "s2.txt"],
        &["c", "-zcm.txt"],
    ];
    let mut wrong = Vec::new();
    for edit in edits {
        for (switch, kept) in [("", true), ("-qo-", false)] {
            let mut tools = vec![("rarfast", rar.clone())];
            if let Some(reference) = reference() {
                tools.push(("reference", reference));
            }
            let mut sizes = Vec::new();
            for (tool, exe) in &tools {
                let archive = src.join("e.rar");
                std::fs::copy(&seed, &archive).unwrap();
                // `@` stands where the archive goes, for the commands that
                // name members after it; the rest take it last.
                let mut args: Vec<&str> = vec![edit[0], "-idq"];
                if !switch.is_empty() {
                    args.push(switch);
                }
                if edit.contains(&"@") {
                    args.extend(
                        edit[1..]
                            .iter()
                            .map(|a| if *a == "@" { "e.rar" } else { a }),
                    );
                } else {
                    args.extend(&edit[1..]);
                    args.push("e.rar");
                }
                let out = run(exe, &src, &args);
                let got = (out.status.code(), quick_open(&archive).is_some());
                if got != (Some(0), kept) {
                    wrong.push(format!(
                        "{tool} {args:?}: got {got:?}, want (0, {kept}); stderr {:?}",
                        String::from_utf8_lossy(&out.stderr)
                    ));
                }
                sizes.push(std::fs::metadata(&archive).unwrap().len());
            }
            // `rn` and a plain `ch` are written another way by the
            // reference whatever `-qo` says (owed, not this test's); the
            // rest of the `-qo-` rows are the reference's size.
            if sizes.len() == 2
                && switch == "-qo-"
                && !matches!(edit[0], "rn")
                && sizes[0] != sizes[1]
            {
                wrong.push(format!("{edit:?} {switch}: sizes {sizes:?}"));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&base);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

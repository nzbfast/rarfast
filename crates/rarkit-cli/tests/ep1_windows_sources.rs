//! The path switches over a source typed as an absolute path, on every
//! host, and over Windows' own path forms on Windows.
//!
//! Found on Windows 11 with rarfast 0.9.0 and the 1.0.0 tip: `-ep1` over
//! `C:\data\t\corpus\*` stored `data/t/corpus/bin/a.dll` (the drive
//! cut, every folder kept) where `Rar.exe` 7.23 stores `bin/a.dll`, and
//! over `C:\data\t\corpus` it stored `data/t/corpus/...` where
//! `Rar.exe` stores `corpus/...`: the base `-ep1` cuts was looked for with
//! `/` only. The same commands with `/abs/corpus/*` gave rar's names on
//! macOS, so the rows below that every host runs are the regression
//! guard there.
//!
//! Measured against `Rar.exe` 7.23 on Windows 11 (x64), 1 Dec 2026, each
//! archive listed with `Rar.exe lb`, beside the fixed rarfast:
//!
//! - **`-ep1`** cuts the mask's folder part whatever separator it was
//!   typed with, under a drive (`C:\`, `c:\`, `C:/`), a share
//!   (`\\localhost\C$\`), a verbatim path (`\\?\C:\`, `\\?\UNC\...`), a
//!   rooted one (`\Users\...`) or a drive's own directory (`C:corpus`).
//! - **No switch** stores the path less its prefix: `\\?\C:\w` and
//!   `\\localhost\C$\w` store `w/...` as `C:\w` does. Until 1 Dec 2026
//!   rarfast stored `?/C:/w/...` and `localhost/C$/w/...`. A verbatim
//!   share keeps its server and share: `\\?\UNC\localhost\C$\w` stores
//!   `localhost/C$/w/...`, rar's name as well.
//! - **`-ep2`** stores the whole path as the system makes it, `.` and
//!   `..` resolved, less its prefix; **`-ep3`** keeps the prefix spelled
//!   with `_` for the `:` of a drive at its front and `__` for a leading
//!   `\\` (`C_/...`, `__localhost/C$/...`, but `__?/C:/...`, colon kept:
//!   `Rar.exe lb` prints that `:` as `_`, the archive holds `:`). Until 1 Dec 2026 rarfast refused
//!   both on Windows, exit 2, as unmeasured.
//!
//! NOT pinned, because no specification states it yet: rar stores each
//! directory's entry after the files of the whole walk below the mask
//! (`bin/a.dll`, `inf/b.inf`, `top.txt`, `bin`, `inf`), where rarfast
//! stores each directory's entry after its own files, on every host. So
//! the names are compared here as sets. A share (`\\localhost\C$`) is
//! not run: it needs the administrative share, which a test host may not
//! have.
//!
//! Set `RARKIT_REFERENCE_RAR` to a reference `rar` 7.23 (`Rar.exe` on
//! Windows) and every row is put to it as well.

#[path = "support/exe_copy.rs"]
mod exe_copy;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

fn work(tag: &str) -> PathBuf {
    let dir = std::path::absolute(
        std::env::temp_dir().join(format!("rarfast-ep1w-{}-{tag}", std::process::id())),
    )
    .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("corpus").join("bin")).unwrap();
    std::fs::create_dir_all(dir.join("corpus").join("inf")).unwrap();
    std::fs::write(dir.join("corpus").join("bin").join("a.dll"), b"aaaa").unwrap();
    std::fs::write(dir.join("corpus").join("inf").join("b.inf"), b"bbbb").unwrap();
    std::fs::write(dir.join("corpus").join("top.txt"), b"tt").unwrap();
    dir
}

/// The stored names, sorted, by rarkit's reader.
fn names(archive: &Path) -> Vec<String> {
    let bytes = std::fs::read(archive).expect("the archive");
    let source: Arc<dyn rarkit::RangeSource> = Arc::new(bytes);
    let opened = rarkit::Archive::open(source, &rarkit::ReadOptions::default())
        .unwrap_or_else(|err| panic!("{}: {err}", archive.display()));
    let mut names: Vec<String> = opened
        .members()
        .map(|member| String::from_utf8_lossy(member.name).into_owned())
        .collect();
    names.sort();
    names
}

/// The directory's whole path as `-ep2` stores it below it: no prefix, no
/// leading separator, `/` between folders.
fn tail(dir: &Path) -> String {
    let text = dir
        .to_string_lossy()
        .replace(std::path::MAIN_SEPARATOR, "/");
    let text = if cfg!(windows) {
        match text.as_bytes() {
            [_, b':', ..] => text[2..].to_owned(),
            _ => text,
        }
    } else {
        text
    };
    text.trim_start_matches('/').to_owned()
}

fn sorted(names: &[String]) -> Vec<String> {
    let mut names = names.to_vec();
    names.sort();
    names
}

/// One row: the switches, the source arguments, and the names to store.
struct Row {
    switches: Vec<String>,
    sources: Vec<String>,
    want: Vec<String>,
}

fn row(switches: &[&str], sources: Vec<String>, want: &[String]) -> Row {
    Row {
        switches: switches.iter().map(|s| (*s).to_owned()).collect(),
        sources,
        want: sorted(want),
    }
}

fn prefixed(prefix: &str, names: &[&str]) -> Vec<String> {
    names.iter().map(|name| format!("{prefix}{name}")).collect()
}

const STAR: [&str; 5] = ["bin/a.dll", "inf/b.inf", "top.txt", "bin", "inf"];
const WHOLE: [&str; 6] = [
    "corpus/bin/a.dll",
    "corpus/inf/b.inf",
    "corpus/top.txt",
    "corpus/bin",
    "corpus/inf",
    "corpus",
];

fn rows(dir: &Path) -> Vec<Row> {
    let sep = std::path::MAIN_SEPARATOR;
    let d = dir.to_string_lossy().into_owned();
    let t = tail(dir);
    let star = format!("{d}{sep}corpus{sep}*");
    let whole = format!("{d}{sep}corpus");
    let mut rows = vec![
        row(&["-r", "-ep1"], vec![star.clone()], &prefixed("", &STAR)),
        row(&["-ep1"], vec![whole.clone()], &prefixed("", &WHOLE)),
        row(
            &["-ep1"],
            vec![format!("{whole}{sep}")],
            &prefixed("", &["top.txt"]),
        ),
        row(
            &["-r"],
            vec![star.clone()],
            &prefixed(&format!("{t}/corpus/"), &STAR),
        ),
        row(
            &["-ep"],
            vec![whole.clone()],
            &prefixed("", &["a.dll", "b.inf", "top.txt"]),
        ),
    ];
    if cfg!(windows) {
        let drive = &d[..2];
        let rooted = format!("\\{}", t.replace('/', "\\"));
        let full_inf = |front: &str| {
            vec![
                format!("{front}{t}/corpus/inf/b.inf"),
                format!("{front}{t}/corpus/inf"),
            ]
        };
        rows.extend([
            // The report's own two commands, with `/` typed as well.
            row(
                &["-r", "-ep1"],
                vec![star.replace('\\', "/")],
                &prefixed("", &STAR),
            ),
            row(&["-ep1"], vec![whole.to_lowercase()], &prefixed("", &WHOLE)),
            row(
                &["-ep1"],
                vec![format!("{rooted}\\corpus")],
                &prefixed("", &WHOLE),
            ),
            row(
                &["-r", "-ep1"],
                vec![format!("{rooted}\\corpus\\*")],
                &prefixed("", &STAR),
            ),
            row(
                &["-ep1"],
                vec![format!("\\\\?\\{whole}")],
                &prefixed("", &WHOLE),
            ),
            row(
                &["-r", "-ep1"],
                vec![format!("\\\\?\\{star}")],
                &prefixed("", &STAR),
            ),
            // No switch: a verbatim drive is cut as a drive is.
            row(
                &[],
                vec![format!("\\\\?\\{whole}")],
                &prefixed(&format!("{t}/"), &WHOLE),
            ),
            // `-ep2` and `-ep3` over a relative, a rooted, a drive's own and
            // a verbatim path, `.` and `..` resolved.
            row(
                &["-ep2"],
                vec!["corpus\\bin\\..\\inf".to_owned()],
                &full_inf(""),
            ),
            row(&["-ep2"], vec![".\\corpus\\inf".to_owned()], &full_inf("")),
            row(
                &["-ep2"],
                vec![format!("{drive}corpus\\inf")],
                &full_inf(""),
            ),
            row(
                &["-ep2"],
                vec![format!("{rooted}\\corpus\\inf")],
                &full_inf(""),
            ),
            row(
                &["-ep2"],
                vec![format!("{d}\\.\\corpus\\inf")],
                &full_inf(""),
            ),
            row(
                &["-ep2"],
                vec![format!("\\\\?\\{whole}\\inf")],
                &full_inf(""),
            ),
            row(
                &["-ep3"],
                vec!["corpus\\bin\\..\\inf".to_owned()],
                &full_inf(&format!("{}_/", &drive[..1])),
            ),
            row(
                &["-ep3"],
                vec![format!("{rooted}\\corpus\\inf")],
                &full_inf(&format!("{}_/", &drive[..1])),
            ),
            row(
                &["-ep3"],
                vec![format!("\\\\?\\{whole}\\inf")],
                &full_inf(&format!("__?/{drive}/")),
            ),
        ]);
    }
    rows
}

#[test]
fn path_switches_over_absolute_and_windows_sources() {
    let dir = work("rows");
    let rar = exe_copy::tool_named(&dir, "rar");
    exe_copy::copy_executable(&exe_copy::rarfast(), &rar);
    let reference = std::env::var_os("RARKIT_REFERENCE_RAR").map(PathBuf::from);
    let mut wrong = Vec::new();
    let mut tools = vec![("rarfast", rar.clone())];
    if let Some(reference) = reference {
        tools.push(("reference", reference));
    }
    for row in rows(&dir) {
        for (tool, exe) in &tools {
            let archive = dir.join(format!("out-{tool}.rar"));
            let _ = std::fs::remove_file(&archive);
            let mut args: Vec<String> = vec!["a".into(), "-idq".into(), "-m0".into()];
            args.extend(row.switches.iter().cloned());
            args.push(archive.to_string_lossy().into_owned());
            args.extend(row.sources.iter().cloned());
            let out = exe_copy::output_of(
                Command::new(exe)
                    .args(&args)
                    .current_dir(&dir)
                    .stdin(Stdio::null()),
            )
            .unwrap_or_else(|err| panic!("{} could not be run: {err}", exe.display()));
            if out.status.code() != Some(0) {
                wrong.push(format!(
                    "{tool} {args:?}: exit {:?}, stderr {:?}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr)
                ));
                continue;
            }
            let got = names(&archive);
            if got != row.want {
                wrong.push(format!(
                    "{tool} {args:?}:\n  got  {got:?}\n  want {:?}",
                    row.want
                ));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

//! A bare `-p` or a bare `-hp` on a command that creates or modifies an
//! archive is refused before anything is read, written or deleted.
//!
//! **The fault.** Found by a review on 9 Nov 2026 (a security fault):
//! `rarfast a -p -m0 -df enc.rar src </dev/null` printed `Adding ... OK`,
//! `Deleting ... deleted`, `Done`, exit 0, and the archive it left was NOT
//! encrypted, so `unrar p -p- enc.rar` printed the plaintext; `-df` and `m`
//! had then removed the only other copy. The parser recorded that a bare
//! `-p` asks for a password at a prompt, and nothing on the create side
//! read that record.
//!
//! **The rule** (decided 9 Nov 2026, in force until SPEC-CLI gains a
//! create-side prompt section): a bare `-p` or a bare `-hp` on any command
//! that creates or modifies an archive is REFUSED before anything is read,
//! written or deleted, with the refusal the read commands already give for
//! a bare `-p` (`<switch> is read and not honoured yet; refused, and nothing
//! was written`, exit 7).
//!
//! Every row runs under rarfast's own name and under the name `rar`, with
//! standard input closed, over files of a few bytes.

#[path = "support/exe_copy.rs"]
mod exe_copy;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// The text the refusal carries, after the switch's own name.
const REFUSAL: &str = "is read and not honoured yet; refused, and nothing was written";

/// The source file's bytes; a row checks they are still there.
const SOURCE: &[u8] = b"plaintext that must not be stored in the clear\n";

/// An empty directory of one row's own, made afresh under the system's
/// temporary directory.
fn work(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rarfast-bare-pw-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs `exe` in `dir` with standard input closed.
fn run(exe: &Path, dir: &Path, args: &[&str]) -> Output {
    exe_copy::output_of(
        Command::new(exe)
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::null()),
    )
    .unwrap_or_else(|err| panic!("{} could not be run: {err}", exe.display()))
}

/// The two names the creator answers to: rarfast's own, and a copy named
/// `rar` in `dir`.
fn tools(dir: &Path) -> [(&'static str, PathBuf); 2] {
    let rar = exe_copy::tool_named(dir, "rar");
    exe_copy::copy_executable(&exe_copy::rarfast(), &rar);
    [("rarfast", exe_copy::rarfast()), ("rar", rar)]
}

/// Every file in `dir` whose name starts `new`: the archive the row named,
/// or any volume or temporary file of it.
fn left_behind(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            name.starts_with("new").then_some(name)
        })
        .collect()
}

fn assert_refused(row: &str, out: &Output, switch: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(7),
        "{row}: exit; stdout {:?} stderr {stderr:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        stderr.contains(&format!("{switch} {REFUSAL}")),
        "{row}: the refusal names {switch}; stderr {stderr:?}"
    );
}

/// The rule's own rows: `a`, `a -df`, `m`, and the update forms, over a
/// name with no archive behind it. No archive is left and the source is
/// untouched.
#[test]
fn a_bare_password_on_a_create_writes_and_deletes_nothing() {
    let base = work("create");
    let tools = tools(&base);
    let forms: [&[&str]; 6] = [
        &["a"],
        &["a", "-df"],
        &["a", "-dw"],
        &["m"],
        &["mf"],
        &["u"],
    ];
    for (tool, exe) in &tools {
        for switch in ["-p", "-hp"] {
            for form in forms {
                let row = format!("{tool} {} {switch}", form.join(" "));
                let dir = base.join(format!("{tool}{switch}{}", form.join("")));
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join("src.txt"), SOURCE).unwrap();
                let mut args: Vec<&str> = form.to_vec();
                args.extend([switch, "-m0", "new.rar", "src.txt"]);
                let out = run(exe, &dir, &args);
                assert_refused(&row, &out, switch);
                assert_eq!(
                    left_behind(&dir),
                    Vec::<String>::new(),
                    "{row}: an archive was left"
                );
                assert_eq!(
                    std::fs::read(dir.join("src.txt")).ok().as_deref(),
                    Some(SOURCE),
                    "{row}: the source was deleted or changed"
                );
            }
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// The commands that modify an archive that is already there: it is left
/// byte for byte as it was.
#[test]
fn a_bare_password_on_an_edit_changes_nothing() {
    let base = work("edit");
    let tools = tools(&base);
    std::fs::write(base.join("keep.txt"), SOURCE).unwrap();
    let made = run(
        &exe_copy::rarfast(),
        &base,
        &["a", "-m0", "-idq", "base.rar", "keep.txt"],
    );
    assert_eq!(made.status.code(), Some(0), "the base archive: {made:?}");
    let original = std::fs::read(base.join("base.rar")).unwrap();
    let forms: [&[&str]; 9] = [
        &["a"],
        &["u"],
        &["f"],
        &["d"],
        &["rn", "keep.txt", "renamed.txt"],
        &["c"],
        &["k"],
        &["rr"],
        &["ch"],
    ];
    for (tool, exe) in &tools {
        for switch in ["-p", "-hp"] {
            for form in forms {
                let row = format!("{tool} {} {switch}", form.join(" "));
                let dir = base.join(format!("{tool}{switch}{}", form.join("")));
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join("arc.rar"), &original).unwrap();
                std::fs::write(dir.join("keep.txt"), b"a newer copy\n").unwrap();
                let (word, rest) = form.split_first().unwrap();
                let mut args = vec![*word, switch, "arc.rar"];
                if rest.is_empty() {
                    if matches!(*word, "a" | "u" | "f" | "d") {
                        args.push("keep.txt");
                    }
                } else {
                    args.extend(rest);
                }
                let out = run(exe, &dir, &args);
                assert_refused(&row, &out, switch);
                assert!(
                    std::fs::read(dir.join("arc.rar")).unwrap() == original,
                    "{row}: the archive changed"
                );
                assert_eq!(
                    std::fs::read(dir.join("keep.txt")).unwrap(),
                    b"a newer copy\n",
                    "{row}: the source changed"
                );
            }
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}

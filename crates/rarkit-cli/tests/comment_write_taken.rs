//! `cw` honours the overwrite switches and asks before it writes over a
//! file, and the answers are rar 7.23's.
//!
//! Until 17 Nov 2026 `cw <archive> <file>` wrote the comment over
//! whatever stood at `<file>`, whatever the line said: `rarfast cw -o-
//! arc.rar out.txt` replaced `out.txt`, exit 0. It was
//! reproduced at f7037b74d4.
//!
//! [`ROWS`] was measured on 17 Nov 2026 with `rar` 7.23 (an Apple silicon
//! Mac) over an archive whose comment is `the comment` and a line feed,
//! `out.txt` holding `OLD` before each row:
//!
//! ```text
//! <switches> / <standard input> => <exit> | <out.txt after> | <another file written, or ->
//! ```
//!
//! `-o-` leaves the file and says nothing more; `-o+` and `-y` replace
//! it; `-or` writes `out(1).txt` beside it; with none of them the
//! question `Overwrite out.txt?` is asked on standard error, `n` leaves
//! the file, `y` and `a` replace it, `r` reads a new name and writes
//! there, `q` ends the run (255), and standard input at its end ends it
//! with exit 12. A name that is free is written whatever the switches.
//!
//! Width and memory: every rarfast call states `-mt1`; the archive is a
//! few hundred bytes.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

/// rar 7.23, 17 Nov 2026. `none` is no switch; `eof` is standard input
/// at its end; a `\n` in the input is a line feed.
const ROWS: &str = "\
-o- / eof => 0 | OLD | -
-o+ / eof => 0 | the comment | -
-y / eof => 0 | the comment | -
-or / eof => 0 | OLD | out(1).txt
none / eof => 12 | OLD | -
none / n => 0 | OLD | -
none / y => 0 | the comment | -
none / a => 0 | the comment | -
none / q => 255 | OLD | -
none / r\\nnew.txt => 0 | OLD | new.txt";

const COMMENT: &str = "the comment\n";

struct Work(PathBuf);

impl Work {
    fn new(tag: &str) -> Work {
        let dir =
            std::env::temp_dir().join(format!("rarfast-cw-taken-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f.txt"), "a file\n").unwrap();
        std::fs::write(dir.join("note.txt"), COMMENT).unwrap();
        let work = Work(dir);
        let made = work.run(&["a", "-idq", "-znote.txt", "arc.rar", "f.txt"], None);
        assert!(made.status.success(), "rarfast a -z: {made:?}");
        work
    }

    /// `rarfast` with `args`, standard input `input` (none: at its end).
    fn run(&self, args: &[&str], input: Option<&str>) -> Output {
        let mut child = Command::new(PathBuf::from(env!("CARGO_BIN_EXE_rarfast")))
            .current_dir(&self.0)
            .arg(args[0])
            .arg("-mt1")
            .args(&args[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = child.stdin.take().unwrap();
            if let Some(input) = input {
                stdin.write_all(input.as_bytes()).unwrap();
            }
        }
        child.wait_with_output().unwrap()
    }

    /// The files beside the archive and its two sources, sorted.
    fn others(&self) -> String {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| !matches!(name.as_str(), "arc.rar" | "f.txt" | "note.txt" | "out.txt"))
            .collect();
        names.sort_unstable();
        if names.is_empty() {
            "-".to_owned()
        } else {
            names.join(" ")
        }
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn cw_over_a_file_that_is_there_answers_as_the_reference_does() {
    let mut wrong = Vec::new();
    for (at, row) in ROWS.lines().enumerate() {
        let (asked, answer) = row.split_once(" => ").unwrap();
        let (switch, input) = asked.split_once(" / ").unwrap();
        let mut answer = answer.split(" | ");
        let (exit, kept, other) = (
            answer.next().unwrap(),
            answer.next().unwrap(),
            answer.next().unwrap(),
        );
        let work = Work::new(&at.to_string());
        std::fs::write(work.0.join("out.txt"), "OLD").unwrap();
        let mut args = vec!["cw"];
        if switch != "none" {
            args.push(switch);
        }
        args.extend(["arc.rar", "out.txt"]);
        let input = (input != "eof").then(|| format!("{}\n", input.replace("\\n", "\n")));
        let output = work.run(&args, input.as_deref());
        let got_exit = output
            .status
            .code()
            .map_or("signal".to_owned(), |c| c.to_string());
        let got_kept = std::fs::read_to_string(work.0.join("out.txt")).unwrap();
        let got_other = work.others();
        let kept_ok = got_kept.trim_end_matches('\n') == kept;
        // A file written beside it holds the comment.
        let other_ok = got_other == other
            && (other == "-" || std::fs::read_to_string(work.0.join(other)).unwrap() == COMMENT);
        if got_exit != exit || !kept_ok || !other_ok {
            wrong.push(format!(
                "cw {switch} / {input:?}\n  rar 7.23: exit {exit}, out.txt {kept:?}, also \
                 {other}\n  rarfast:  exit {got_exit}, out.txt {got_kept:?}, also \
                 {got_other}\n  stderr: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} rows differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn cw_never_overwrite_writes_a_name_that_is_free() {
    let work = Work::new("free");
    let output = work.run(&["cw", "-o-", "arc.rar", "new.txt"], None);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        std::fs::read_to_string(work.0.join("new.txt")).unwrap(),
        COMMENT
    );
}

/// SPEC-CLI 9.4 W8, SPEC-F 3.8.3: `cw` never writes THROUGH a symbolic
/// link at its target. `out.txt` leads to `outside/victim.txt` (a file,
/// and then nothing); `-o+`, `-y` and the answer `y` replace the LINK
/// with a regular file holding the comment, and `victim.txt` keeps its
/// bytes (or is never made); nothing is left beside the name; `-o-`
/// leaves the link. Reproduced 19 Nov 2026 (sweep item CLI-4): all three
/// wrote the comment over `victim.txt` and left the link. rar 7.23
/// replaces the link to a file and writes through the link to nothing;
/// W8 chooses never.
#[cfg(unix)]
#[test]
fn cw_replaces_a_link_and_never_writes_through_it() {
    for leads_to_nothing in [false, true] {
        for (at, (switch, input)) in [
            (Some("-o+"), None),
            (Some("-y"), None),
            (None, Some("y\n")),
            (Some("-o-"), None),
        ]
        .into_iter()
        .enumerate()
        {
            let work = Work::new(&format!("link-{leads_to_nothing}-{at}"));
            let outside = work.0.join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            let victim = outside.join("victim.txt");
            if !leads_to_nothing {
                std::fs::write(&victim, "VICTIM").unwrap();
            }
            std::os::unix::fs::symlink("outside/victim.txt", work.0.join("out.txt")).unwrap();
            let mut args = vec!["cw"];
            args.extend(switch);
            args.extend(["arc.rar", "out.txt"]);
            let output = work.run(&args, input);
            let shown = format!("{switch:?} {input:?} to nothing {leads_to_nothing}: {output:?}");
            assert_eq!(output.status.code(), Some(0), "{shown}");
            let victim_now = std::fs::read_to_string(&victim).ok();
            let link_now = std::fs::symlink_metadata(work.0.join("out.txt")).unwrap();
            assert_eq!(
                victim_now,
                (!leads_to_nothing).then(|| "VICTIM".to_owned()),
                "written through the link: {shown}"
            );
            assert_eq!(work.others(), "outside", "left beside the name: {shown}");
            if switch == Some("-o-") {
                assert!(link_now.file_type().is_symlink(), "{shown}");
            } else {
                assert!(link_now.file_type().is_file(), "{shown}");
                assert_eq!(
                    std::fs::read_to_string(work.0.join("out.txt")).unwrap(),
                    COMMENT,
                    "{shown}"
                );
            }
        }
    }
}

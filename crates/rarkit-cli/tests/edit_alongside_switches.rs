//! The switches that may stand beside every command that rewrites an
//! archive (`d`, `rn`, `k`, `ch`, `c`, `rr`) are honoured, in the
//! reference's order: `-z<file>` sets the comment, `-rr[N]` adds a
//! recovery record, `-k` locks the archive, `-tk` keeps the archive file's
//! time and `-tl` dates it by its newest member.
//!
//! Until 19 Nov 2026 `d`, `rn`, `k`, `c` and `rr` read every one of them
//! and dropped it, and `ch` dropped `-z` and `-tl`, exit 0 (the 18 Nov
//! sweep's item 4; reproduced at 9d71e7d1eb).
//!
//! [`ROWS`] was measured on 19 Nov 2026 with `rar` 7.23 (an Apple silicon
//! Mac) over `base.rar`: `a.txt` (4 bytes, dated 1 Jan 2020) and `b.txt`
//! (8 bytes, 1 Jan 2021), stored, the archive file dated 1 Jan 2019, with
//! `c.txt` holding `THE COMMENT` and `o.txt` `OTHER NOTE` beside it:
//!
//! ```text
//! <line> => <exit> | <Details line> | <comment> | <archive file's time> | <stdout lines>
//! ```
//!
//! The time is `kept` (1 Jan 2019), `newest` (1 Jan 2021) or `now`; the
//! lines are stdout's, empty lines and the counter left out. Of `-tk` and
//! `-tl` together the reference honours the LAST, on every command here;
//! rarfast refused the pair, exit 7, until 19 Nov 2026.
//!
//! Width and memory: every rarfast call states `-mt1`; the archive is a
//! few hundred bytes.

#![cfg(unix)]

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const ROWS: &str = "\
d -k t.rar a.txt => 0 | RAR 5, lock | - | now | Deleting from t.rar|Deleting a.txt|Locking archive|Done
d -rr5 t.rar a.txt => 0 | RAR 5, recovery record | - | now | Deleting from t.rar|Deleting a.txt|Adding the data recovery record|Done
d -zc.txt t.rar a.txt => 0 | RAR 5 | THE COMMENT | now | Reading comment from c.txt|Adding a comment to t.rar|Deleting from t.rar|Deleting a.txt|Done
d -tl t.rar a.txt => 0 | RAR 5 | - | newest | Deleting from t.rar|Deleting a.txt|Done
d -tk t.rar a.txt => 0 | RAR 5 | - | kept | Deleting from t.rar|Deleting a.txt|Done
d -k -rr5 -zc.txt -tk t.rar a.txt => 0 | RAR 5, recovery record, lock | THE COMMENT | kept | Reading comment from c.txt|Adding a comment to t.rar|Deleting from t.rar|Deleting a.txt|Adding the data recovery record|Locking archive|Done
d -zc.txt -rr5 t.rar nosuch => 10 | RAR 5 | - | kept | Reading comment from c.txt|Adding a comment to t.rar|Deleting from t.rar|No files to delete
d -znosuch.txt t.rar a.txt => 6 | RAR 5 | - | now | Reading comment from nosuch.txt|Deleting from t.rar|Deleting a.txt|Done
rn -zc.txt -k t.rar nosuch z.txt => 0 | RAR 5, lock | THE COMMENT | now | Processing archive t.rar|Reading comment from c.txt|Adding a comment to t.rar|Locking archive|Done
rn -k -rr5 -zc.txt t.rar a.txt z.txt => 0 | RAR 5, recovery record, lock | THE COMMENT | now | Processing archive t.rar|Reading comment from c.txt|Adding a comment to t.rar|Renaming a.txt to z.txt|Adding the data recovery record|Locking archive|Done
rn -tl t.rar a.txt z.txt => 0 | RAR 5 | - | newest | Processing archive t.rar|Renaming a.txt to z.txt|Done
k -rr5 -zc.txt t.rar => 0 | RAR 5, recovery record, lock | THE COMMENT | now | Processing archive t.rar|Reading comment from c.txt|Adding a comment to t.rar|Adding the data recovery record|Locking archive|Done
k -tk t.rar => 0 | RAR 5, lock | - | kept | Processing archive t.rar|Locking archive|Done
rr5 -k -zc.txt t.rar => 0 | RAR 5, recovery record, lock | THE COMMENT | now | Processing archive t.rar|Reading comment from c.txt|Adding a comment to t.rar|Adding the data recovery record|Locking archive|Done
rr5 -tl t.rar => 0 | RAR 5, recovery record | - | newest | Processing archive t.rar|Adding the data recovery record|Done
ch -k t.rar => 0 | RAR 5, lock | - | now | Processing archive t.rar|Locking archive|Done
ch -zc.txt -tl t.rar => 0 | RAR 5 | THE COMMENT | newest | Processing archive t.rar|Reading comment from c.txt|Adding a comment to t.rar|Done
ch -znosuch.txt -k t.rar => 6 | RAR 5, lock | - | now | Processing archive t.rar|Reading comment from nosuch.txt|Locking archive|Done
c -zo.txt -k -rr5 -tk t.rar => 0 | RAR 5, recovery record, lock | OTHER NOTE | kept | Processing archive t.rar|Reading comment from o.txt|Adding a comment to t.rar|Adding the data recovery record|Locking archive|Done
d -tk -tl t.rar a.txt => 0 | RAR 5 | - | newest | Deleting from t.rar|Deleting a.txt|Done
d -tl -tk t.rar a.txt => 0 | RAR 5 | - | kept | Deleting from t.rar|Deleting a.txt|Done
rn -tk -tl t.rar a.txt z.txt => 0 | RAR 5 | - | newest | Processing archive t.rar|Renaming a.txt to z.txt|Done
rn -tl -tk t.rar a.txt z.txt => 0 | RAR 5 | - | kept | Processing archive t.rar|Renaming a.txt to z.txt|Done
k -tk -tl t.rar => 0 | RAR 5, lock | - | newest | Processing archive t.rar|Locking archive|Done
k -tl -tk t.rar => 0 | RAR 5, lock | - | kept | Processing archive t.rar|Locking archive|Done
rr5 -tk -tl t.rar => 0 | RAR 5, recovery record | - | newest | Processing archive t.rar|Adding the data recovery record|Done
rr5 -tl -tk t.rar => 0 | RAR 5, recovery record | - | kept | Processing archive t.rar|Adding the data recovery record|Done
ch -tk -tl t.rar => 0 | RAR 5 | - | newest | Processing archive t.rar|Done
ch -tl -tk t.rar => 0 | RAR 5 | - | kept | Processing archive t.rar|Done
c -zo.txt -tk -tl t.rar => 0 | RAR 5 | OTHER NOTE | newest | Processing archive t.rar|Reading comment from o.txt|Adding a comment to t.rar|Done
c -zo.txt -tl -tk t.rar => 0 | RAR 5 | OTHER NOTE | kept | Processing archive t.rar|Reading comment from o.txt|Adding a comment to t.rar|Done";

/// 1 Jan 2019, 2020 and 2021, midnight UTC, as seconds.
const ARCHIVE_TIME: u64 = 1_546_300_800;
const OLDER: u64 = 1_577_836_800;
const NEWER: u64 = 1_609_459_200;

struct Work(PathBuf);

impl Work {
    fn new(tag: &str) -> Work {
        let dir = std::env::temp_dir().join(format!(
            "rarfast-edit-alongside-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let work = Work(dir);
        work.write_dated("a.txt", b"aaaa", OLDER);
        work.write_dated("b.txt", b"bbbbbbbb", NEWER);
        std::fs::write(work.0.join("c.txt"), "THE COMMENT\n").unwrap();
        std::fs::write(work.0.join("o.txt"), "OTHER NOTE\n").unwrap();
        let made = work.run(&["a", "-idq", "-m0", "t.rar", "a.txt", "b.txt"]);
        assert!(made.status.success(), "{made:?}");
        work.date("t.rar", ARCHIVE_TIME);
        work
    }

    fn write_dated(&self, name: &str, bytes: &[u8], seconds: u64) {
        std::fs::write(self.0.join(name), bytes).unwrap();
        self.date(name, seconds);
    }

    fn date(&self, name: &str, seconds: u64) {
        std::fs::OpenOptions::new()
            .write(true)
            .open(self.0.join(name))
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
            .unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rarfast"))
            .current_dir(&self.0)
            .arg(args[0])
            .arg("-mt1")
            .args(&args[1..])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// The `Details` line of `t.rar`'s listing, and its comment (`-` for
    /// none).
    fn listed(&self) -> (String, String) {
        let listed = self.run(&["lt", "t.rar"]);
        assert!(listed.status.success(), "{listed:?}");
        let text = String::from_utf8(listed.stdout).unwrap();
        let details = text
            .lines()
            .find_map(|line| line.strip_prefix("Details: "))
            .unwrap_or("?")
            .to_owned();
        let comment = match text.split_once("Archive comment:\n") {
            Some((_, rest)) => rest.lines().next().unwrap_or("").to_owned(),
            None => "-".to_owned(),
        };
        (details, comment)
    }

    /// How `t.rar` is dated: `kept`, `newest`, or `now` for anything
    /// later than the members.
    fn dated(&self) -> String {
        let time = std::fs::metadata(self.0.join("t.rar"))
            .unwrap()
            .modified()
            .unwrap();
        let at = |seconds| UNIX_EPOCH + Duration::from_secs(seconds);
        if time == at(ARCHIVE_TIME) {
            "kept".to_owned()
        } else if time == at(NEWER) {
            "newest".to_owned()
        } else if time > SystemTime::now() - Duration::from_secs(3600) {
            "now".to_owned()
        } else {
            format!("{time:?}")
        }
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn every_rewriting_command_honours_the_switches_beside_it_as_the_reference_does() {
    let mut wrong = Vec::new();
    for (at, row) in ROWS.lines().enumerate() {
        let (line, answer) = row.split_once(" => ").unwrap();
        let mut answer = answer.split(" | ");
        let mut field = || answer.next().unwrap();
        let (exit, details, comment, dated, lines) = (field(), field(), field(), field(), field());
        let work = Work::new(&at.to_string());
        let args: Vec<&str> = line.split(' ').collect();
        let output = work.run(&args);
        let got_exit = output
            .status
            .code()
            .map_or("signal".to_owned(), |code| code.to_string());
        let (got_details, got_comment) = work.listed();
        let got_dated = work.dated();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let got_lines: Vec<String> = stdout
            .split('\n')
            .map(|line| {
                // The counter after the record's line: backspaces and
                // percentages.
                let line = line.split('\u{8}').next().unwrap_or("");
                line.trim_end().to_owned()
            })
            .filter(|line| !line.is_empty())
            .collect();
        let got_lines = got_lines.join("|");
        if got_exit != exit
            || got_details != details
            || got_comment != comment
            || got_dated != dated
            || got_lines != lines
        {
            wrong.push(format!(
                "{line}\n  rar 7.23: exit {exit}, {details:?}, comment {comment:?}, {dated}, \
                 {lines}\n  rarfast:  exit {got_exit}, {got_details:?}, comment {got_comment:?}, \
                 {got_dated}, {got_lines}\n  stderr: {}",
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

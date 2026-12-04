//! The question the creator side asks about a file in the way of one it
//! writes (`rc`'s rebuilt volumes, `r`'s `fixed.` and `rebuilt.` archive,
//! `rv`'s recovery volumes), and what the overwrite switches answer for
//! it. One question for all three, so that each takes the same answers.

use super::super::unrar::{self, Exit, Out};
use super::args::Options;
use super::repair::{answer, free_name, stdin_failed, taken};

/// The standing answer to the question about a file in the way: each is
/// asked about, until `a` (all are replaced) or `e` (none is).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
    Each,
    All,
    Never,
}

/// The question, and the answers that stand for the rest of the run.
pub(super) struct Question<'a> {
    out: &'a Out,
    opts: &'a Options,
    asked: Asked,
}

impl<'a> Question<'a> {
    pub(super) fn new(out: &'a Out, opts: &'a Options) -> Question<'a> {
        Question {
            out,
            opts,
            asked: Asked::Each,
        }
    }

    /// Whether [`Question::answer`] would print the question now, for a
    /// caller that ends a line of its own first.
    pub(super) fn will_ask(&self) -> bool {
        self.opts.shared.overwrite == unrar::args::Overwrite::Ask
            && !self.opts.shared.assume_yes
            && self.asked == Asked::Each
    }

    /// What the switches say of a file standing at `path`, a name this
    /// run wants: the name to write under (`path` itself to replace what
    /// stands there), `None` to leave it and write nothing, or the exit
    /// of a question nobody answered.
    pub(super) fn answer(&mut self, path: &str) -> Result<Option<String>, Exit> {
        use unrar::args::Overwrite;
        match self.opts.shared.overwrite {
            Overwrite::Always => Ok(Some(path.to_owned())),
            Overwrite::Never => Ok(None),
            // SPEC-CLI 9.2 O8: the least numbered name that is free.
            Overwrite::Rename => {
                let at = path.rfind(['/', '\\']).map_or(0, |slash| slash + 1);
                let (directory, name) = path.split_at(at);
                Ok(
                    free_name(name, |candidate| taken(&format!("{directory}{candidate}")))
                        .map(|free| format!("{directory}{free}")),
                )
            }
            Overwrite::Ask => self.ask_unless_yes(path),
        }
    }

    /// The question about `path` unless `-y` answers it: [`Question::ask`].
    pub(super) fn ask_unless_yes(&mut self, path: &str) -> Result<Option<String>, Exit> {
        if self.opts.shared.assume_yes {
            Ok(Some(path.to_owned()))
        } else {
            self.ask(path)
        }
    }

    /// The question about what stands at `path`, and its answer: as
    /// [`Question::answer`] has it.
    ///
    /// The answers are the ones the tool's question has where a file is
    /// extracted over another, read a line each from standard input by
    /// the line's first letter in either case: `y` this one; `n` not
    /// this one; `a` this and every later one; `e` none from here on;
    /// `r` a new name, read after `Enter new name: ` on standard output
    /// (a bare name goes beside `path`), and asked about in its turn
    /// when it is taken too; `q` ends the run, `Program aborted`, exit
    /// 255. Any other line, an empty one among them, prints the choices
    /// again. The input at its end is exit 12. Measured on rar 7.23 for
    /// `r` (11 Nov 2026): `q` exits 255, an unknown line asks again, and
    /// `r` takes the name typed.
    fn ask(&mut self, path: &str) -> Result<Option<String>, Exit> {
        const CHOICES: &str = "[Y]es, [N]o, [A]ll, n[E]ver, [R]ename, [Q]uit ";
        match self.asked {
            Asked::All => return Ok(Some(path.to_owned())),
            Asked::Never => return Ok(None),
            Asked::Each => {}
        }
        self.out.warn(&format!("\n\nOverwrite {path}?\n{CHOICES}"));
        loop {
            let Some(line) = answer() else {
                return Err(stdin_failed(self.out));
            };
            match line.bytes().next().map(|b| b.to_ascii_lowercase()) {
                Some(b'y') => return Ok(Some(path.to_owned())),
                Some(b'n') => return Ok(None),
                Some(b'a') => {
                    self.asked = Asked::All;
                    return Ok(Some(path.to_owned()));
                }
                Some(b'e') => {
                    self.asked = Asked::Never;
                    return Ok(None);
                }
                Some(b'q') => {
                    self.out.say("\nProgram aborted\n");
                    return Err(Exit::Interrupted);
                }
                Some(b'r') => {
                    self.out.say("Enter new name: ");
                    let Some(typed) = answer() else {
                        return Err(stdin_failed(self.out));
                    };
                    self.out.say("\n");
                    let named = if typed.contains(['/', '\\']) {
                        typed
                    } else {
                        let at = path.rfind(['/', '\\']).map_or(0, |slash| slash + 1);
                        format!("{}{typed}", &path[..at])
                    };
                    return if taken(&named) {
                        self.ask(&named)
                    } else {
                        Ok(Some(named))
                    };
                }
                _ => self.out.warn(&format!("\n{CHOICES}")),
            }
        }
    }
}

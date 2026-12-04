//! Which lines with a bare `-p` or `-hp` beside a password a create
//! refuses: SPEC-CLI 15.1 W5, from the reference's W3a.
//!
//! A bare `-p` is refused wherever it stands on the line. A bare `-hp` is
//! refused unless a password was given BEFORE it, in which case the line
//! runs with that password and encrypted headers, as the reference's does
//! (W3a, measured on rar 7.23 for macOS arm64: `-psecret -hp` and
//! `-hpsecret -hp` write an archive `unrar t -psecret` passes, every other
//! order asks). So `-hp -psecret` is refused and `-psecret -hp` runs; a
//! reading by the line's final state does the reverse on both.
//!
//! Every row is `a <switches> -m0 e.rar src`, standard input closed, under
//! rarfast's own name and as `rar`.

#[path = "support/exe_copy.rs"]
mod exe_copy;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const REFUSAL: &str = "is read and not honoured yet; refused, and nothing was written";

fn work(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rarfast-pw-order-{}-{tag}", std::process::id()));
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

fn tools(dir: &Path) -> [(&'static str, PathBuf); 2] {
    let rar = exe_copy::tool_named(dir, "rar");
    exe_copy::copy_executable(&exe_copy::rarfast(), &rar);
    [("rarfast", exe_copy::rarfast()), ("rar", rar)]
}

/// `src/secret-name.txt`, under a fresh directory for one row.
fn row_dir(base: &Path, tag: &str) -> PathBuf {
    let dir = base.join(tag);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src/secret-name.txt"), b"the bytes\n").unwrap();
    dir
}

/// W3a's asking orders: each refused under W4, naming the bare switch.
#[test]
fn a_line_the_reference_asks_on_is_refused() {
    let base = work("refused");
    let tools = tools(&base);
    let rows: [(&[&str], &str); 6] = [
        (&["-hp", "-psecret"], "-hp"),
        (&["-hp", "-hpsecret"], "-hp"),
        (&["-p", "-psecret"], "-p"),
        (&["-psecret", "-p"], "-p"),
        (&["-p", "-hpsecret"], "-p"),
        (&["-hpsecret", "-p"], "-p"),
    ];
    for (tool, exe) in &tools {
        for (switches, named) in rows {
            let row = format!("{tool} a {}", switches.join(" "));
            let dir = row_dir(&base, &format!("{tool}{}", switches.join("")));
            let mut args = vec!["a"];
            args.extend(switches);
            args.extend(["-m0", "e.rar", "src"]);
            let out = run(exe, &dir, &args);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(7), "{row}: exit; stderr {stderr:?}");
            assert!(
                stderr.contains(&format!("{named} {REFUSAL}")),
                "{row}: names {named}; stderr {stderr:?}"
            );
            assert!(!dir.join("e.rar").exists(), "{row}: an archive was written");
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// W3a's two orders that do not ask: the line runs with the password
/// given first, and the headers are encrypted.
#[test]
fn a_bare_hp_after_a_password_runs_with_it() {
    let base = work("runs");
    let tools = tools(&base);
    let rows: [&[&str]; 2] = [&["-psecret", "-hp"], &["-hpsecret", "-hp"]];
    for (tool, exe) in &tools {
        for switches in rows {
            let row = format!("{tool} a {}", switches.join(" "));
            let dir = row_dir(&base, &format!("{tool}{}", switches.join("")));
            let mut args = vec!["a"];
            args.extend(switches);
            args.extend(["-m0", "e.rar", "src"]);
            let out = run(exe, &dir, &args);
            assert_eq!(
                out.status.code(),
                Some(0),
                "{row}: exit; stdout {:?} stderr {:?}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let bytes = std::fs::read(dir.join("e.rar")).expect("the archive");
            assert!(
                !bytes.windows(15).any(|w| w == b"secret-name.txt"),
                "{row}: a member name is stored in the clear"
            );
            let test = run(&exe_copy::rarfast(), &dir, &["t", "-psecret", "e.rar"]);
            assert_eq!(
                test.status.code(),
                Some(0),
                "{row}: t -psecret; stdout {:?} stderr {:?}",
                String::from_utf8_lossy(&test.stdout),
                String::from_utf8_lossy(&test.stderr)
            );
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}

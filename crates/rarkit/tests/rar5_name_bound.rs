//! A RAR 5 member name whose file header could not be read is refused,
//! never written (spec G 3.2: "The header size field is at most three
//! bytes"; SPEC-F 3.2.2 R2: so a header is at most 2,097,151 bytes after
//! that field, and one past it stops the reference with "Corrupt header
//! is found").
//!
//! The writer used to have no upper bound on a RAR 5 name and returned
//! Ok for headers no reader accepts. Spec G section 4's limits row
//! "Member name, RAR 5": at most 65,536 bytes, refused when the member is
//! added; reference unrar lists, tests and names a longer name by its
//! first 65,536 bytes only.

use std::io::Write as _;
use std::process::Command;

use rarkit::{ErrorKind, MemberSpec, Payload, WriteOptions, Writer};

/// The format's bound on what follows a header's size field.
const HEADER_MOST: usize = 2_097_151;

/// Spec G section 4's bound on a RAR 5 member name.
const NAME_MOST: usize = 65_536;

fn add_named(name: &[u8]) -> rarkit::Result<Vec<u8>> {
    let mut writer = Writer::new(WriteOptions::default())?;
    writer.add(MemberSpec {
        name,
        payload: Payload::Bytes(b"hello"),
        mtime: None,
        attributes: 0o644,
        host_os: rarkit::HostOs::Unix,
        is_directory: false,
    })?;
    let mut out = Vec::new();
    writer.finish_into(&mut out)?;
    Ok(out)
}

#[test]
fn a_name_past_the_bound_is_refused() {
    for len in [
        NAME_MOST + 1,
        100_000,
        HEADER_MOST,
        HEADER_MOST + 1,
        2 << 20,
        3 << 20,
    ] {
        let name = vec![b'a'; len];
        match add_named(&name) {
            Ok(archive) => panic!(
                "a name of {len} bytes was written ({} byte archive)",
                archive.len()
            ),
            Err(error) => assert!(
                matches!(
                    error.kind(),
                    ErrorKind::Corrupt(rarkit::Corruption::MemberName)
                ),
                "a name of {len} bytes: {error}"
            ),
        }
    }
}

/// The longest name the bound admits is written, and reference `unrar lb`
/// names the member by all of it, where unrar is on PATH.
#[test]
fn a_long_name_inside_the_bound_is_written_and_read() {
    let len = NAME_MOST;
    let name = vec![b'n'; len];
    let archive = add_named(&name).expect("a name inside the bound");
    if !Command::new("unrar")
        .arg("-iver")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        eprintln!("reference unrar is not on PATH: not judged");
        return;
    }
    let dir = std::env::temp_dir().join(format!("rarkit-name-bound-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a work directory");
    let path = dir.join("n.rar");
    std::fs::File::create(&path)
        .and_then(|mut f| f.write_all(&archive))
        .expect("the archive");
    let listed = Command::new("unrar")
        .arg("lb")
        .arg(&path)
        .output()
        .expect("unrar runs");
    let listed_name = String::from_utf8_lossy(&listed.stdout);
    assert_eq!(
        listed_name.trim_end().len(),
        len,
        "unrar lb names the member by {} bytes",
        listed_name.trim_end().len()
    );
    let run = Command::new("unrar")
        .arg("t")
        .arg(&path)
        .output()
        .expect("unrar runs");
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success() && stdout.contains("All OK") && stderr.trim().is_empty(),
        "unrar t: {:?}\n{}\n{}",
        run.status.code(),
        &stdout[stdout.len().saturating_sub(400)..],
        &stderr[stderr.len().saturating_sub(400)..]
    );
}

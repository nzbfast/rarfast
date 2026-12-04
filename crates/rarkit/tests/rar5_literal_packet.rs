//! SPEC-H2 3.4 and 3.5: compressed RAR 5 members over a media-like alphabet,
//! where most literals are coded in eight bits and the literal batch's
//! sixteen-code packet takes them on aarch64 (`rar5_lz::tape::packet`),
//! read by rarkit exactly as reference `unrar` 7.23 reads them.
//!
//! Both members are past the size at which a member decodes on tape lanes
//! (16 MiB), so this is the shipped path with the shipped caps: one member
//! literal-heavy, one as match-heavy as the batch's gate still admits
//! (about one match a ten steps; one in eight and the literals fall to
//! nine bits). Written by reference `rar` at level 3 (not solid) and level
//! 5 (solid), read by rarkit at one, four and the default number of
//! workers and by reference `unrar`, whose output must be the input and
//! say nothing on stderr. The block-level proof that packets run on such
//! blocks, and take what the scalar decode takes, is the lib test
//! `rar_made_blocks_by_packet_are_the_scalar_decode`. SKIPS BY NAME where
//! `rar` or `unrar` is not on PATH.

use std::process::Command;
use std::sync::Arc;

use rarkit::{extract, Disposition, MemberInfo, RangeSource, ReadOptions, Result, Sink};

#[derive(Default)]
struct Collect(Vec<(Vec<u8>, Vec<u8>)>);

impl Sink for Collect {
    type Out = Vec<u8>;

    fn open(&mut self, member: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        self.0.push((member.name.to_vec(), Vec::new()));
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(
        &mut self,
        _member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        _outcome: &rarkit::MemberOutcome,
    ) -> Result<()> {
        if let (Some(bytes), Some(last)) = (out, self.0.last_mut()) {
            last.1 = bytes;
        }
        Ok(())
    }
}

/// Bytes over a media-like alphabet: eight values twice as likely as 200
/// others and 48 rare ones. `matchy` copies a run of 3 to 12 bytes from
/// up to 4 KiB back about one step in ten instead.
fn media_bytes(seed: u64, len: usize, matchy: bool) -> Vec<u8> {
    let mut rng = rarkit_testdata::Seeded::new(seed);
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        if matchy && out.len() > 4096 && rng.below(10) == 0 {
            let back = 1 + rng.below(4096) as usize;
            for _ in 0..3 + rng.below(10) {
                out.push(out[out.len() - back]);
            }
            continue;
        }
        let pick = rng.below(512) as usize;
        out.push(match pick {
            0..32 => (pick % 8) as u8,
            32..432 => 8 + ((pick - 32) / 2) as u8,
            _ => 208 + ((pick - 432) % 48) as u8,
        });
    }
    out.truncate(len);
    out
}

fn on_path(tool: &str) -> bool {
    Command::new(tool).arg("-?").output().is_ok()
}

#[test]
fn media_like_members_read_as_reference_unrar_reads_them_at_every_width() {
    if !on_path("rar") || !on_path("unrar") {
        eprintln!(
            "SKIPPED media-like members against unrar: reference rar or unrar is not on PATH"
        );
        return;
    }
    let dir = std::env::temp_dir().join(format!("rarkit-literal-packet-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a work directory");
    let members = [
        ("literal.bin", media_bytes(0x6c69_7473, 17 << 20, false)),
        ("match.bin", media_bytes(0x6d61_7463, 17 << 20, true)),
    ];
    for (name, bytes) in &members {
        std::fs::write(dir.join(name), bytes).expect("an input");
    }
    for (level, solid) in [("-m3", "-s-"), ("-m5", "-s")] {
        let what = format!("{level} {solid}");
        let archive = dir.join(format!("set{level}{solid}.rar"));
        let made = Command::new("rar")
            .args(["a", "-ma5", level, solid, "-ep", "-idq", "-y"])
            .arg(&archive)
            .args(members.iter().map(|(name, _)| dir.join(name)))
            .output()
            .expect("rar runs");
        assert!(made.status.success(), "{what}: rar refused\n{made:?}");
        let out = dir.join(format!("x{level}{solid}"));
        std::fs::create_dir_all(&out).expect("an output directory");
        let unpacked = Command::new("unrar")
            .args(["x", "-y", "-idq"])
            .arg(&archive)
            .current_dir(&out)
            .output()
            .expect("unrar runs");
        assert!(
            unpacked.status.success() && unpacked.stderr.is_empty(),
            "{what}: unrar refused\n{unpacked:?}"
        );
        let bytes = std::fs::read(&archive).expect("the archive");
        for workers in [Some(1), Some(4), None] {
            let mut options = ReadOptions::default();
            options.workers = workers;
            let source: Arc<dyn RangeSource> = Arc::new(bytes.clone());
            let mut sink = Collect::default();
            extract(vec![source], &options, &mut sink, &mut ())
                .unwrap_or_else(|e| panic!("{what} {workers:?}: rarkit: {e}"));
            assert_eq!(sink.0.len(), members.len(), "{what} {workers:?}");
            for (name, got) in &sink.0 {
                let name = String::from_utf8_lossy(name).into_owned();
                let reference = std::fs::read(out.join(&name)).expect("unrar's output");
                let input = &members
                    .iter()
                    .find(|(n, _)| *n == name)
                    .expect("a member")
                    .1;
                assert!(&reference == input, "{what}: unrar read {name} differently");
                assert!(
                    got == &reference,
                    "{what} {workers:?}: rarkit read {name} differently from unrar"
                );
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

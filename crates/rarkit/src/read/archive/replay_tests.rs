//! An opened archive's walk, replayed from its tables
//! ([`Archive::replay_into`]), gives the extraction walk the blocks a
//! fresh walk of its headers gives, field for field: over every archive
//! file in this repository's test trees, each volume opened on its own.
//! A volume the tables cannot give back whole must say so
//! ([`Archive::replays_under`]) and is not compared.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::{same_for_the_walk, Archive, Replay};
use crate::read::block::{Block, Fields, FileHdr};
use crate::read::reader::{BlockReader, ReadCtx};
use crate::read::ReadOptions;
use crate::source::RangeSource;

/// One block as the walk sees it, its names lifted out of the arena.
struct Seen {
    kind: crate::read::BlockKind,
    header: std::ops::Range<u64>,
    data: std::ops::Range<u64>,
    checksum_ok: bool,
    fields: String,
    file: Option<(FileHdr, Vec<u8>, Vec<u8>)>,
}

fn seen(block: &Block, arena: &[u8]) -> Seen {
    let file = match &block.fields {
        Fields::File(file) => {
            let name = arena[file.name.start as usize..file.name.end as usize].to_vec();
            let target = file
                .redirect
                .filter(|r| !r.in_content)
                .map(|r| arena[r.target()].to_vec())
                .unwrap_or_default();
            // Spans are the arena's and differ between the walks.
            let mut file = file.clone();
            file.name = 0..0;
            if let Some(r) = file.redirect.as_mut() {
                r.target_start = 0;
            }
            Some((file, name, target))
        }
        _ => None,
    };
    let fields = match &block.fields {
        Fields::Marker => "marker".to_string(),
        Fields::Main(main) => format!("{main:?}"),
        Fields::File(_) => "file".to_string(),
        Fields::End(end) => format!("{end:?}"),
        Fields::Encryption => "encryption".to_string(),
        Fields::Other => "other".to_string(),
    };
    Seen {
        kind: block.kind,
        header: block.header.clone(),
        data: block.data.clone(),
        checksum_ok: block.checksum_ok,
        fields,
        file,
    }
}

fn walked(src: &Arc<dyn RangeSource>, archive: &Archive, replay: bool) -> Vec<Seen> {
    let mut ctx = ReadCtx::new(ReadOptions::default());
    let mut reader = BlockReader::shared(
        Arc::clone(src),
        &mut ctx,
        archive.signature_format(),
        archive.start(),
    )
    .replayed(replay);
    let mut pos = Replay::default();
    let mut block = Block::empty();
    let mut out = Vec::new();
    loop {
        let more = if replay {
            archive.replay_into(&mut pos, &mut reader, &mut block)
        } else {
            reader.next_into(&mut block).expect("the open walked it")
        };
        if !more {
            return out;
        }
        out.push(seen(&block, reader.arena()));
    }
}

/// Every file under `dir`, skipping scripts and texts.
fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "vendor" || name == "target" {
            continue;
        }
        if path.is_dir() {
            files(&path, out);
        } else if ![".py", ".md", ".txt", ".tsv", ".sh", ".json", ".rs", ".toml"]
            .iter()
            .any(|ext| name.ends_with(ext))
        {
            out.push(path);
        }
    }
}

#[test]
fn a_replayed_walk_gives_the_blocks_a_fresh_walk_gives() {
    let root = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
    let mut paths = Vec::new();
    for dir in [
        "crates/rarkit/tests",
        "fixtures",
        "specs/vectors-F",
        "specs/vectors-G",
        "specs/vectors-CLI",
    ] {
        files(&root.join(dir), &mut paths);
    }
    paths.sort();
    let (mut opened, mut replayed) = (0, 0);
    let mut wrong = Vec::new();
    for path in &paths {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        if bytes.len() > 64 << 20 {
            continue;
        }
        let src: Arc<dyn RangeSource> = Arc::new(bytes);
        let Ok(archive) = Archive::open(Arc::clone(&src), &ReadOptions::default()) else {
            continue;
        };
        opened += 1;
        if !archive.replays_under(&ReadOptions::default()) {
            continue;
        }
        replayed += 1;
        let fresh = walked(&src, &archive, false);
        let again = walked(&src, &archive, true);
        let name = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .display()
            .to_string();
        if fresh.len() != again.len() {
            wrong.push(format!(
                "{name}: {} blocks, replayed {}",
                fresh.len(),
                again.len()
            ));
            continue;
        }
        for (i, (a, b)) in fresh.iter().zip(&again).enumerate() {
            let same_file = match (&a.file, &b.file) {
                (None, None) => true,
                (Some((fa, na, ta)), Some((fb, nb, tb))) => {
                    na == nb && ta == tb && same_for_the_walk(fa, fb)
                }
                _ => false,
            };
            if let (Some((fa, _, _)), Some((fb, _, _))) = (&a.file, &b.file) {
                if std::env::var("REPLAY_DIFF").is_ok() && !same_for_the_walk(fa, fb) {
                    eprintln!(
                        "{name}: unsound {} {} raw {:x} {:x} code {} {} unpack {} {} dict {:?} {:?} up {:?} {:?} ck {:?} {:?} mt {:?} {:?} ver {:?} {:?} svc {:?} {:?}",
                        fa.unsound(), fb.unsound(), fa.raw_checksum, fb.raw_checksum,
                        fa.method_code, fb.method_code, fa.unpack_version, fb.unpack_version,
                        fa.dictionary, fb.dictionary, fa.unpacked_size, fb.unpacked_size,
                        fa.checksum, fb.checksum, fa.mtime, fb.mtime, fa.file_version(), fb.file_version(),
                        fa.service, fb.service
                    );
                }
            }
            if a.kind != b.kind
                || a.header != b.header
                || a.data != b.data
                || a.checksum_ok != b.checksum_ok
                || a.fields != b.fields
                || !same_file
            {
                wrong.push(format!(
                    "{name}: block {i}: {:?} {:?} {:?} {} against {:?} {:?} {:?} {}",
                    a.kind, a.header, a.data, a.fields, b.kind, b.header, b.data, b.fields
                ));
                break;
            }
        }
    }
    eprintln!("{opened} volumes opened, {replayed} replayable");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // The sweep is not vacuous: most of the repository's archives are
    // neither enciphered nor damaged.
    assert!(replayed >= 300, "{replayed} of {opened} replayable");
}

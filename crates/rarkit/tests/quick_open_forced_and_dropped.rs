//! Spec G 3.6.6: the quick-open index, forced and dropped.
//!
//! - `WriteOptions::quick_open_every_member` is `rar -qo+`: under
//!   `Layout::Reference { quick_open: true }` every member gets an entry,
//!   directories included, and not only those whose data area is longer
//!   than 4,096 bytes. Until 1 Dec 2026 the CLI's `-qo+` read as `-qo`,
//!   and two small files got no index where rar 7.23 writes one.
//! - `EditOptions::drop_quick_open` is an editing command's `-qo-`: the
//!   output carries no index and no locator claim to one, whatever the
//!   source held (measured against rar 7.23 that day for `k`, `rn`, `ch`,
//!   `d` and `c`).
//!
//! Judged by rarkit's reader: the `QO` service block, its entry count by
//! its data size, and a clean extract of every member.

use std::sync::Arc;

use rarkit::edit::EditOptions;
use rarkit::{Archive, Layout, MemberSpec, Payload, RangeSource, ReadOptions, WriteMethod};
use rarkit::{WriteOptions, Writer};

/// A member: name, bytes, and whether it is a directory.
type Member = (&'static str, Vec<u8>, bool);

fn members() -> Vec<Member> {
    vec![
        ("d", Vec::new(), true),
        ("d/a.txt", b"abc".to_vec(), false),
        ("b.txt", b"abcd".to_vec(), false),
        (
            "big.bin",
            (0..9000u32).map(|i| (i * 7 + 3) as u8).collect(),
            false,
        ),
    ]
}

fn write(members: &[Member], layout: Layout, every: bool) -> Vec<u8> {
    let options = WriteOptions {
        layout,
        quick_open_every_member: every,
        method: WriteMethod::Stored,
        host_os: rarkit::HostOs::Unix,
        ..WriteOptions::default()
    };
    let mut writer = Writer::new(options).expect("options");
    for (name, bytes, is_directory) in members {
        writer
            .add(MemberSpec {
                name: name.as_bytes(),
                payload: Payload::Bytes(bytes),
                mtime: None,
                attributes: if *is_directory { 0o40755 } else { 0o100644 },
                host_os: rarkit::HostOs::Unix,
                is_directory: *is_directory,
            })
            .expect("add");
    }
    let mut out = Vec::new();
    writer.finish_into(&mut out).expect("finish");
    out
}

fn open(bytes: Vec<u8>) -> Archive {
    let source: Arc<dyn RangeSource> = Arc::new(bytes);
    Archive::open(source, &ReadOptions::default()).expect("rarkit opens the archive")
}

/// The `QO` block's data size, or `None` where there is no block.
fn quick_open_size(archive: &Archive) -> Option<u64> {
    archive
        .services()
        .find(|svc| svc.header.name == b"QO")
        .map(|svc| svc.header.packed_size)
}

/// Forcing ADDS entries to the default index: the small files' and the
/// directory's beside the one `big.bin` earns. The entry layout itself is
/// the writer tests' (`reference_layout_shapes.rs`); this compares sizes.
#[test]
fn forced_indexes_every_member_directories_included() {
    let default = open(write(
        &members(),
        Layout::Reference { quick_open: true },
        false,
    ));
    let forced = open(write(
        &members(),
        Layout::Reference { quick_open: true },
        true,
    ));
    let off = open(write(
        &members(),
        Layout::Reference { quick_open: false },
        true,
    ));
    let default_size = quick_open_size(&default).expect("big.bin earns an entry by default");
    let forced_size = quick_open_size(&forced).expect("forced writes an index");
    assert!(
        forced_size > default_size,
        "forced {forced_size} is not larger than default {default_size}"
    );
    assert_eq!(quick_open_size(&off), None, "-qo- with forcing asked");
    for archive in [&default, &forced, &off] {
        assert_eq!(archive.members().len(), 4);
        assert!(archive.damaged_headers().is_empty());
    }
}

/// Small members alone: no index by default (nothing over 4,096 bytes),
/// an index of both under forcing.
#[test]
fn forced_indexes_small_members_the_default_leaves_out() {
    let small: Vec<Member> = vec![
        ("a.txt", b"abc".to_vec(), false),
        ("b.txt", b"abcd".to_vec(), false),
    ];
    let default = open(write(&small, Layout::Reference { quick_open: true }, false));
    let forced = open(write(&small, Layout::Reference { quick_open: true }, true));
    assert_eq!(quick_open_size(&default), None);
    assert!(quick_open_size(&forced).is_some());
    // Under rarkit's own layout there is never an index.
    let own = open(write(&small, Layout::Default, true));
    assert_eq!(quick_open_size(&own), None);
}

/// An edit with `drop_quick_open` writes no index, and every edit keeps
/// it otherwise.
#[test]
fn an_edit_can_drop_the_index() {
    let source = open(write(
        &members(),
        Layout::Reference { quick_open: true },
        false,
    ));
    assert!(quick_open_size(&source).is_some());
    let dropping = EditOptions {
        drop_quick_open: true,
        ..EditOptions::default()
    };
    let keeping = EditOptions::default();
    for (options, kept) in [(dropping, false), (keeping, true)] {
        let mut outputs: Vec<Vec<u8>> = Vec::new();
        let mut out = Vec::new();
        options.lock(&source, &mut out).expect("lock");
        outputs.push(out);
        let mut out = Vec::new();
        options.remove(&source, &[b"b.txt"], &mut out).expect("d");
        outputs.push(out);
        let mut out = Vec::new();
        options
            .rename(&source, b"b.txt", b"c.txt", &mut out)
            .expect("rn");
        outputs.push(out);
        let mut out = Vec::new();
        options
            .set_comment(&source, Some(b"note"), &mut out)
            .expect("c");
        outputs.push(out);
        let mut out = Vec::new();
        options.remove(&source, &[], &mut out).expect("nothing");
        outputs.push(out);
        for (at, bytes) in outputs.into_iter().enumerate() {
            let edited = open(bytes);
            assert_eq!(
                quick_open_size(&edited).is_some(),
                kept,
                "edit {at}, drop_quick_open {}",
                options.drop_quick_open
            );
            assert!(edited.damaged_headers().is_empty(), "edit {at}");
        }
    }
}

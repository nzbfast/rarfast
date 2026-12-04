//! Level 5 by class (SPEC-H3 8.1) through the public `Writer`: a member
//! that is not lone takes level 3's lazy parse over the hash chains at 80
//! links where its first megabyte reads few far links a byte and where it
//! is under a megabyte; the lazy parse over the tree otherwise; a solid run
//! takes the class that most of its planned bytes take (SPEC-H3 8.1), read
//! from the heads of its sixteen largest members of a megabyte or more,
//! the chains at 72 links or the tree; and `WriteOptions::level5_tree`
//! keeps the tree for every one.
//!
//! Which plan a member took is pinned at the encoder, byte for byte against
//! the spelled plans
//! (`encode::tests::a_level_5_member_takes_the_chains_or_the_tree_by_the_reading_of_its_head`).
//! What is pinned here is that the class reaches the writer in every SHAPE
//! it writes: one member and many, bytes in memory and a reader, a member
//! of one window and of several, a solid set, a volume set, an encrypted
//! set, the RAR 4 family, any width; that the option moves level 5 and
//! nothing else; and that every archive reads back.
//!
//! A member's class is read off the default against the option: where the
//! two archives differ the member took the chains, and where they are the
//! same it kept the tree.
use rarkit::{
    extract, Disposition, Entropy, FilterPolicy, MemberInfo, MemberSpec, Password, Payload,
    RangeSource, Rar4Version, ReadOptions, Result, Sink, WriteFormat, WriteMethod, WriteOptions,
    Writer,
};
use std::sync::Arc;

const MIB: usize = 1 << 20;
const SECRET: &str = "level five";

/// Text whose head reads NEAR: the shared text's own 32 words, each of
/// which comes round so often that a chain is spent inside the window
/// it starts in (measured 11 Oct 2026: 2.6 far links a byte, where the
/// cut-off is 7.0).
fn near(len: usize, seed: u64) -> Vec<u8> {
    rarkit_testdata::chatter(seed, len)
}

/// Text whose head reads FAR: a vocabulary of 32,768 words, most of them
/// met again only megabytes on, the way a word list reads (measured
/// 11 Oct 2026: 16.0 far links a byte and next to no long match in the head).
fn far(len: usize, seed: u64) -> Vec<u8> {
    rarkit_testdata::chatter_of(seed, 1 << 15, len)
}

/// [`far`] text with one of 256 phrases of 24 letters after every twenty
/// words: it reads as far as [`far`] does, and a greedy parse of its head
/// takes thousands of long matches where [`far`]'s takes next to none.
fn far_phrased(len: usize, seed: u64) -> Vec<u8> {
    let words = far(len, seed);
    let phrases: Vec<Vec<u8>> = (0..256u32)
        .map(|phrase| {
            let mut letters = rarkit_testdata::Seeded::new(u64::from(phrase));
            (0..24).map(|_| b'A' + letters.below(26) as u8).collect()
        })
        .collect();
    let mut text = Vec::with_capacity(len + 64);
    let mut pick = rarkit_testdata::Seeded::new(seed);
    for (index, word) in words.split(|&byte| byte == b' ').enumerate() {
        if text.len() >= len {
            break;
        }
        text.extend_from_slice(word);
        text.push(b' ');
        if index % 20 == 19 {
            text.extend_from_slice(&phrases[pick.index(phrases.len())]);
            text.push(b' ');
        }
    }
    text.resize(len, b' ');
    text
}

#[derive(Clone, Copy)]
struct Arm {
    level: u8,
    rar4: bool,
    solid: bool,
    reader: bool,
    tree: bool,
    optimal: bool,
    /// `WriteOptions::level5_far_links_only`: the class without its second
    /// statistic.
    far_only: bool,
    workers: usize,
    password: bool,
    /// A volume cap, for a volume set.
    volume: Option<u64>,
    /// `WriteOptions::solid_store`, on by default as the option is.
    solid_store: bool,
}

const DEFAULT: Arm = Arm {
    level: 5,
    rar4: false,
    solid: false,
    reader: false,
    tree: false,
    optimal: false,
    far_only: false,
    workers: 4,
    password: false,
    volume: None,
    solid_store: true,
};

/// The archive's volumes, read back against `members` before they are
/// handed over.
fn write(arm: Arm, members: &[Vec<u8>]) -> Vec<Vec<u8>> {
    write_entries(arm, members, &[])
}

/// [`write`] with the members at `dirs` added as DIRECTORIES (their bytes
/// given empty).
fn write_entries(arm: Arm, members: &[Vec<u8>], dirs: &[usize]) -> Vec<Vec<u8>> {
    let mut writer = Writer::new(WriteOptions {
        format: if arm.rar4 {
            WriteFormat::Rar4(Rar4Version::V29)
        } else {
            WriteFormat::Rar5
        },
        method: WriteMethod::Compressed {
            level: arm.level,
            dictionary: None,
        },
        // The RAR 4 family writes no filter record (SPEC-J).
        filters: if arm.rar4 {
            FilterPolicy::Off
        } else {
            FilterPolicy::default()
        },
        solid: arm.solid,
        order: rarkit::MemberOrder::AsAdded,
        level5_tree: arm.tree,
        level5_optimal: arm.optimal,
        level5_far_links_only: arm.far_only,
        entropy: Entropy::Seeded([9; 32]),
        workers: Some(arm.workers),
        password: arm.password.then(|| Password::from(SECRET)),
        volume_size: arm.volume,
        solid_store: arm.solid_store,
        ..WriteOptions::default()
    })
    .expect("options");
    let names: Vec<Vec<u8>> = (0..members.len())
        .map(|i| format!("m{i}.bin").into_bytes())
        .collect();
    let mut readers: Vec<&[u8]> = members.iter().map(|m| &m[..]).collect();
    for (index, ((bytes, name), reader)) in members
        .iter()
        .zip(&names)
        .zip(readers.iter_mut())
        .enumerate()
    {
        let is_directory = dirs.contains(&index);
        let payload = if arm.reader && !is_directory {
            Payload::Reader {
                reader,
                size: bytes.len() as u64,
                crc32: None,
            }
        } else {
            Payload::Bytes(bytes)
        };
        writer
            .add(MemberSpec {
                name,
                payload,
                mtime: None,
                attributes: if is_directory { 0o40755 } else { 0o100644 },
                host_os: rarkit::HostOs::Unix,
                is_directory,
            })
            .expect("add");
    }
    let volumes = if arm.volume.is_some() {
        let mut out: Vec<Vec<u8>> = Vec::new();
        writer.finish_volumes(&mut out).expect("finish_volumes");
        out
    } else {
        let mut out = Vec::new();
        writer.finish_into(&mut out).expect("write");
        vec![out]
    };
    reads_back(arm, &volumes, members);
    volumes
}

#[derive(Default)]
struct Collect(Vec<Vec<u8>>, Vec<u64>);

impl Sink for Collect {
    type Out = Vec<u8>;
    fn open(&mut self, _member: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }
    fn close(
        &mut self,
        member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        _outcome: &rarkit::MemberOutcome,
    ) -> Result<()> {
        self.0.push(out.unwrap_or_default());
        self.1.push(member.packed_size);
        Ok(())
    }
}

/// Each member's packed size in `volumes`, as the reader reports it.
fn packed_sizes(arm: Arm, volumes: &[Vec<u8>]) -> Vec<u64> {
    let sources: Vec<Arc<dyn RangeSource>> = volumes
        .iter()
        .map(|volume| Arc::new(volume.clone()) as Arc<dyn RangeSource>)
        .collect();
    let options =
        ReadOptions::default().with_password(arm.password.then(|| Password::from(SECRET)));
    let mut sink = Collect::default();
    extract(sources, &options, &mut sink, &mut ()).expect("read back");
    sink.1
}

fn reads_back(arm: Arm, volumes: &[Vec<u8>], members: &[Vec<u8>]) {
    let sources: Vec<Arc<dyn RangeSource>> = volumes
        .iter()
        .map(|volume| Arc::new(volume.clone()) as Arc<dyn RangeSource>)
        .collect();
    let options =
        ReadOptions::default().with_password(arm.password.then(|| Password::from(SECRET)));
    let mut sink = Collect::default();
    extract(sources, &options, &mut sink, &mut ()).expect("read back");
    assert!(sink.0 == members, "the archive reads back as its members");
}

/// Whether the member set takes the chains under `arm`: the default's
/// archive differs from the tree option's.
fn takes_chains(arm: Arm, members: &[Vec<u8>]) -> bool {
    write(arm, members) != write(Arm { tree: true, ..arm }, members)
}

#[test]
fn a_member_takes_the_chains_or_keeps_the_tree_by_its_head_from_bytes_and_from_a_reader() {
    // One member of one window, and one of several windows (the default
    // dictionary at level 5 is 2 MiB), each from bytes in memory and from
    // a reader, RAR 5 and the RAR 4 family.
    for rar4 in [false, true] {
        for len in [MIB + 200_000, 5 * MIB + 77] {
            let (near, far) = (vec![near(len, 3)], vec![far(len, 5)]);
            for reader in [false, true] {
                let arm = Arm {
                    rar4,
                    reader,
                    ..DEFAULT
                };
                assert!(
                    takes_chains(arm, &near),
                    "rar4 {rar4}, {len} bytes, reader {reader}: a near member takes the chains"
                );
                assert!(
                    !takes_chains(arm, &far),
                    "rar4 {rar4}, {len} bytes, reader {reader}: a far member keeps the tree"
                );
            }
        }
        // A member of one window is one packed stream from either payload.
        for member in [vec![near(MIB + 200_000, 3)], vec![far(MIB + 200_000, 5)]] {
            let arm = Arm { rar4, ..DEFAULT };
            assert!(
                write(arm, &member)
                    == write(
                        Arm {
                            reader: true,
                            ..arm
                        },
                        &member
                    ),
                "rar4 {rar4}: bytes and a reader write one archive"
            );
        }
    }
}

#[test]
fn the_head_decides_and_a_member_under_a_megabyte_takes_the_chains() {
    // The class is the first megabyte's: far bytes behind a near head take
    // the chains, near bytes behind a far head keep the tree.
    let mut near_headed = near(MIB, 3);
    near_headed.extend_from_slice(&far(2 * MIB, 5));
    let mut far_headed = far(MIB, 5);
    far_headed.extend_from_slice(&near(2 * MIB, 3));
    for reader in [false, true] {
        let arm = Arm { reader, ..DEFAULT };
        assert!(takes_chains(arm, &[near_headed.clone()]), "a near head");
        assert!(!takes_chains(arm, &[far_headed.clone()]), "a far head");
        // Past the lone bound and under a megabyte there is no reading,
        // and the member takes the chains whatever it holds.
        assert!(
            takes_chains(arm, &[far(600_000, 7)]),
            "reader {reader}: a far member under a megabyte"
        );
        assert!(
            takes_chains(arm, &[far(MIB - 1, 7)]),
            "reader {reader}: one byte under a megabyte"
        );
        assert!(
            !takes_chains(arm, &[far(MIB, 7)]),
            "reader {reader}: a megabyte is read"
        );
        // A lone member has its lone effort either way.
        assert!(
            !takes_chains(arm, &[far(262_144, 7)]),
            "reader {reader}: a lone member is not the option's"
        );
    }
}

#[test]
fn many_members_take_their_own_classes_at_any_width() {
    // A set of both classes and both sizes beside lone members, which the
    // worker team and the writing thread share: each member's class is
    // its own, so the archive is one archive at every width and from
    // either payload kind where every member is one window.
    let set = vec![
        near(MIB + 5, 11),
        far(300_000, 12),
        far(MIB + 300_000, 13),
        near(90_000, 14),
        near(700_000, 15),
        far(MIB + 9, 16),
        near(MIB + 400_000, 17),
    ];
    let reference = write(DEFAULT, &set);
    for workers in [1, 2, 8, 16] {
        for reader in [false, true] {
            let arm = Arm {
                workers,
                reader,
                ..DEFAULT
            };
            assert!(
                write(arm, &set) == reference,
                "{workers} workers, reader {reader}"
            );
        }
    }
    assert!(takes_chains(DEFAULT, &set));
    // Each far member of a megabyte or more keeps the tree in that set:
    // the set without its chain-class members is the option's archive.
    let trees = vec![far(MIB + 300_000, 13), far(MIB + 9, 16)];
    assert!(!takes_chains(DEFAULT, &trees));
}

// SPEC-H3 8.1, "A SOLID RUN TAKES THE CLASS THAT MOST OF ITS BYTES TAKE":
// its acceptance tests, built from the vector files of "The reading"
// (`specs/vectors-H/h3-class-reading`), each exactly 1,048,576 bytes: `c`
// and `e` give the TREE, `d`, `f` and `b` the CHAINS (`f` the tree under
// `level5_far_links_only`). `c1` is `c` and one byte 0x00, the same head;
// `d_` and `e_` are the first 917,504 bytes of `d` and `e`.
//
// A run's class is read off the class it was started by
// (`internals::writers::take_weighed_runs`): on these vectors the two
// plans often write the same bytes, so the bytes alone cannot say which
// was taken. "Takes the tree" is that class AND an archive byte-identical
// to what `level5_tree` writes for the same run; "takes the chains" is
// that class (the encoder test
// `a_solid_run_keeps_two_hint_slots_at_level_4s_tree_and_nothing_else_moves`
// pins a run started on the chains to `lazy:chain:72:256` byte for byte).

/// One of the vector files.
fn vector(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../specs/vectors-H/h3-class-reading/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(bytes.len(), MIB, "{name}");
    bytes
}

/// The vectors: `c`, `d`, `e`, `f`, `b`, `c1`, `d_`, `e_`.
struct Vectors {
    b: Vec<u8>,
    c: Vec<u8>,
    d: Vec<u8>,
    e: Vec<u8>,
    f: Vec<u8>,
    c1: Vec<u8>,
    d_: Vec<u8>,
    e_: Vec<u8>,
}

fn vectors() -> Vectors {
    let c = vector("c-long-period.bin");
    let d = vector("d-short-period.bin");
    let e = vector("e-lines.bin");
    let mut c1 = c.clone();
    c1.push(0);
    Vectors {
        b: vector("b-noise.bin"),
        f: vector("f-blocks.bin"),
        d_: d[..917_504].to_vec(),
        e_: e[..917_504].to_vec(),
        c1,
        c,
        d,
        e,
    }
}

/// A solid arm of family `rar4`, with `solid_store` OFF: the store rule
/// writes `c` stored (its samples do not compress, though the member
/// does), and a stored member is weighed but never encoded, so with the
/// rule on no run of these vectors could show the class it took. The
/// store rule's own test turns it back on.
fn solid(rar4: bool) -> Arm {
    Arm {
        rar4,
        solid: true,
        solid_store: false,
        ..DEFAULT
    }
}

/// The class each weighed run of `write` was started by, in order, `true`
/// the tree.
fn classes_of(write: impl FnOnce() -> Vec<Vec<u8>>) -> (Vec<bool>, Vec<Vec<u8>>) {
    let (runs, volumes) = runs_of(write);
    (runs.into_iter().map(|(_, tree)| tree).collect(), volumes)
}

/// Each weighed run of `write`, in order: the member it was planned from
/// and its class.
fn runs_of(write: impl FnOnce() -> Vec<Vec<u8>>) -> (Vec<(usize, bool)>, Vec<Vec<u8>>) {
    let _ = rarkit::internals::writers::take_weighed_runs();
    let volumes = write();
    (rarkit::internals::writers::take_weighed_runs(), volumes)
}

/// Whether `members` under `arm` (directories at `dirs`) are ONE run that
/// takes the TREE: started so, and what `level5_tree` writes for it.
fn entries_take_tree(arm: Arm, members: &[Vec<u8>], dirs: &[usize]) -> bool {
    let (classes, volumes) = classes_of(|| write_entries(arm, members, dirs));
    classes == [true] && volumes == write_entries(Arm { tree: true, ..arm }, members, dirs)
}

/// [`entries_take_tree`] with no directory.
fn takes_tree(arm: Arm, members: &[Vec<u8>]) -> bool {
    entries_take_tree(arm, members, &[])
}

/// Whether `members` under `arm` are ONE run started on the CHAINS.
fn run_takes_chains(arm: Arm, members: &[Vec<u8>]) -> bool {
    classes_of(|| write(arm, members)).0 == [false]
}

#[test]
fn a_solid_run_takes_the_class_most_of_its_bytes_take() {
    let v = vectors();
    for rar4 in [false, true] {
        let arm = solid(rar4);
        assert!(
            run_takes_chains(arm, &[v.c.clone(), v.d.clone(), v.f.clone()]),
            "rar4 {rar4}: [c, d, f] takes the chains, its first member tree-class"
        );
        assert!(
            takes_tree(arm, &[v.d.clone(), v.c.clone(), v.e.clone()]),
            "rar4 {rar4}: [d, c, e] takes the tree, its first member chains-class"
        );
    }
}

#[test]
fn a_tie_in_bytes_takes_the_chains() {
    let v = vectors();
    for rar4 in [false, true] {
        let arm = solid(rar4);
        assert!(
            run_takes_chains(arm, &[v.c.clone(), v.d.clone()]),
            "rar4 {rar4}: [c, d]"
        );
        assert!(
            takes_tree(arm, &[v.c.clone(), v.e.clone(), v.d.clone()]),
            "rar4 {rar4}: [c, e, d]"
        );
    }
}

#[test]
fn members_under_a_megabyte_weigh_to_the_chains_unread() {
    let v = vectors();
    for rar4 in [false, true] {
        let arm = solid(rar4);
        // Unread, so a short member of tree-class text weighs to the
        // chains as one of chains-class text does.
        for (name, short) in [("d_", &v.d_), ("e_", &v.e_)] {
            assert!(
                run_takes_chains(arm, &[v.c.clone(), short.clone(), short.clone()]),
                "rar4 {rar4}: [c, {name}, {name}] takes the chains, 1,835,008 against 1,048,576"
            );
            assert!(
                takes_tree(arm, &[v.c.clone(), short.clone()]),
                "rar4 {rar4}: [c, {name}] takes the tree"
            );
        }
    }
}

#[test]
fn a_run_reads_at_most_sixteen_candidates_the_largest_first() {
    let v = vectors();
    for rar4 in [false, true] {
        let arm = solid(rar4);
        // (i) The sixteen `c1` are the largest and are read; `d` is not:
        // T 16,777,232 against C 16,515,072.
        let mut run = vec![v.c1.clone(); 16];
        run.extend(std::iter::repeat_n(v.d_.clone(), 18));
        run.push(v.d.clone());
        assert!(takes_tree(arm, &run), "rar4 {rar4}: (i) takes the tree");
        // (ii) Seventeen candidates of one size: the sixteen read are `d`
        // and the first fifteen `c`, a tie at 15,728,640.
        let mut run = vec![v.d.clone()];
        run.extend(std::iter::repeat_n(v.c.clone(), 16));
        run.extend(std::iter::repeat_n(v.d_.clone(), 16));
        assert!(
            run_takes_chains(arm, &run),
            "rar4 {rar4}: (ii) takes the chains"
        );
    }
}

#[test]
fn a_run_of_one_planned_member_keeps_its_class() {
    let v = vectors();
    for rar4 in [false, true] {
        for reader in [false, true] {
            let arm = Arm {
                reader,
                ..solid(rar4)
            };
            let what = format!("rar4 {rar4}, reader {reader}");
            // A reader is not read ahead of its turn to weigh a run (API
            // 7.1: readers are read in archive order, decided 1 Dec 2026),
            // so a run of one reader weighs as an unread member: the
            // chains, whatever its head would say.
            if reader {
                assert!(
                    run_takes_chains(arm, std::slice::from_ref(&v.c)),
                    "{what}: [c] unread, the chains"
                );
            } else {
                assert!(
                    takes_tree(arm, std::slice::from_ref(&v.c)),
                    "{what}: [c] the tree"
                );
            }
            assert!(
                run_takes_chains(arm, std::slice::from_ref(&v.d)),
                "{what}: [d] the chains"
            );
            assert!(
                run_takes_chains(arm, std::slice::from_ref(&v.d_)),
                "{what}: [d_] the chains"
            );
            // A directory and an empty member are not planned members.
            let beside = [Vec::new(), v.c.clone(), Vec::new()];
            if reader {
                let (classes, _) = classes_of(|| write_entries(arm, &beside, &[0]));
                assert_eq!(classes, [false], "{what}: [c] unread beside a directory");
            } else {
                assert!(
                    entries_take_tree(arm, &beside, &[0]),
                    "{what}: [c] beside a directory and an empty member, the tree"
                );
            }
        }
    }
}

#[test]
fn a_member_the_store_rule_stores_is_still_weighed() {
    // 8.1 builds this from `[c, b]`; the store rule stores `c` too (see
    // [`solid`]), so `e`, tree-class text it compresses, stands in for it.
    let v = vectors();
    for rar4 in [false, true] {
        let arm = Arm {
            solid_store: true,
            ..solid(rar4)
        };
        let run = [v.e.clone(), v.b.clone()];
        let volumes = write(arm, &run);
        let sizes = packed_sizes(arm, &volumes);
        assert_eq!(
            sizes[1], MIB as u64,
            "rar4 {rar4}: the noise member is stored"
        );
        assert!(sizes[0] < MIB as u64, "rar4 {rar4}: the text is compressed");
        assert!(
            run_takes_chains(arm, &run),
            "rar4 {rar4}: [e, b] takes the chains, a tie"
        );
        assert!(
            takes_tree(arm, std::slice::from_ref(&v.e)),
            "rar4 {rar4}: [e] alone the tree"
        );
        // And a stored member BEFORE the run's first compressed member is
        // planned too: [b, e] is the same tie.
        assert!(
            run_takes_chains(arm, &[v.b.clone(), v.e.clone()]),
            "rar4 {rar4}: [b, e] takes the chains"
        );
    }
}

/// A volume size for `members` under `arm` at which the run restarts at
/// member `at`, and the weighed runs of that set. A run restarts only where
/// a volume boundary falls BETWEEN two members: one inside a member drops
/// that member's history, but the member goes on and starts no run. So the
/// size wanted is the smallest at which member `at - 1` ends the first
/// volume whole, found by bisection between a size that splits it and the
/// offset of member `at`'s name in the set written as one volume.
fn restart_at(arm: Arm, members: &[Vec<u8>], at: usize) -> (u64, Vec<(usize, bool)>) {
    let whole = write(arm, members);
    let full = packed_sizes(arm, &whole)[at - 1];
    let name = format!("m{at}.bin").into_bytes();
    let found = whole[0]
        .windows(name.len())
        .position(|window| window == name.as_slice())
        .expect("the member's name is in its header") as u64;
    // Whether member `at - 1` is cut by the first boundary (the reader
    // reports a split member's last fragment).
    let split = |volume: u64| {
        let volumes = write(
            Arm {
                volume: Some(volume),
                ..arm
            },
            members,
        );
        packed_sizes(arm, &volumes)[at - 1] < full
    };
    let mut whole_at = found;
    assert!(!split(whole_at));
    let mut split_at = whole_at;
    while !split(split_at) {
        split_at = split_at.checked_sub(64).expect("a size that splits it");
    }
    while whole_at - split_at > 1 {
        let mid = split_at + (whole_at - split_at) / 2;
        if split(mid) {
            split_at = mid;
        } else {
            whole_at = mid;
        }
    }
    let (runs, volumes) = runs_of(|| {
        write(
            Arm {
                volume: Some(whole_at),
                ..arm
            },
            members,
        )
    });
    assert!(volumes.len() > 1, "a volume set");
    (whole_at, runs)
}

#[test]
fn a_run_restarted_inside_its_group_is_weighed_again() {
    let v = vectors();
    let run = [
        v.d.clone(),
        v.d.clone(),
        v.d.clone(),
        v.c.clone(),
        v.c.clone(),
    ];
    for rar4 in [false, true] {
        let weighed = solid(rar4);
        // The first run, [d, d, d, c, c] weighed whole, takes the chains
        // (3,145,728 against 2,097,152); the run restarted at the fourth
        // member, [c, c], is weighed again and takes the tree.
        let (volume, runs) = restart_at(weighed, &run, 3);
        assert_eq!(runs, [(0, false), (3, true)], "rar4 {rar4}");
        // The tree option weighs nothing at the same volume size.
        let (classes, _) = classes_of(|| {
            write(
                Arm {
                    tree: true,
                    volume: Some(volume),
                    ..weighed
                },
                &run,
            )
        });
        assert!(classes.is_empty(), "rar4 {rar4}");
        // Written as one volume, the whole set is one run on the chains.
        assert_eq!(
            runs_of(|| write(weighed, &run)).0,
            [(0, false)],
            "rar4 {rar4}"
        );
    }
}

/// The weighing is the same at any width, from bytes and from readers
/// alike; and a run of readers is not read to weigh it (API 7.1: readers
/// are read in archive order, decided 1 Dec 2026), so it weighs to the
/// chains, as a run of unread members does.
#[test]
fn the_weighing_is_the_same_at_any_width_and_a_run_of_readers_is_unread() {
    let v = vectors();
    let runs = [
        vec![v.c.clone(), v.d.clone(), v.f.clone()],
        vec![v.d.clone(), v.c.clone(), v.e.clone()],
        vec![v.c.clone(), v.d.clone()],
        vec![v.c.clone(), v.e.clone(), v.d.clone()],
    ];
    for rar4 in [false, true] {
        for run in &runs {
            for reader in [false, true] {
                let one = Arm {
                    reader,
                    ..solid(rar4)
                };
                let reference = write(one, run);
                if reader {
                    assert!(
                        run_takes_chains(one, run),
                        "rar4 {rar4}: a run of readers weighs to the chains"
                    );
                }
                for workers in [2, 5, 16] {
                    let arm = Arm { workers, ..one };
                    assert!(
                        write(arm, run) == reference,
                        "rar4 {rar4}, reader {reader}, workers {workers}"
                    );
                }
            }
        }
    }
}

/// The digest of every volume of an archive, end to end.
fn digest(volumes: &[Vec<u8>]) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    for volume in volumes {
        hasher.update(volume);
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn the_options_and_the_weighing() {
    let v = vectors();
    let cdf = [v.c.clone(), v.d.clone(), v.f.clone()];
    for rar4 in [false, true] {
        let arm = solid(rar4);
        let tree = Arm { tree: true, ..arm };
        // The tree option gives [c, d, f] the tree and weighs nothing; by its
        // weighing the run takes the chains.
        let (classes, volumes) = classes_of(|| write(tree, &cdf));
        assert!(classes.is_empty(), "rar4 {rar4}");
        assert!(run_takes_chains(arm, &cdf), "rar4 {rar4}");
        // The optimal option overrides both, and weighs nothing.
        let optimal = Arm {
            optimal: true,
            ..arm
        };
        let optimal_tree = Arm {
            tree: true,
            ..optimal
        };
        let (classes, optimal_volumes) = classes_of(|| write(optimal, &cdf));
        assert!(classes.is_empty(), "rar4 {rar4}");
        assert!(write(optimal_tree, &cdf) == optimal_volumes, "rar4 {rar4}");
        assert!(optimal_volumes != volumes, "rar4 {rar4}: the optimal parse");
        // Far links alone: `f` is tree-class, so [f, f, d] takes the tree,
        // which takes the chains by both statistics.
        let ffd = [v.f.clone(), v.f.clone(), v.d.clone()];
        let far_only = Arm {
            far_only: true,
            ..arm
        };
        assert!(takes_tree(far_only, &ffd), "rar4 {rar4}: far links alone");
        assert!(run_takes_chains(arm, &ffd), "rar4 {rar4}: both statistics");
    }
    // Levels 1 to 4 read nothing: every run above writes what the build
    // before this rule wrote (its digests, taken from that build).
    let pinned = LOWER_LEVEL_PINS;
    let mut at = 0;
    for rar4 in [false, true] {
        for level in 1u8..=4 {
            for run in [
                vec![v.c.clone(), v.d.clone(), v.f.clone()],
                vec![v.d.clone(), v.c.clone(), v.e.clone()],
                vec![v.f.clone(), v.f.clone(), v.d.clone()],
            ] {
                // As the pins were taken: the option's default, on.
                let arm = Arm {
                    level,
                    solid_store: true,
                    ..solid(rar4)
                };
                assert_eq!(
                    digest(&write(arm, &run)),
                    pinned[at],
                    "rar4 {rar4}, level {level}, run {at}"
                );
                at += 1;
            }
        }
    }
}

/// The digests of the runs of `the_options_and_the_weighing` at levels 1
/// to 4, RAR 5 then RAR 4, as the build before the weighing wrote them.
const LOWER_LEVEL_PINS: [&str; 24] = [
    "01ac62941f5726c70f9ebf9293441d0bca1f2e2f698f5b0e91f38cedf31d5f1f",
    "195ae513a129295b91e48a631fa1ad0638a74e78b98b2dd8bfcde760d9f28272",
    "eac3571f134a39816432c0798120747c808a02f26ddf585c4a130704ad47045c",
    "33ffffec4c9499c576c9840671221735e6034027bb39824c9481eac01c0d6689",
    "19d9f2984a221e892256210608f6fcc746412306fa739d3d895676096a8496e7",
    "5a418b5ac9240a036ba927de1e5579fb4779513de59bad27767aa80c87e461d5",
    "57345ac05a53bfb580226e7acbf0c2a97b99e6602a3fb8c1395546b22ba1b68d",
    "7e645bfb49d7f5ed9a78cef7eb0c0ed3e551efb9175e185642cc8da4693467b7",
    "be511ca8a1618e4a3140a38f6e95f90ef23a8638325afa930b8ae2e7fa53be8a",
    "76eec774253cde0e642db9253bc46bb378e16364a88ffadb256749a2077577b2",
    "af07c055ee18f36d61cbaa80c51a303705f9e48cff6c1d726eb7f371349772ab",
    "44c476dc719ced44f14abe993a94efeb34b8e973a13c6c67cdffb1dccdc4f784",
    "df78a71b1957072932253a5bb2088c1126c15b7dccbfdab550e5bc6c3f33db40",
    "be4c999c9c94a272ccbd05f8fea6cb10bba7bd465391207db05e3d8a5dcff666",
    "bbe82e63eca29e4b21f465c851ed7c7d9fcbed44f45f393040283d42fd328bb0",
    "fc497a32fdeee646b40edd4dc044c0e045ac367f9f57cb3a02ad57a1287a25c7",
    "b04feaca1dadd5d4bfdb845ad5fb0b029fb0aa4c3aac3a2529792c924aed2d3e",
    "8a8350060037cbdaede2b11ad0dadfa3893d891c4467619829f4f319420e4e57",
    "24330a31911522dd52c2da7a072d1edae0ff386a6c0730acabcd90a174d3e3e8",
    "c8999d78c687d4aa65acb66a942fc453213fd09c5eb674fb2e35b9c476046468",
    "46c12846a77dc2a9e91f95e6576b57ffaa9467b7af5142657ccb924b928c016a",
    "f2fbd4cce6385cb93ed1b5ae0754653ed2b67c25503074337fb6522c34d3b1f2",
    "2585f73513dfb2f6e23a4ceb5aeb74dfca0c799cd5caf0fa016c4aace041df2a",
    "f8c54a0f7466a41272a2f798bdbc4a482ba593b84547bdb426a11aca440bd92c",
];

#[test]
fn a_volume_set_and_an_encrypted_set_take_the_class() {
    let near = vec![near(3 * MIB, 31), near(400_000, 32)];
    let far = vec![far(3 * MIB, 33)];
    for (name, arm) in [
        (
            "volumes",
            Arm {
                volume: Some(300_000),
                ..DEFAULT
            },
        ),
        (
            "volumes from a reader",
            Arm {
                volume: Some(300_000),
                reader: true,
                ..DEFAULT
            },
        ),
        (
            "solid volumes",
            Arm {
                volume: Some(300_000),
                solid: true,
                ..DEFAULT
            },
        ),
        (
            "encrypted",
            Arm {
                password: true,
                ..DEFAULT
            },
        ),
        (
            "encrypted from a reader",
            Arm {
                password: true,
                reader: true,
                ..DEFAULT
            },
        ),
        (
            "rar4 volumes",
            Arm {
                volume: Some(300_000),
                rar4: true,
                ..DEFAULT
            },
        ),
    ] {
        assert!(takes_chains(arm, &near), "{name}: a near set");
        assert!(
            !takes_chains(arm, &far),
            "{name}: a far member keeps the tree, as a solid run's first member too"
        );
        if arm.volume.is_some() {
            assert!(write(arm, &far).len() > 1, "{name}: more volumes than one");
        }
    }
}

#[test]
fn the_tree_option_moves_level_5_only_and_the_optimal_option_overrides_it() {
    let set = vec![near(MIB + 200_000, 41), far(600_000, 42), near(50_000, 43)];
    for rar4 in [false, true] {
        for solid in [false, true] {
            for level in 1u8..=4 {
                let arm = Arm {
                    level,
                    rar4,
                    solid,
                    ..DEFAULT
                };
                assert!(
                    !takes_chains(arm, &set),
                    "rar4 {rar4}, solid {solid}: the option moved a byte at level {level}"
                );
            }
            let arm = Arm {
                rar4,
                solid,
                ..DEFAULT
            };
            let optimal = write(
                Arm {
                    optimal: true,
                    ..arm
                },
                &set,
            );
            assert!(
                optimal
                    == write(
                        Arm {
                            optimal: true,
                            tree: true,
                            ..arm
                        },
                        &set
                    ),
                "rar4 {rar4}, solid {solid}: level5_optimal overrides level5_tree"
            );
            assert!(optimal != write(arm, &set));
            assert!(optimal != write(Arm { tree: true, ..arm }, &set));
        }
    }
}

#[test]
fn the_second_statistic_moves_a_far_member_with_long_matches_and_nothing_else() {
    // SPEC-H3 8.1, the class's second statistic. A member whose head reads
    // far takes the chains all the same where the head holds long matches
    // enough; a far member with none keeps the tree. Against
    // `WriteOptions::level5_far_links_only` (the class as it was), every
    // member whose class does not move writes the same archive, byte for
    // byte: a near member, one under a megabyte, a lone one, every other
    // level. In every shape: bytes and a reader, one window and several,
    // any width, RAR 5 and the RAR 4 family, a solid run (by its first
    // member), a volume set, an encrypted set. The two options that take
    // the class away override both.
    //
    // `on` is the default; `off` is the option, far links alone.
    let on = DEFAULT;
    const OFF: Arm = Arm {
        far_only: true,
        ..DEFAULT
    };
    for rar4 in [false, true] {
        for len in [MIB + 200_000, 5 * MIB + 77] {
            let phrased = vec![far_phrased(len, 5)];
            let plain = vec![far(len, 5)];
            let near = vec![near(len, 3)];
            for reader in [false, true] {
                let (off, on) = (
                    Arm {
                        rar4,
                        reader,
                        ..OFF
                    },
                    Arm { rar4, reader, ..on },
                );
                let what = format!("rar4 {rar4}, {len} bytes, reader {reader}");
                assert!(
                    !takes_chains(off, &phrased),
                    "{what}: off, far links alone keep the tree"
                );
                assert!(
                    takes_chains(on, &phrased),
                    "{what}: on, long matches take the chains"
                );
                assert!(
                    !takes_chains(on, &plain),
                    "{what}: a far member with no long match keeps the tree"
                );
                assert!(
                    write(on, &plain) == write(off, &plain),
                    "{what}: and writes the archive it wrote"
                );
                assert!(
                    write(on, &near) == write(off, &near),
                    "{what}: a near member writes the archive it wrote"
                );
            }
        }
        let arm = Arm { rar4, ..on };
        let member = vec![far_phrased(MIB + 200_000, 5)];
        assert!(
            write(arm, &member)
                == write(
                    Arm {
                        reader: true,
                        ..arm
                    },
                    &member
                ),
            "rar4 {rar4}: bytes and a reader write one archive"
        );
    }
    // Under a megabyte and lone: unread, and the option reads nothing.
    for len in [600_000, MIB - 1, 262_144, 90_000] {
        let member = vec![far_phrased(len, 9)];
        assert!(
            write(on, &member) == write(OFF, &member),
            "{len} bytes: an unread member writes the archive it wrote"
        );
    }
    // Many members of every class, at any width and from either payload:
    // one archive, and only the member whose class moved differs from the
    // default's.
    let set = vec![
        near(MIB + 5, 11),
        far(300_000, 12),
        far(MIB + 300_000, 13),
        far_phrased(MIB + 100_000, 18),
        near(90_000, 14),
        far_phrased(700_000, 19),
        near(MIB + 400_000, 17),
    ];
    let reference = write(on, &set);
    assert!(reference != write(OFF, &set), "one member's class moved");
    for workers in [1, 2, 8, 16] {
        for reader in [false, true] {
            assert!(
                write(
                    Arm {
                        workers,
                        reader,
                        ..on
                    },
                    &set
                ) == reference,
                "{workers} workers, reader {reader}"
            );
        }
    }
    let mut unmoved = set.clone();
    unmoved.remove(3);
    assert!(
        write(on, &unmoved) == write(OFF, &unmoved),
        "without the member whose class moves, the archive it wrote"
    );
    // A solid run takes the class most of its planned bytes take (SPEC-H3
    // 8.1), each head classed by both statistics, or by far links alone
    // under the option: so the second statistic moves a run where it moves
    // the class of enough of its bytes, and only there.
    for rar4 in [false, true] {
        // A run of READERS is not read to weigh it (API 7.1, decided 1 Dec
        // 2026): it takes the chains under either rule, and writes one
        // archive under both.
        let (off, on) = (
            Arm {
                rar4,
                reader: true,
                solid: true,
                ..OFF
            },
            Arm {
                rar4,
                reader: true,
                solid: true,
                ..on
            },
        );
        for run in [
            vec![
                far_phrased(MIB + 200_000, 21),
                far(400_000, 22),
                near(500_000, 23),
            ],
            vec![
                far(3 * MIB, 24),
                far_phrased(MIB + 9, 25),
                near(500_000, 26),
            ],
        ] {
            assert!(
                run_takes_chains(on, &run) && write(on, &run) == write(off, &run),
                "rar4 {rar4}: a run of readers is the chains under either rule"
            );
        }
        {
            let reader = false;
            let (off, on) = (
                Arm {
                    rar4,
                    reader,
                    solid: true,
                    ..OFF
                },
                Arm {
                    rar4,
                    reader,
                    solid: true,
                    ..on
                },
            );
            let what = format!("rar4 {rar4}, reader {reader}");
            for len in [MIB + 200_000, 3 * MIB] {
                // Its one candidate holds long matches: the chains by both
                // statistics, the tree by far links alone.
                let phrased_first = vec![far_phrased(len, 21), far(400_000, 22), near(500_000, 23)];
                assert!(
                    !takes_chains(off, &phrased_first) && takes_chains(on, &phrased_first),
                    "{what}, {len}: a run whose bulk holds long matches takes the chains"
                );
                // A far member holding none, and one holding long matches
                // of 1,048,585 bytes: by both statistics the far member is
                // the tree and outweighs the rest only at 3 MiB.
                let plain_first = vec![far(len, 24), far_phrased(MIB + 9, 25), near(500_000, 26)];
                if len == 3 * MIB {
                    assert!(
                        !takes_chains(on, &plain_first)
                            && write(on, &plain_first) == write(off, &plain_first),
                        "{what}, {len}: the tree under either rule"
                    );
                } else {
                    assert!(
                        takes_chains(on, &plain_first) && !takes_chains(off, &plain_first),
                        "{what}, {len}: the chains by both statistics, the tree by far links"
                    );
                }
                // Near bytes outweigh it under either rule.
                let near_bulk = vec![far_phrased(len, 21), near(2 * len, 22), near(MIB, 23)];
                assert!(
                    takes_chains(off, &near_bulk)
                        && write(on, &near_bulk) == write(off, &near_bulk),
                    "{what}, {len}: a run whose bulk is near is the chains under either rule"
                );
            }
            // The small first member is not read; the large one is, and
            // holds long matches.
            let small_first = vec![far_phrased(300_000, 27), far_phrased(2 * MIB, 28)];
            assert!(
                takes_chains(on, &small_first) && !takes_chains(off, &small_first),
                "{what}: the large member's class is the run's"
            );
        }
    }
    // A volume set and an encrypted set.
    let members = [far_phrased(MIB + 300_000, 31), far(MIB + 300_000, 32)];
    for (name, shape) in [
        (
            "a volume set",
            Arm {
                volume: Some(400_000),
                ..DEFAULT
            },
        ),
        (
            "an encrypted set",
            Arm {
                password: true,
                ..DEFAULT
            },
        ),
        (
            "a solid volume set",
            Arm {
                volume: Some(400_000),
                solid: true,
                ..DEFAULT
            },
        ),
    ] {
        for rar4 in [false, true] {
            let on = Arm { rar4, ..shape };
            let off = Arm {
                far_only: true,
                ..on
            };
            let (first, second) = (vec![members[0].clone()], vec![members[1].clone()]);
            assert!(
                takes_chains(on, &first) && !takes_chains(off, &first),
                "{name}, rar4 {rar4}: the member with long matches moves"
            );
            if !shape.password {
                // An encrypted archive draws its salts in member order, so
                // two archives are compared by their sizes there.
                assert!(
                    write(on, &second) == write(off, &second),
                    "{name}, rar4 {rar4}: the member with none does not"
                );
            } else {
                assert_eq!(
                    write(on, &second)[0].len(),
                    write(off, &second)[0].len(),
                    "{name}, rar4 {rar4}: the member with none does not"
                );
            }
        }
    }
    // Levels 1 to 4 read nothing and move no byte; the tree option and the
    // optimal option each override it at level 5.
    let member = vec![far_phrased(MIB + 200_000, 41)];
    for level in 1u8..=4 {
        let arm = Arm { level, ..DEFAULT };
        assert!(
            write(
                Arm {
                    far_only: true,
                    ..arm
                },
                &member
            ) == write(arm, &member),
            "level {level}"
        );
    }
    for solid in [false, true] {
        let tree = Arm {
            tree: true,
            solid,
            ..DEFAULT
        };
        assert!(
            write(
                Arm {
                    far_only: true,
                    ..tree
                },
                &member
            ) == write(tree, &member),
            "solid {solid}: the tree option overrides both"
        );
        let optimal = Arm {
            optimal: true,
            solid,
            ..DEFAULT
        };
        assert!(
            write(
                Arm {
                    far_only: true,
                    ..optimal
                },
                &member
            ) == write(optimal, &member),
            "solid {solid}: the optimal option overrides both"
        );
    }
}

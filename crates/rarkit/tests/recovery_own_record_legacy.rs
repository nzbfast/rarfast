//! Spec L 3.5.5, O2 ("a set that is not own is never applied"), held to
//! the RAR 4 family's records of spec L 3.7.
//!
//! A RAR 5 archive that STORES a RAR 4 archive carries that archive's
//! recovery record as bytes of a member. The record is whole and valid by
//! every test 3.7 names, and it describes a file that begins further on.
//! Held against the named file from byte 0, every sector's tag fails, and
//! with a record of 100 percent every class has one damaged sector, so
//! each is "rebuilt" from parity into the INNER archive's bytes: the
//! repair wrote the inner archive over the outer one and reported
//! success (sweep of 9 Nov 2026, item E1). Reference `rar r` says "Data
//! recovery record not found" on that file.
//!
//! What is pinned here, on archives rarkit's own writer makes and on a
//! RAR 2.x protect record built by hand to spec L 3.7's layout:
//!
//! - a sound RAR 5 outer with no record of its own, storing a RAR 4
//!   archive with a 100 percent `RR` record: `NoRecord`, nothing written;
//! - the same with the outer's signature damaged, so nothing says it is a
//!   RAR 5 archive: still `NoRecord`;
//! - a RAR 4 outer storing a RAR 4 archive that carries a RAR 2.x protect
//!   record (found by its mark, anywhere): `NoRecord`;
//! - controls: each inner archive repaired on its own is mended, the
//!   protect record also with a damaged first sector behind a sound
//!   chain, and in front of a self-extracting module's bytes.
//!
//! Threads and memory: one worker, a 16 MiB repair limit; the largest
//! file is about 120 KiB.

use rarkit::memory::MemoryPolicy;
use rarkit::{
    ErrorKind, FilterPolicy, HostOs, MemberSpec, Payload, Rar4Version, ReadOptions,
    RecoveryFailure, WriteFormat, WriteOptions, Writer,
};

const SECTOR: usize = 512;

fn options() -> ReadOptions {
    ReadOptions::default().with_memory(MemoryPolicy {
        repair_limit: 16 << 20,
        max_workers: 1,
        ..MemoryPolicy::from_limit(64 << 20)
    })
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    rarkit_testdata::scramble(seed, len)
}

fn write(format: WriteFormat, members: &[(&[u8], &[u8])], percent: Option<u32>) -> Vec<u8> {
    let mut writer = Writer::new(WriteOptions {
        format,
        filters: FilterPolicy::Off,
        host_os: HostOs::Unix,
        recovery_percent: percent,
        workers: Some(1),
        ..WriteOptions::default()
    })
    .unwrap();
    for (name, data) in members {
        writer
            .add(MemberSpec {
                name,
                payload: Payload::Bytes(data),
                mtime: None,
                attributes: 0o100644,
                host_os: HostOs::Unix,
                is_directory: false,
            })
            .unwrap();
    }
    let mut out = Vec::new();
    writer.finish_into(&mut out).unwrap();
    out
}

const RAR4: WriteFormat = WriteFormat::Rar4(Rar4Version::V40);

fn repaired(volume: &[u8]) -> rarkit::Result<(Vec<u8>, rarkit::rev5::RepairReport)> {
    let mut out = Vec::new();
    let report = rarkit::recovery::repair_inline(&volume.to_vec(), &options(), &mut out)?;
    Ok((out, report))
}

fn assert_no_record(volume: &[u8], what: &str) {
    match repaired(volume) {
        Err(error) => assert!(
            matches!(error.kind(), ErrorKind::Recovery(RecoveryFailure::NoRecord)),
            "{what}: {error:?}"
        ),
        Ok((out, report)) => panic!(
            "{what}: a record not the file's own was applied: {report:?}, \
             output {} bytes, starts {:02x?}",
            out.len(),
            &out[..8.min(out.len())]
        ),
    }
}

/// The tag of spec L 3.7: the low 16 bits of the NOT of the CRC32 of the
/// zero-padded sector.
fn tag(sector: &[u8]) -> u16 {
    let mut padded = [0u8; SECTOR];
    padded[..sector.len()].copy_from_slice(sector);
    !rarkit::checksum::crc32(&padded) as u16
}

/// A RAR 2.x protect block (spec L 3.7: type 0x78, 26 bytes, `r` at 12,
/// `n` at 14, `Protect!` at 18, data area `2n + 512r`) protecting
/// `protected`, with `r` parity sectors.
fn protect_block(protected: &[u8], r: usize) -> Vec<u8> {
    let n = protected.len().div_ceil(SECTOR);
    let mut tags = Vec::with_capacity(2 * n);
    let mut parity = vec![0u8; r * SECTOR];
    for (index, sector) in protected.chunks(SECTOR).enumerate() {
        tags.extend_from_slice(&tag(sector).to_le_bytes());
        let class = (index % r) * SECTOR;
        for (d, s) in parity[class..class + SECTOR].iter_mut().zip(sector) {
            *d ^= *s;
        }
    }
    let area = [tags, parity].concat();
    let mut head = vec![0u8; 26];
    head[2] = 0x78;
    head[3..5].copy_from_slice(&0x8000u16.to_le_bytes());
    head[5..7].copy_from_slice(&26u16.to_le_bytes());
    head[7..11].copy_from_slice(&(area.len() as u32).to_le_bytes());
    head[11] = 20;
    head[12..14].copy_from_slice(&(r as u16).to_le_bytes());
    head[14..18].copy_from_slice(&(n as u32).to_le_bytes());
    head[18..26].copy_from_slice(b"Protect!");
    let crc = rarkit::checksum::crc32(&head[2..]) as u16;
    head[..2].copy_from_slice(&crc.to_le_bytes());
    [head, area].concat()
}

/// A RAR 4 archive of one member with a hand-made protect record of 100
/// percent behind it, and `prefix` bytes in front of its signature.
fn protected_rar4(prefix: &[u8], payload: &[u8]) -> Vec<u8> {
    let plain = write(RAR4, &[(b"payload.bin", payload)], None);
    // The end-of-archive block (7 bytes, type 0x7B) stays behind the
    // record, as in a genuine archive's tail.
    let end = plain.len() - 7;
    assert_eq!(plain[end + 2], 0x7b, "the end block");
    let protected = [prefix, &plain[..end]].concat();
    let r = protected.len().div_ceil(SECTOR);
    [
        protected.clone(),
        protect_block(&protected, r),
        plain[end..].to_vec(),
    ]
    .concat()
}

#[test]
fn a_rar5_archive_storing_a_rar4_archive_with_a_record_is_not_repaired_from_it() {
    let inner = write(
        RAR4,
        &[(b"payload.bin", &noise(3_000, 0xe1_0001))],
        Some(100),
    );
    // Control: the inner archive's record is its own, and a damaged
    // sector of it is rebuilt.
    let mut hurt = inner.clone();
    hurt[1_000] ^= 0x40;
    let (mended, report) = repaired(&hurt).expect("the inner archive alone");
    assert_eq!(mended, inner);
    assert!(report.failed.is_empty() && !report.rebuilt.is_empty());

    let outer = write(
        WriteFormat::Rar5,
        &[
            (b"inner.rar", &inner),
            (b"small.bin", &noise(700, 0xe1_0002)),
        ],
        None,
    );
    assert_no_record(&outer, "a sound RAR 5 outer");

    let mut no_signature = outer.clone();
    no_signature[3] ^= 1;
    assert_no_record(&no_signature, "the outer's signature damaged");
}

#[test]
fn a_protect_record_carried_in_a_stored_member_is_not_applied() {
    let inner = protected_rar4(&[], &noise(3_000, 0xe1_0003));
    // Control: the hand-made record is the inner archive's own.
    let mut hurt = inner.clone();
    hurt[1_100] ^= 0x01;
    let (mended, report) = repaired(&hurt).expect("the protect record alone");
    assert_eq!(mended, inner);
    assert!(report.failed.is_empty() && !report.rebuilt.is_empty());

    let outer = write(
        RAR4,
        &[
            (b"inner.rar", &inner),
            (b"small.bin", &noise(700, 0xe1_0004)),
        ],
        None,
    );
    assert_no_record(&outer, "a RAR 4 outer storing a protected RAR 4 archive");
    // The outer's signature and main header destroyed: no chain, and the
    // inner archive's signature stands in front of the record.
    let mut headless = outer.clone();
    for byte in &mut headless[..20] {
        *byte ^= 0xA5;
    }
    assert_no_record(&headless, "the outer's first bytes destroyed");
    let outer5 = write(WriteFormat::Rar5, &[(b"inner.rar", &inner)], None);
    assert_no_record(&outer5, "a RAR 5 outer storing a protected RAR 4 archive");
}

#[test]
fn an_own_protect_record_mends_its_first_sector_and_counts_a_module_in_front() {
    // The first sector damaged in the member's data, the chain sound: the
    // block chain from the signature at byte 0 reaches the record.
    let own = protected_rar4(&[], &noise(3_000, 0xe1_0005));
    let mut hurt = own.clone();
    hurt[200] ^= 0x10;
    let (mended, _) = repaired(&hurt).expect("first sector");
    assert_eq!(mended, own);

    // Bytes in front of the signature (a self-extracting module, as far
    // as a reader can tell), damage further on: sector 0 fits.
    let module = noise(700, 0xe1_0006);
    let own = protected_rar4(&module, &noise(3_000, 0xe1_0007));
    let mut hurt = own.clone();
    hurt[2_000] ^= 0x10;
    let (mended, _) = repaired(&hurt).expect("behind a module");
    assert_eq!(mended, own);
}

/// A reference binary: a path named in the environment, then `PATH`, then
/// the usual Homebrew place.
fn reference(name: &str, env: &str) -> Option<std::path::PathBuf> {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Some(path) = std::env::var_os(env) {
        candidates.push(path.into());
    }
    candidates.push(name.into());
    candidates.push(std::path::Path::new("/opt/homebrew/bin").join(name));
    candidates
        .into_iter()
        .find(|path| std::process::Command::new(path).output().is_ok())
}

/// The reference on the same shape: genuine `rar` stores the RAR 4
/// archive (`-m0`, a RAR 5 outer with no record), and `rar r` on the
/// outer says the record is not found and writes no fixed file.
#[test]
fn the_reference_finds_no_record_in_a_rar5_outer_storing_a_rar4_archive() {
    let Some(rar) = reference("rar", "RARKIT_REF_RAR") else {
        eprintln!("SKIPPED: no reference rar");
        return;
    };
    let dir = std::env::temp_dir().join(format!("rarkit-e1-own-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let inner = write(
        RAR4,
        &[(b"payload.bin", &noise(3_000, 0xe1_0001))],
        Some(100),
    );
    std::fs::write(dir.join("inner.rar"), &inner).unwrap();
    let run = |args: &[&str]| {
        let ran = std::process::Command::new(&rar)
            .args(args)
            .current_dir(&dir)
            .output()
            .expect("rar");
        format!(
            "{}{}",
            String::from_utf8_lossy(&ran.stdout),
            String::from_utf8_lossy(&ran.stderr)
        )
    };
    run(&["a", "-m0", "-ma5", "-idq", "outer.rar", "inner.rar"]);
    let outer = std::fs::read(dir.join("outer.rar")).expect("the reference wrote the outer");
    let said = run(&["r", "-y", "outer.rar"]);
    assert!(said.contains("not found"), "{said}");
    assert!(!dir.join("fixed.outer.rar").exists(), "{said}");
    assert_no_record(&outer, "a genuine RAR 5 outer");
    let _ = std::fs::remove_dir_all(&dir);
}

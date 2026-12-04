//! A RAR 5 `-hp -rr` archive whose archive encryption header or first
//! bytes are destroyed (19 Nov sweep, REC-2; spec L 3.5.5 O1c and O6 rule
//! 5, amended 19 Nov 2026).
//!
//! Behind enciphered headers a set's data area stands 48 bytes behind
//! its `P`: 16 bytes of initialisation vector and the `RR` header in two
//! cipher blocks. The bound of O1c was 40, so a set whose archive
//! encryption header and shard 0 were both damaged failed every test of
//! ownership and the repair said there was no record, where `rar r` 7.23
//! mends it. The bound is 48 now (O6 rule 5), and O6 rule 1's "reads 4"
//! takes the byte at offset 13 as well as the type where the size vint
//! says it stands.
//!
//! The arms are the spec's own, made from the three kept bases of
//! `specs/vectors-L/hp-sector0/` and checked against `cases.tsv`; the
//! answers are those of "Test vectors for a clean implementation" under
//! O6. No password is given: the scan asks for none.
//!
//! Threads and memory: archives of 7 KiB to 222 KiB, repaired under a
//! policy of at most 4 workers and a 64 MiB repair limit.

use rarkit::memory::MemoryPolicy;
use rarkit::recovery::{repair_inline, scan_inline};
use rarkit::{ErrorKind, ReadOptions, RecoveryFailure};
use sha2::{Digest, Sha256};

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../specs/vectors-L/hp-sector0"
);

fn options() -> ReadOptions {
    ReadOptions::default().with_memory(MemoryPolicy {
        repair_limit: 64 << 20,
        max_workers: 4,
        ..MemoryPolicy::from_limit(256 << 20)
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The SHA-256 `cases.tsv` gives the named base or arm.
fn listed(name: &str) -> String {
    let cases = std::fs::read_to_string(format!("{DIR}/cases.tsv")).expect("cases.tsv");
    cases
        .lines()
        .filter_map(|line| {
            let mut cols = line.split('\t');
            Some((cols.next()?, cols.nth(1)?))
        })
        .find(|(arm, _)| *arm == name)
        .unwrap_or_else(|| panic!("{name} is not in cases.tsv"))
        .1
        .to_string()
}

/// The arm named `arm` (the spec's names, joined with `+`) made from
/// `base` whose set's `P` is `p` and `S` is `p + 48`.
fn make(base: &[u8], arm: &str, p: usize) -> Vec<u8> {
    let mut out = base.to_vec();
    if arm == "whole" {
        return out;
    }
    for part in arm.split('+') {
        match part {
            "zero64" => out[..64].fill(0),
            "enctype" => out[13] ^= 0x01,
            "encsize" => out[12] ^= 0x80,
            "enclsb" => out[12] ^= 0x01,
            "sig" => out[1] ^= 0x01,
            "rrzero" => out[p..p + 48].fill(0),
            "data" => out[p / 2..p / 2 + 40].iter_mut().for_each(|b| *b ^= 0x5A),
            other => panic!("no arm part {other}"),
        }
    }
    out
}

const ARMS: [&str; 14] = [
    "whole",
    "zero64",
    "enctype",
    "encsize",
    "enclsb",
    "sig",
    "zero64+rrzero",
    "zero64+data",
    "enctype+data",
    "encsize+data",
    "enclsb+data",
    "sig+data",
    "rrzero+data",
    "zero64+rrzero+data",
];

fn every_arm(base_name: &str, p: usize, one_row: bool) {
    let base = std::fs::read(format!("{DIR}/{base_name}.rar")).expect("base");
    assert_eq!(hex(&Sha256::digest(&base)), listed(base_name));
    for arm in ARMS {
        let damaged = make(&base, arm, p);
        assert_eq!(
            hex(&Sha256::digest(&damaged)),
            listed(&format!("{base_name}.{arm}")),
            "{base_name}.{arm}: the arm is not the spec's"
        );
        let chunks =
            scan_inline(&damaged).unwrap_or_else(|e| panic!("{base_name}.{arm}: scan_inline: {e}"));
        assert!(!chunks.is_empty(), "{base_name}.{arm}: no set");
        assert_eq!(
            chunks[0].range.start,
            (p + 48) as u64,
            "{base_name}.{arm}: the set is not the one 48 behind P"
        );

        let mut out = Vec::new();
        let outcome = repair_inline(&damaged, &options(), &mut out);
        let unmendable = one_row && arm.contains("data") && arm != "rrzero+data";
        if unmendable {
            let err = outcome.expect_err(&format!("{base_name}.{arm}: one row, two slices"));
            assert!(
                !matches!(err.kind(), ErrorKind::Recovery(RecoveryFailure::NoRecord)),
                "{base_name}.{arm}: said no record: {err}"
            );
            continue;
        }
        outcome.unwrap_or_else(|e| panic!("{base_name}.{arm}: repair: {e}"));
        let mut want = base.clone();
        if arm.contains("rrzero") {
            want[p..p + 48].fill(0);
        }
        assert!(out == want, "{base_name}.{arm}: not mended byte for byte");
    }
}

#[test]
fn a_one_row_set_is_found_and_mends_what_its_row_can() {
    every_arm("s6k-rr5", 6430, true);
}

#[test]
fn every_arm_of_the_ten_row_base_is_mended() {
    every_arm("s6k-rr150", 6430, false);
}

#[test]
fn every_arm_of_the_large_base_is_mended() {
    every_arm("s200k-rr3", 205_262, false);
}

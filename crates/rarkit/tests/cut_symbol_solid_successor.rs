//! A solid successor of a member that ended on a symbol CUT past its
//! declared end begins at the stream's true end, the cut symbol applying
//! nothing (SPEC-H2 3.1, "A symbol CUT by its block's end, past the
//! declared end"). This is a PINNED DIFFERENCE, from reference unrar and
//! from the old engine both, and not a rarkit fault.
//!
//! FOUND by `fuzz:rar5_oracle_stream` in the pre-publish campaign of 10
//! Nov 2026 (aarch64), input
//! `crash-44576e8d6f3187ca497d67320ce0838929fb9a12`, 227 bytes: "member
//! 1: the decoder's serial arm 330 bytes, the oracle 330, first difference
//! at Some(0)". The archive the target wrote from it (its `RAR5O_DUMP`) is
//! `cut_symbol_solid_successor/arch.rar`, checked against `SHA256SUMS`
//! beside it: eight members of a solid `-md=512k` stream, written by the
//! target's script and carrying no checksum.
//!
//! WHAT HAPPENS. `m0.bin` declares 838 bytes. Its third and last block
//! crosses the declared end and its bits run out INSIDE a symbol at 842
//! bytes produced. By 3.1 that cut symbol applies nothing, the member
//! passes with its 838 bytes, and `m1.bin` begins at the ring's true end,
//! 842; `m1.bin` ends the same way, 334 produced against 330 declared.
//! Every arm agrees on `m0.bin`. On `m1.bin` three readers give three
//! answers [OBS 10 Nov 2026, this archive, aarch64 macOS]:
//!
//! - rarkit: `m1.bin` from stream byte 842, CRC32 `34cc7dc5`;
//! - the old engine (`rarkit_oracle`, called as a black box): four bytes
//!   EARLIER, CRC32 `ac7937a2`;
//! - reference `unrar p` 7.23 (exit 0, nothing on either stream): one byte
//!   LATER, CRC32 `fec4fcbf`, which is 3.1's measured reading: the
//!   reference completes the cut symbol with bits from beyond the block,
//!   bits the format does not define.
//!
//! 3.1 says that reading is not copied and that "a solid successor that
//! reads the cut symbol's bytes is where rarkit and the reference may
//! differ, and that difference is pinned". This test pins rarkit's side on
//! every read path. 3.7's distances before the start of the stream play no
//! part: no match here reaches before it; the successors differ because
//! the cut symbol's bytes are where they begin.

use std::sync::{Arc, Mutex};

use rarkit::{
    extract, Disposition, MemberInfo, MemberOutcome, ParallelSink, RangeSource, ReadOptions,
    Result, Sink,
};
use sha2::{Digest, Sha256};

fn archive() -> Vec<u8> {
    let path = format!(
        "{}/tests/cut_symbol_solid_successor/arch.rar",
        env!("CARGO_MANIFEST_DIR")
    );
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        digest, "41435e8bc5f8e45dfa0acd1900362d4724a8dad83f100482f97ba6928cc18e61",
        "arch.rar is not the archive the fuzz target wrote"
    );
    bytes
}

/// Name, bytes, CRC32 of the bytes.
type Seen = (String, u64, u32);

fn crc(data: &[u8]) -> u32 {
    let mut c = rarkit::checksum::Crc32::default();
    c.update(data);
    c.finish()
}

#[derive(Default)]
struct Serial(Vec<Seen>);

impl Sink for Serial {
    type Out = Vec<u8>;
    fn open(&mut self, _m: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }
    fn close(&mut self, m: &MemberInfo<'_>, out: Option<Vec<u8>>, o: &MemberOutcome) -> Result<()> {
        let out = out.unwrap_or_default();
        assert_eq!(o.bytes, out.len() as u64);
        self.0.push((
            String::from_utf8_lossy(m.name).into_owned(),
            o.bytes,
            crc(&out),
        ));
        Ok(())
    }
}

#[derive(Default)]
struct Wide(Mutex<Vec<Seen>>);

impl ParallelSink for Wide {
    type Out = Vec<u8>;
    fn open(&self, _m: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }
    fn close(&self, m: &MemberInfo<'_>, out: Option<Vec<u8>>, o: &MemberOutcome) -> Result<()> {
        let out = out.unwrap_or_default();
        self.0.lock().expect("the sink's own lock").push((
            String::from_utf8_lossy(m.name).into_owned(),
            o.bytes,
            crc(&out),
        ));
        Ok(())
    }
}

/// rarkit's answer by 3.1, member by member. `m0.bin` and `m2.bin` are
/// the reference's too (`unrar p`: CRC32 `cab12d8e` and `f1c0a2dd`); the
/// readers part at `m1.bin` alone (the module text).
const WANT: [(&str, u64, u32); 8] = [
    ("m0.bin", 838, 0xcab1_2d8e),
    ("m1.bin", 330, 0x34cc_7dc5),
    ("m2.bin", 13_407, M2_CRC),
    ("m3.bin", 0, 0),
    ("m4.bin", 0, 0),
    ("m5.bin", 0, 0),
    ("m6.bin", 0, 0),
    ("m7.bin", 0, 0),
];

/// `m2.bin`, the reference's bytes as well.
const M2_CRC: u32 = 0xf1c0_a2dd;

fn want() -> Vec<Seen> {
    WANT.iter()
        .map(|(n, b, c)| (n.to_string(), *b, *c))
        .collect()
}

#[test]
fn the_successor_begins_at_the_stream_s_true_end() {
    let bytes = archive();
    let mut serial = Serial::default();
    extract(
        vec![Arc::new(bytes.clone()) as Arc<dyn RangeSource>],
        &ReadOptions::default(),
        &mut serial,
        &mut (),
    )
    .expect("every member passes (3.1)");
    assert_eq!(serial.0, want());
}

#[cfg(feature = "parallel")]
#[test]
fn every_read_path_gives_the_same() {
    let bytes = archive();
    for width in [1usize, 2, 4] {
        let wide = Wide::default();
        rarkit::extract_parallel(
            vec![Arc::new(bytes.clone()) as Arc<dyn RangeSource>],
            &ReadOptions::default(),
            &wide,
            width,
        )
        .expect("every member passes (3.1)");
        assert_eq!(
            wide.0.into_inner().expect("the sink's own lock"),
            want(),
            "extract_parallel at width {width}"
        );
    }
}

/// The fuzz targets' classifier for this class (`rar5::after_cut`): the
/// members of `m0.bin`'s chain after it, `m1.bin` and `m2.bin`, are
/// successors of a cut; `m0.bin` is not, and neither is `m3.bin` to
/// `m7.bin`, whose solid bit is clear, so each begins a chain of its own.
/// The oracle targets count a byte difference as this class only where
/// the first member that differs is marked here.
#[test]
fn the_classifier_marks_the_successors_and_nothing_before() {
    assert_eq!(
        rarkit::internals::rar5::after_cut(&archive()),
        [false, true, true, false, false, false, false, false]
    );
}

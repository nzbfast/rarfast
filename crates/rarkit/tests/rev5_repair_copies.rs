//! `rev5::repair` given two copies of one recovery row (spec L 3.6.3:
//! only a `.rev` whose payload is intact carries an equation, one per
//! row).
//!
//! The repair kept the FIRST file it was handed for each row and then
//! checked that one's payload, so a corrupt copy listed before a sound
//! copy of the same row left the row unusable and failed a set that the
//! sound copy could mend (sweep of 9 Nov 2026, item E4). The rule pinned
//! here: of the copies of a row, one whose payload verifies is used,
//! whatever the order they are listed in.
//!
//! Width and memory: three data volumes of 40 KiB, two recovery rows,
//! the default policy.

use std::sync::{Arc, Mutex};

use rarkit::rev5::{self, RepairSet, RevInfo, RevOptions};
use rarkit::{ErrorKind, MemoryPolicy, RangeSource, RecoveryFailure};

struct Shared(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Shared {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_corrupt_copy_of_a_row_listed_first_does_not_hide_a_sound_one() {
    let volumes: Vec<Vec<u8>> = (0..3u64)
        .map(|i| rarkit_testdata::scramble(0xe4_0000 + i, 40 << 10))
        .collect();
    let data: Vec<Arc<dyn RangeSource>> = volumes
        .iter()
        .map(|v| Arc::new(v.clone()) as Arc<dyn RangeSource>)
        .collect();
    let mut rev: Vec<Vec<u8>> = Vec::new();
    rev5::create(
        &data,
        2,
        &RevOptions {
            memory: MemoryPolicy::default(),
        },
        &mut rev,
    )
    .unwrap();

    // Row 0 twice: a copy with a payload byte changed, then the sound
    // copy. Row 1 is not given, so row 0 is the one equation there is.
    let sound = rev[0].clone();
    let mut corrupt = sound.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0x5a;
    let copies = [corrupt, sound];
    let infos: Vec<RevInfo> = copies
        .iter()
        .map(|c| rev5::inspect(c as &dyn RangeSource).unwrap())
        .collect();
    assert_eq!(infos[0].row, infos[1].row);

    for order in [[0usize, 1], [1, 0]] {
        let recovery: Vec<(&RevInfo, Arc<dyn RangeSource>)> = order
            .iter()
            .map(|&i| {
                (
                    &infos[i],
                    Arc::new(copies[i].clone()) as Arc<dyn RangeSource>,
                )
            })
            .collect();
        let gone = 1usize;
        let present = (0..3)
            .map(|j| (j != gone).then(|| data[j].clone()))
            .collect();
        let rebuilt = Arc::new(Mutex::new(Vec::new()));
        let into = rebuilt.clone();
        let report = rev5::repair(
            &RepairSet {
                data: present,
                recovery,
            },
            &MemoryPolicy::default(),
            &mut |index| {
                assert_eq!(index as usize, gone);
                Ok(Box::new(Shared(into.clone())) as Box<dyn std::io::Write + Send>)
            },
            &mut (),
        )
        .unwrap_or_else(|e| panic!("order {order:?}: {e}"));
        assert_eq!(report.rebuilt, vec![gone as u32], "order {order:?}");
        assert!(report.failed.is_empty(), "order {order:?}");
        assert_eq!(*rebuilt.lock().unwrap(), volumes[gone], "order {order:?}");
    }

    // Control: the corrupt copy alone mends nothing.
    let recovery = vec![(
        &infos[0],
        Arc::new(copies[0].clone()) as Arc<dyn RangeSource>,
    )];
    let present = (0..3).map(|j| (j != 1).then(|| data[j].clone())).collect();
    let error = rev5::repair(
        &RepairSet {
            data: present,
            recovery,
        },
        &MemoryPolicy::default(),
        &mut |_| Ok(Box::new(std::io::sink()) as Box<dyn std::io::Write + Send>),
        &mut (),
    )
    .expect_err("no sound row");
    assert!(
        matches!(
            error.kind(),
            ErrorKind::Recovery(RecoveryFailure::TooManyMissing { .. })
        ),
        "{error:?}"
    );
}

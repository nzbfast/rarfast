//! Verify and repair one volume from its RAR 5 inline record (spec L 3.8).
//!
//! Group by group: the table in any surviving record of a group names each
//! data slice's expected CRC-64, the slices' actual registers are computed
//! over the volume as it stands, and a mismatching slice is damaged. A
//! group is recoverable when its damaged slices are no more numerous than
//! its surviving records with distinct rows. Every rebuilt slice is checked
//! against its own table entry before it is believed, and only its REAL
//! bytes - those below `P` - are written back. Damage at or after `P` is
//! not the record's to repair: a lost record just means one fewer row.
//!
//! The rebuilt slices are held until they are written, and they are
//! charged to `MemoryPolicy::repair_limit` with the stripe. A repair whose
//! slices all fit is rebuilt whole and written in one pass. One whose
//! slices do not fit is rebuilt in BATCHES, in the order the slices lie in
//! the volume, each batch written before the next is rebuilt (`batch_end`);
//! what is refused is a limit below one slice and the smallest stripe.
//!
//! The limit bounds the WHOLE call, a healthy volume's too (API 5.6): the
//! scan's window, the tables, the hashing scratch and the copy buffer are
//! sized inside it and charged where they live together, and the report's
//! peak is the most of them held at once. A volume with nothing to rebuild
//! still costs its scan, its tables, a slice of scratch and a copy block,
//! and a limit that cannot hold the tables beside one byte of either is
//! refused before a byte is written.

use std::io::Write;

use crate::carry::g_recovery::recovery::rar5::MIN_STRIPE_LEN;
use crate::checksum::crc64::Crc64Register;
use crate::memory::MemoryPolicy;
use crate::recovery::io::{length, read_exact_at};
use crate::recovery::rr5;
use crate::recovery::scan::{parity_at, slice, Found, Judged};
use crate::recovery::stripe::Rebuild;
use crate::rev5::RepairReport;
use crate::source::RangeSource;
use crate::{Error, ErrorKind, RecoveryFailure, Resource, Result};

/// Bytes copied per block when the repaired volume is written out, at
/// the most: the block is what the limit leaves, down to one byte.
const COPY_BLOCK: u64 = 1 << 20;

/// One rebuilt slice, ready to be written into the protected prefix.
struct Patch {
    /// Where the slice's real bytes start in the volume.
    at: u64,
    bytes: Vec<u8>,
}

/// One damaged slice: where it lies in the volume, and which it is.
#[derive(Clone, Copy)]
struct Damaged {
    at: u64,
    /// Its group's place among the judged groups.
    slot: usize,
    shard: u16,
}

/// Repair `src` from `found` into `out`.
///
/// The output is written once, in order, so the rebuilt slices are taken
/// in the order they lie in the volume. As many as fit the repair limit
/// are rebuilt, the volume is written up to the last of them, and they
/// are dropped before the next are rebuilt. A repair whose slices all fit
/// is one batch: every group rebuilt once, then the volume written, which
/// is the whole of what this did before there were batches. Past that, a
/// group with slices in several batches is read and folded once for each,
/// which is the price of running at all: with `d` shards damaged from end
/// to end and room for `c` of them, about `d / c` passes over the volume.
///
/// **An error after the first batch leaves a partial output**, where a
/// repair within the limit writes nothing until every slice is rebuilt.
pub(crate) fn repair(
    src: &dyn RangeSource,
    found: &Found,
    policy: &MemoryPolicy,
    out: &mut dyn Write,
) -> Result<RepairReport> {
    let plan = &found.plan;
    let limit = policy.repair_limit;
    let mut peak = found.peak;
    let mut rebuilt_any = false;
    let mut failed_any = false;

    // Every judged group's expected table, from its first surviving
    // record; a group no record survives for is not the record's to
    // judge, and is not held here at all (`Found::rows_by_group`).
    let judged = found.rows_by_group();
    // The tables are held for the whole call; the last one read is held
    // twice while it is read, as its bytes and its registers. Beside them
    // the hashing and the copy need at least one byte each.
    let table = 8 * u64::from(plan.k);
    let fixed = table.saturating_mul(judged.len() as u64);
    let least = fixed.saturating_add(table).saturating_add(1);
    if least > limit {
        return Err(Error::new(ErrorKind::LimitExceeded {
            resource: Resource::RepairWork,
            needed: least,
            limit,
        }));
    }
    peak = peak.max(fixed + table);
    // What the tables leave for everything else.
    let room = limit - fixed;
    let mut tables: Vec<Vec<u64>> = Vec::with_capacity(judged.len());
    for one in &judged {
        tables.push(rr5::read_table(src, &found.records[one.records[0]])?);
    }
    let (damaged_by_group, scratch) = damaged_slices(src, plan, &judged, &tables, policy, room)?;
    peak = peak.max(fixed + scratch);
    for (damaged, one) in damaged_by_group.iter().zip(&judged) {
        let rows = &one.rows;
        if damaged.len() > rows.len() {
            return Err(Error::new(ErrorKind::Recovery(
                RecoveryFailure::TooManyMissing {
                    missing: damaged.len() as u32,
                    available: rows.len() as u32,
                },
            )));
        }
    }

    // The damaged slices in the order they lie in the volume, which is by
    // shard and then by group.
    let mut order: Vec<Damaged> = damaged_by_group
        .iter()
        .enumerate()
        .flat_map(|(slot, damaged)| {
            let group = judged[slot].group;
            damaged.iter().map(move |&shard| Damaged {
                at: slice(plan, shard, group).0,
                slot,
                shard,
            })
        })
        .collect();
    order.sort_by_key(|slice| slice.at);

    let mut writer = Repaired::new(src)?;
    let mut done = 0usize;
    while done < order.len() {
        let end = batch_end(plan, &judged, &damaged_by_group, &order, done, fixed, limit)?;
        let batch = &order[done..end];
        // Which shards of each group this batch keeps, ascending.
        let mut wanted: Vec<Vec<u16>> = vec![Vec::new(); damaged_by_group.len()];
        for slice in batch {
            wanted[slice.slot].push(slice.shard);
        }
        let mut patches: Vec<Patch> = Vec::with_capacity(batch.len());
        // Real bytes of the batch's slices kept so far.
        let mut kept = 0u64;
        for (slot, one) in judged.iter().enumerate() {
            let wanted = &mut wanted[slot];
            if wanted.is_empty() {
                continue;
            }
            wanted.sort_unstable();
            let group = one.group;
            let rows = &one.rows;
            let table = &tables[slot];
            let group_len = plan.group_len(group);
            let damaged = &damaged_by_group[slot];

            let plan_rebuild = Rebuild::new(plan.k, group_len, damaged, rows)?;
            // The stripe gets what the held slices leave of the limit,
            // which `batch_end` has shown is at least the minimum stripe.
            let held = kept + (wanted.len() as u64) * group_len;
            let stripe = plan_rebuild.stripe_len(&MemoryPolicy {
                repair_limit: room.saturating_sub(held),
                ..*policy
            })?;
            // Where each damaged shard's stripe goes: a slice of this
            // batch, or nowhere when the shard is another batch's.
            let slots: Vec<Option<usize>> = damaged
                .iter()
                .map(|j| wanted.binary_search(j).ok())
                .collect();
            let mut slices = vec![vec![0u8; group_len as usize]; wanted.len()];
            peak = peak.max(fixed + plan_rebuild.working_bytes(stripe) + held);
            let chosen: Vec<&rr5::Record> = one.records[..damaged.len()]
                .iter()
                .map(|&i| &found.records[i])
                .collect();
            {
                let mut read_shard = |j: u16, at: u64, buf: &mut [u8]| -> Result<()> {
                    let (base, real) = slice(plan, j, group);
                    let have = real.saturating_sub(at).min(buf.len() as u64) as usize;
                    buf[have..].fill(0);
                    if have > 0 {
                        read_exact_at(src, base + at, &mut buf[..have])?;
                    }
                    Ok(())
                };
                let mut read_parity = |e: usize, at: u64, buf: &mut [u8]| -> Result<()> {
                    read_exact_at(src, parity_at(chosen[e]) + at, buf)
                };
                let mut emit = |t: usize, at: u64, bytes: &[u8]| -> Result<()> {
                    if let Some(slot) = slots[t] {
                        slices[slot][at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
                    }
                    Ok(())
                };
                plan_rebuild.run(stripe, policy, &mut read_shard, &mut read_parity, &mut emit)?;
            }

            // Nothing rebuilt is believed until it matches its own table
            // entry.
            for (slot, &j) in wanted.iter().enumerate() {
                let (at, real) = slice(plan, j, group);
                let mut register = Crc64Register::new();
                register.update(&slices[slot][..real as usize]);
                if register.state() != table[usize::from(j)] {
                    failed_any = true;
                    continue;
                }
                rebuilt_any = true;
                if real > 0 {
                    let mut bytes = std::mem::take(&mut slices[slot]);
                    bytes.truncate(real as usize);
                    bytes.shrink_to_fit();
                    kept += real;
                    patches.push(Patch { at, bytes });
                }
            }
        }
        patches.sort_by_key(|p| p.at);
        // The copy block beside the batch's patches: `batch_end` left at
        // least one byte for it.
        let block = writer.block(room.saturating_sub(kept));
        peak = peak.max(fixed + kept + block);
        writer.through(&patches, block, out)?;
        done = end;
    }
    let block = writer.block(room);
    peak = peak.max(fixed + block);
    writer.finish(block, out)?;
    Ok(RepairReport {
        rebuilt: if rebuilt_any { vec![0] } else { Vec::new() },
        failed: if failed_any { vec![0] } else { Vec::new() },
        peak_working_memory: peak,
    })
}

/// What rebuilding the slices `batch` and writing them out hold at their
/// most (spec L 3.8: working memory "fits `MemoryPolicy::repair_limit`"),
/// beside the tables.
///
/// A rebuilt slice is held whole until it has passed its check, and a
/// checked one is held until its batch is written. So what a group needs
/// is the real bytes of every slice of the batch kept from the groups
/// before it, its own slices of the batch at the group's length, and one
/// stripe's working rows, which are counted over ALL the group's damaged
/// shards because the solve is; the answer is the most any group needs,
/// or every slice's real bytes and one byte of copy block, if more.
fn batch_need(
    plan: &rr5::Rr5Plan,
    judged: &[Judged],
    damaged_by_group: &[Vec<u16>],
    batch: &[Damaged],
) -> u64 {
    // (slot, slices of the batch, their real bytes), ascending by group.
    let mut groups: Vec<(usize, u64, u64)> = Vec::new();
    let mut sorted: Vec<&Damaged> = batch.iter().collect();
    sorted.sort_by_key(|slice| slice.slot);
    for slice_of in sorted {
        let real = slice(plan, slice_of.shard, judged[slice_of.slot].group).1;
        match groups.last_mut() {
            Some(last) if last.0 == slice_of.slot => {
                last.1 += 1;
                last.2 += real;
            }
            _ => groups.push((slice_of.slot, 1, real)),
        }
    }
    let mut kept = 0u64;
    let mut needed = 0u64;
    for (slot, count, real) in groups {
        let group_len = plan.group_len(judged[slot].group);
        let d = damaged_by_group[slot].len() as u64;
        let stripe = group_len.min(MIN_STRIPE_LEN as u64);
        needed = needed.max(kept + count * group_len + (2 * d + 2) * stripe);
        kept += real;
    }
    needed.max(kept + 1)
}

/// Where the batch that starts at `order[start]` ends: every slice left
/// when they fit `limit` beside the `fixed` bytes of tables, and
/// otherwise the longest run of them that does.
///
/// A limit that does not hold even ONE slice beside the smallest stripe
/// is `LimitExceeded { RepairWork }` naming both figures. Every batch is
/// planned before a byte of it is rebuilt, but only the first is planned
/// before a byte is WRITTEN; the least a later batch needs is no more
/// than the first's unless its group has more damage, so a caller that
/// raises `repair_limit` to `needed` and retries gets further each time.
fn batch_end(
    plan: &rr5::Rr5Plan,
    judged: &[Judged],
    damaged_by_group: &[Vec<u16>],
    order: &[Damaged],
    start: usize,
    fixed: u64,
    limit: u64,
) -> Result<usize> {
    let need = |end: usize| fixed + batch_need(plan, judged, damaged_by_group, &order[start..end]);
    let fits = |end: usize| need(end) <= limit;
    if fits(order.len()) {
        return Ok(order.len());
    }
    if !fits(start + 1) {
        return Err(Error::new(ErrorKind::LimitExceeded {
            resource: Resource::RepairWork,
            needed: need(start + 1),
            limit,
        }));
    }
    // What a batch needs only grows with the slices in it, so the longest
    // that fits is found by doubling and then halving the gap.
    let mut low = start + 1;
    let mut high = order.len();
    let mut step = 1usize;
    while low + step < high {
        if fits(low + step) {
            low += step;
            step *= 2;
        } else {
            high = low + step;
            break;
        }
    }
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if fits(middle) {
            low = middle;
        } else {
            high = middle;
        }
    }
    Ok(low)
}

/// Below this many bytes of slices per thread the calling thread hashes
/// them alone: the gate is work per thread, as the fold's is (spec L 7).
#[cfg(feature = "parallel")]
const HASH_TEAM_MIN_PER_THREAD: u64 = 1 << 20;

/// Which data slices of each judged group no longer match their recorded
/// CRC-64, by the group's place in `judged`.
///
/// Every slice of every judged group is read and hashed once. That is the
/// whole of the repair's reading before it knows what to rebuild, so it
/// runs on a team: at most `policy.max_workers` threads of the caller's
/// pool at once (the helper bound a write has, applied to
/// this pass), and only as many as get a MiB of slices each. The slices
/// are cut into that many runs in (group, shard) order, one task a run,
/// each with its own slice buffer; the answer does not depend on the cut.
///
/// The buffers together stay inside `room`: a thread is dropped from the
/// team before a buffer is cut below a slice, and one thread alone hashes
/// a slice in pieces of what `room` allows. The second answer is the
/// bytes of buffer held.
fn damaged_slices(
    src: &dyn RangeSource,
    plan: &rr5::Rr5Plan,
    judged: &[Judged],
    tables: &[Vec<u64>],
    policy: &MemoryPolicy,
    room: u64,
) -> Result<(Vec<Vec<u16>>, u64)> {
    // Slice `i` is shard `i % k` of judged group `i / k`: counted, never
    // listed, so nothing here is sized by the slices either.
    let k = usize::from(plan.k);
    let total = judged.len().saturating_mul(k);
    let slice_max = plan.shard_len.min(crate::recovery::rr5::GROUP_MAX);
    let threads =
        hash_team(plan, total as u64, policy).min((room / slice_max.max(1)).max(1) as usize);
    // At least one byte: the caller has left that much.
    let piece = slice_max.min(room).max(1) as usize;
    let check = |run: std::ops::Range<usize>| -> Result<Vec<(usize, u16)>> {
        let mut scratch = vec![0u8; piece];
        let mut bad = Vec::new();
        for i in run {
            let (slot, j) = (i / k, (i % k) as u16);
            let (at, real) = slice(plan, j, judged[slot].group);
            let mut register = Crc64Register::new();
            let mut done = 0u64;
            while done < real {
                let want = (real - done).min(piece as u64) as usize;
                read_exact_at(src, at + done, &mut scratch[..want])?;
                register.update(&scratch[..want]);
                done += want as u64;
            }
            if register.state() != tables[slot][usize::from(j)] {
                bad.push((slot, j));
            }
        }
        Ok(bad)
    };

    let bad: Vec<(usize, u16)> = if threads > 1 {
        #[cfg(feature = "parallel")]
        {
            use rayon::prelude::*;
            let run = total.div_ceil(threads);
            let runs: Vec<std::ops::Range<usize>> = (0..total)
                .step_by(run)
                .map(|from| from..(from + run).min(total))
                .collect();
            let found: Vec<Result<Vec<(usize, u16)>>> =
                runs.into_par_iter().with_max_len(1).map(&check).collect();
            let mut bad = Vec::new();
            for part in found {
                bad.extend(part?);
            }
            bad
        }
        #[cfg(not(feature = "parallel"))]
        unreachable!("no team without the parallel feature")
    } else {
        check(0..total)?
    };

    let mut by_group = vec![Vec::new(); judged.len()];
    for (slot, j) in bad {
        by_group[slot].push(j);
    }
    // A slice-sized buffer per thread, or the one piece; none when there
    // is nothing to hash.
    let held = if total == 0 {
        0
    } else {
        (threads.max(1) * piece) as u64
    };
    Ok((by_group, held))
}

/// How many threads hash the slices: 1 without the parallel feature, and
/// otherwise the fewest of the policy's workers, the pool's width and one
/// per MiB of slices.
fn hash_team(plan: &rr5::Rr5Plan, slices: u64, policy: &MemoryPolicy) -> usize {
    #[cfg(feature = "parallel")]
    {
        let bytes = slices.saturating_mul(plan.shard_len.min(crate::recovery::rr5::GROUP_MAX));
        let by_work = usize::try_from(bytes / HASH_TEAM_MIN_PER_THREAD).unwrap_or(usize::MAX);
        policy
            .max_workers
            .min(rayon::current_num_threads())
            .min(by_work)
            .max(1)
    }
    #[cfg(not(feature = "parallel"))]
    {
        let _ = (plan, slices, policy);
        1
    }
}

/// The volume on its way to `out`, each rebuilt slice in its place.
struct Repaired<'s> {
    src: &'s dyn RangeSource,
    volume: u64,
    /// How much of the volume has been written.
    at: u64,
}

impl<'s> Repaired<'s> {
    fn new(src: &'s dyn RangeSource) -> Result<Repaired<'s>> {
        Ok(Repaired {
            src,
            volume: length(src)?,
            at: 0,
        })
    }

    /// The copy block `room` affords: at most [`COPY_BLOCK`], no longer
    /// than what is left to copy, and at least one byte.
    fn block(&self, room: u64) -> u64 {
        let left = self.volume.saturating_sub(self.at);
        room.min(COPY_BLOCK).min(left).max(1)
    }

    /// Copy the volume up to `until`, every byte of it: a source that
    /// ends before its final length (API 3.1) is
    /// [`ErrorKind::Truncated`], where the copy used to stop quietly and
    /// leave a short file reported as mended.
    ///
    /// `buf` is the copy block, held only while a pass writes: never
    /// while slices are rebuilt.
    fn copy_to(&mut self, until: u64, buf: &mut [u8], out: &mut dyn Write) -> Result<()> {
        while self.at < until {
            let want = (until - self.at).min(buf.len() as u64) as usize;
            read_exact_at(self.src, self.at, &mut buf[..want])?;
            out.write_all(&buf[..want]).map_err(Error::caller)?;
            self.at += want as u64;
        }
        Ok(())
    }

    /// Write the volume through the last of `patches`, which are in
    /// volume order and after everything written so far.
    fn through(&mut self, patches: &[Patch], block: u64, out: &mut dyn Write) -> Result<()> {
        let mut buf = vec![0u8; block as usize];
        for patch in patches {
            self.copy_to(patch.at.min(self.volume), &mut buf, out)?;
            if self.at != patch.at {
                // The source ended short of the patch: nothing after
                // this point is the record's to place.
                break;
            }
            out.write_all(&patch.bytes).map_err(Error::caller)?;
            self.at += patch.bytes.len() as u64;
        }
        Ok(())
    }

    /// Everything past the last patch.
    fn finish(mut self, block: u64, out: &mut dyn Write) -> Result<()> {
        let mut buf = vec![0u8; block as usize];
        self.copy_to(self.volume, &mut buf, out)
    }
}

/// A record whose plan declares billions of groups (review item 6.1a):
/// what the repair holds and walks is sized by the records believed, not
/// by the declared count.
#[cfg(test)]
pub(crate) mod declared_group_count {
    use super::*;
    use crate::recovery::rr5::{Record, Rr5Plan, GROUP_MAX};

    /// `len` bytes of zeros, served without holding them.
    pub(crate) struct Zeros(u64);

    impl RangeSource for Zeros {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.saturating_sub(offset).min(buf.len() as u64) as usize;
            buf[..n].fill(0);
            Ok(n)
        }
        fn available(&self) -> u64 {
            self.0
        }
        fn len(&self) -> Option<u64> {
            Some(self.0)
        }
    }

    /// A writer that refuses, so the repair stops where it starts to
    /// write the volume out.
    struct Refuses;

    impl Write for Refuses {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("stop here"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// One record, the last group's, of a plan of 2^34 groups (k = 1, a
    /// shard of 2^50 bytes), in a source long enough to hold it.
    pub(crate) fn one_record_of_billions() -> (Zeros, Found) {
        let shard_len = 1u64 << 50;
        let plan = Rr5Plan::declared(1, 1, shard_len, shard_len).unwrap();
        let group = plan.group_count - 1;
        let start = plan.protected + 16;
        let record = Record {
            plan,
            row: 0,
            group,
            offset: start + plan.position(0, group),
            len: u64::from(plan.header) + plan.group_len(group),
        };
        assert_eq!(plan.group_len(group), GROUP_MAX);
        let src = Zeros(record.offset + record.len);
        let found = Found {
            plan,
            records: vec![record],
            peak: 0,
        };
        (src, found)
    }

    #[test]
    fn a_repair_holds_and_walks_the_judged_groups_alone() {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (src, found) = one_record_of_billions();
            assert_eq!(found.rows_by_group().len(), 1);
            let answer = repair(
                &src,
                &found,
                &crate::memory::repair_only(4 << 20),
                &mut Refuses,
            )
            .map(|report| report.failed);
            let _ = tx.send(answer.map_err(|e| format!("{:?}", e.kind())));
        });
        let answer = rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("repair still running after 20 s");
        // The one judged group is rebuilt, fails its table (the source is
        // zeros and the table is too), and the copy-out meets the writer.
        assert_eq!(answer, Err("Caller".to_string()));
    }
}

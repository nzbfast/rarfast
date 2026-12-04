//! A solid run's class, weighed before its first byte (SPEC-H3 8.1, "A
//! SOLID RUN TAKES THE CLASS THAT MOST OF ITS BYTES TAKE").
//!
//! A level 5 run has ONE plan, the one-slot tree or the chains at 72
//! links, and it is the class that most of the run's PLANNED bytes take.
//! The planned members are the run's members that carry bytes, from where
//! the run starts (the archive's start, or the first member after a volume
//! boundary ended the run before) to the end of the set (this writer asks
//! for no group boundary), whatever the store rule says of them: a member
//! it stores is weighed, before the run's first encoded member or after. Those
//! of a megabyte or more are CANDIDATES, and the sixteen largest of them
//! (the earlier first among equal sizes) are read, each exactly as a
//! non-solid member's head is. `T` is the sizes of the read candidates
//! whose head gives the tree; `C` the sizes of those whose head gives the
//! chains, and of every planned member under a megabyte, which is not
//! read. The run takes the tree where `T > C`, and the chains otherwise.
//!
//! A `Payload::Reader` member is never a candidate, whatever its size: a
//! caller's plain reader is read in archive order, each to its end before
//! the next is touched (API 7.1, spec G 3.7.3 item 8; decided 1 Dec
//! 2026), and a head pulled for the weighing would touch it
//! before the members ahead of it are read. It weighs as a member that
//! is not read, in `C`, wherever its bytes stand. `Bytes` and `Seekable`
//! members are candidates as before.
//!
//! A candidate's head is read from wherever its bytes stand when the run
//! starts: bytes in memory where they are, a member already pulled ahead
//! where it was pulled to, the writer's own spill file at its start and
//! sought back, and a caller's source that can seek by pulling its first
//! megabyte and HOLDING it ([`Source::Held`]) until its member's turn. (A
//! caller may allow a quiet look at a member only away from its start, so
//! a read at the start is a real read and is held.) So the plan is a
//! function of the members' sizes, of which are plain readers, and of the
//! read heads alone, never of the walk or the width.

use super::source::Held;
use super::*;

/// The most candidates one run reads.
pub(super) const CANDIDATES_MOST: usize = 16;

#[cfg(feature = "bench-internals")]
thread_local! {
    /// Each weighed solid run started on this thread, in order: the member
    /// it was planned from and its class, `true` the tree. For this
    /// repository's tests, which cannot tell the two plans apart by the
    /// bytes where both write the same.
    static WEIGHED: std::cell::RefCell<Vec<(usize, bool)>> = const { std::cell::RefCell::new(Vec::new()) };
    /// The member the last weighing on this thread was planned from.
    static WEIGHED_FROM: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Note that a weighed run was started by `tree`'s class.
pub(super) fn note_weighed(tree: bool) {
    #[cfg(feature = "bench-internals")]
    WEIGHED.with(|weighed| {
        weighed
            .borrow_mut()
            .push((WEIGHED_FROM.with(std::cell::Cell::get), tree));
    });
    #[cfg(not(feature = "bench-internals"))]
    let _ = tree;
}

/// The weighed runs started on this thread since the last call, and
/// forget them.
#[cfg(feature = "bench-internals")]
pub(crate) fn take_weighed_runs() -> Vec<(usize, bool)> {
    WEIGHED.with(|weighed| std::mem::take(&mut *weighed.borrow_mut()))
}

impl<'a, 'p, V: VolumeSource, P: Progress> Run<'a, 'p, V, P> {
    /// Weigh the run that starts at member `from`, and answer whether it
    /// takes the TREE. Only asked where the encoder weighs a run
    /// (`Encoder::weighs_run`).
    pub(super) fn weigh_run(&mut self, from: usize) -> Result<bool> {
        // From the run's start, which a member the store rule stored may
        // stand before.
        let from = self.run_from.map_or(from, |start| start.min(from));
        #[cfg(feature = "bench-internals")]
        WEIGHED_FROM.with(|at| at.set(from));
        let head = class::HEAD_BYTES as u64;
        let mut chains = 0u64;
        let mut candidates: Vec<(u64, usize)> = Vec::new();
        for (index, member) in self.members.iter().enumerate().skip(from) {
            if member.is_directory || member.size == 0 {
                continue;
            }
            if member.size >= head && !member.in_order {
                candidates.push((member.size, index));
            } else {
                chains = chains.saturating_add(member.size);
            }
        }
        // The largest first, and among equal sizes the earlier.
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        candidates.truncate(CANDIDATES_MOST);
        let mut tree = 0u64;
        for (size, index) in candidates {
            if self.head_class(index)? {
                tree = tree.saturating_add(size);
            } else {
                chains = chains.saturating_add(size);
            }
        }
        self.note_peak();
        Ok(tree > chains)
    }

    /// Member `index`'s head class: whether its first megabyte, read as a
    /// non-solid member's head is, gives the tree. Read once; a run
    /// restarted later asks the class it already has.
    fn head_class(&mut self, index: usize) -> Result<bool> {
        if let Some(tree) = self.head_classes[index] {
            return Ok(tree);
        }
        let tree = match self.held_head(index)? {
            Some(head) => self
                .encoder
                .as_ref()
                .expect("the encoder was built")
                .head_takes_tree(&head),
            // A member whose pull already failed: it returns its error when
            // the writer reaches it, and weighs as a member with no
            // reading does.
            None => false,
        };
        self.head_classes[index] = Some(tree);
        Ok(tree)
    }

    /// Member `index`'s first megabyte, from wherever it stands, without
    /// moving where the member's own walk will find its bytes. `None` for
    /// a member whose pull already failed.
    fn held_head(&mut self, index: usize) -> Result<Option<Vec<u8>>> {
        let most = class::HEAD_BYTES;
        let size = self.members[index].size;
        let failed =
            |slot: &Option<(usize, Error)>| slot.as_ref().is_some_and(|(at, _)| *at == index);
        if failed(&self.pull_failed) || failed(&self.head_failed) {
            return Ok(None);
        }
        // Pulled whole already, by a batch a volume boundary discarded
        // (`Run::next_volume`) or beside the flush before.
        if let Some((_, (range, _))) = self.restage.iter().find(|(at, _)| *at == index) {
            let bytes = &self.restage_buf[range.clone()];
            return Ok(Some(bytes[..most.min(bytes.len())].to_vec()));
        }
        if let Some((_, pulled)) = self.prefetched.iter().find(|(at, _)| *at == index) {
            return Ok(match pulled {
                Ok((range, _)) => {
                    let bytes = &self.prefetch_buf[range.clone()];
                    Some(bytes[..most.min(bytes.len())].to_vec())
                }
                Err(_) => None,
            });
        }
        if let Some((at, bytes)) = &self.pulled_ahead {
            if *at == index {
                return Ok(Some(bytes[..most.min(bytes.len())].to_vec()));
            }
        }
        let span = usize::try_from(size.min(store::PREFIX_BYTES as u64))
            .expect("the prefix is at most 32 MiB");
        let Run {
            members,
            prefix,
            head_ahead,
            held_heads,
            ..
        } = self;
        let source = match &mut members[index].payload {
            Payload::Bytes(data) => return Ok(Some(data[..most.min(data.len())].to_vec())),
            Payload::Reader { reader, .. } => reader,
        };
        // A head the samples pulled ahead, or the member the writer is
        // at: held in a prefix, which is topped up to the megabyte from
        // the member's own reader and keeps every byte for the walk.
        if let Some((at, ahead, _)) = head_ahead {
            if *at == index {
                return Ok(Some(ahead.head(index, &mut **source, most, span)?.to_vec()));
            }
        }
        if prefix.holds(index) {
            return Ok(Some(
                prefix.head(index, &mut **source, most, span)?.to_vec(),
            ));
        }
        match source {
            Source::Held(held) => Ok(Some(held.head().to_vec())),
            Source::Spill(_) => {
                // The writer's own file: read at its start and sought back.
                let mut head = vec![0u8; most];
                let mut filled = 0;
                while filled < most {
                    match source.read(&mut head[filled..]) {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(Error::from(e)),
                    }
                }
                head.truncate(filled);
                source.back(filled as u64)?;
                Ok(Some(head))
            }
            Source::Read(_) | Source::Seek(_) => {
                // Pulled and held. A caller's source that can seek is held
                // too: a caller may allow a quiet look at a member only
                // away from its start (a seek that lands at the start ends
                // the look), and a read from the start is a real read.
                // What stands in its place for the moment of the swap
                // reads as ended; it owns nothing.
                let stand_in: &'a mut (dyn Read + Send) = Box::leak(Box::new(std::io::empty()));
                let reader: &'a mut (dyn Read + Send) =
                    match std::mem::replace(source, Source::Read(stand_in)) {
                        Source::Read(reader) => reader,
                        Source::Seek(reader) => reader,
                        _ => unreachable!("matched just now"),
                    };
                let held = Held::pull(reader, most);
                let head = held.head().to_vec();
                *source = Source::Held(Box::new(held));
                held_heads.push(index);
                Ok(Some(head))
            }
        }
    }

    /// The bytes of reader heads held for a weighing and not yet read back:
    /// part of the working memory (SPEC-H3 8.1, at most 16 MiB a run).
    pub(super) fn held_heads_bytes(&self) -> usize {
        self.held_heads
            .iter()
            .map(|&index| match &self.members[index].payload {
                Payload::Reader {
                    reader: Source::Held(held),
                    ..
                } => held.unserved(),
                _ => 0,
            })
            .sum()
    }
}

//! A worker's bench: its decoders and scratch, and one member's decode on it.

use super::*;

/// One worker's own decoders, buffers and hasher: one set per WORKER, never
/// one per member, which is what SPEC-API 5.2 means by the sequential
/// figure times the worker count.
pub(crate) struct Bench {
    pub(super) decoders: Decoders,
    pub(super) scratch: Scratch,
    pub(super) blake: Option<Box<Blake2sp>>,
    /// This worker's read window over whichever volume it is reading.
    pub(super) read_buf: Vec<u8>,
    pub(super) policy: MemoryPolicy,
    pub(super) cancel: Option<Arc<AtomicBool>>,
    /// The read window above, charged to `memory::current` after every
    /// member: API section 8's counters are whole-process, and a worker's
    /// read buffer is resident as surely as its ring (the decoders charge
    /// their windows and the scratch, `extract::decode`).
    pub(super) charge: crate::memory::Held,
    /// The ledger of SPEC-API 8.4.1 item 8 (g) this worker's members were
    /// dispatched under, and the worker's line in it: while idle, the
    /// worker drops what it keeps when a grower wants it.
    pub(super) line: Option<(Arc<crate::ppmd::growth::Ledger>, usize)>,
    /// Whether this bench's members may write behind their decode
    /// ([`Behind`]): a worker of the concurrent pool, which writes each
    /// member into a file of the caller's, carrying the floor in force
    /// when the pool started it ([`behind_floor`]). Never the look-ahead's,
    /// whose writer is a slot in memory.
    pub(super) behind: Option<u64>,
}

impl Bench {
    /// Drop what this idle worker keeps for a later member, if a grower
    /// under the ledger wants it.
    pub(super) fn drop_if_wanted(&mut self) {
        let Some((ledger, worker)) = self.line.clone() else {
            return;
        };
        if ledger.drop_wanted(worker) {
            self.decoders.release_legacy();
            self.recharge();
            ledger.dropped(worker, self.working());
        }
    }
}

impl Bench {
    /// This bench's workers rebuild and release rings under `shrink`
    /// (`extract::Shrink`); the sequential look-ahead's are `Tight`.
    pub(crate) fn with_shrink(mut self, shrink: extract::Shrink) -> Self {
        self.decoders.shrink = shrink;
        self
    }

    /// Whether the caller STATED the width this bench's members decode
    /// at (`extract::Decoders::width_stated`).
    pub(crate) fn with_width_stated(mut self, stated: bool) -> Self {
        self.decoders.width_stated = stated;
        self
    }

    /// The pool's order for the NEXT member: with `exact`, a held ring
    /// larger than the member reaches is rebuilt at its reach
    /// (`extract::Shrink::Exact`); without, the bench's own rule again.
    /// Only a bench under a NAMED budget, whose rule is `Tight`, is ever
    /// ordered, so `Tight` is what the order is lifted back to.
    pub(crate) fn set_exact(&mut self, exact: bool) {
        if exact {
            self.decoders.shrink = extract::Shrink::Exact;
        } else if self.decoders.shrink == extract::Shrink::Exact {
            self.decoders.shrink = extract::Shrink::Tight;
        }
    }

    /// A worker's bench: its own decoders, sharing `budget`'s lanes.
    pub(crate) fn new(
        policy: MemoryPolicy,
        cancel: Option<Arc<AtomicBool>>,
        budget: Option<Arc<crate::read::lanes::LaneBudget>>,
    ) -> Bench {
        let mut decoders = Decoders::default();
        decoders.budget = budget;
        Bench {
            decoders,
            scratch: Scratch::default(),
            blake: None,
            read_buf: Vec::new(),
            policy,
            cancel,
            charge: crate::memory::Held::default(),
            line: None,
            behind: None,
        }
    }

    pub(crate) fn working(&self) -> u64 {
        self.decoders
            .window_bytes()
            .saturating_add(self.scratch.held_bytes())
            .saturating_add(self.read_buf.capacity() as u64)
    }

    /// Decode one member from its own byte range, `width` lanes at most.
    ///
    /// `width` is this member's SHARE of the operation's ceiling, which
    /// the pool worked out from the breadth it is running at (8.3). It
    /// reaches the tape decode as the policy's `max_workers`, because that
    /// is the field `tape::workers` mins against; nothing else about the
    /// policy changes, so the window bound and the refusals a member meets
    /// are the ones the sequential path would have given it.
    pub(crate) fn decode<W: Write + Send>(
        &mut self,
        job: Job<PoolOut<W>>,
        width: usize,
    ) -> Done<W> {
        self.decode_with(job, width, false)
    }

    /// [`Bench::decode`], with the member's CRC32 left to whoever DELIVERS
    /// its bytes when `crc_on_deliver`, as the one-member seam does for a
    /// member with a decoder (`seam::checksum_on_deliver`): the fold then
    /// runs beside the caller's write and not on the decode's serial
    /// apply. The verdict comes back unfinished in [`Done::verdict`], for
    /// the deliverer to finish with the CRC32 it ran. Only a member whose
    /// checksum IS a CRC32 is taken this way; any other decodes as before.
    pub(crate) fn decode_with<W: Write + Send>(
        &mut self,
        job: Job<PoolOut<W>>,
        width: usize,
        crc_on_deliver: bool,
    ) -> Done<W> {
        let budget = match &self.decoders.budget {
            Some(budget)
                if self.behind.is_some_and(|floor| {
                    writes_behind(
                        floor,
                        matches!(job.out, Out::Write(_)),
                        &job.codec,
                        job.decryptor.is_some() || job.keys.is_some(),
                        job.split.is_some(),
                        job.file.unpacked_size,
                    )
                }) =>
            {
                Arc::clone(budget)
            }
            _ => return self.decode_here(job, width, crc_on_deliver),
        };
        let Job {
            src,
            data,
            file,
            name,
            format,
            out,
            codec,
            decryptor,
            keys,
            volume,
            in_set,
            split,
            ticket,
        } = job;
        let Out::Write(PoolOut::Carried(out)) = out else {
            unreachable!("`writes_behind` takes a member written by the caller's own writer")
        };
        std::thread::scope(|scope| {
            let job = Job {
                src,
                data,
                file,
                name,
                format,
                out: Out::Write(PoolOut::Carried(Behind::new(
                    out,
                    scope,
                    Arc::clone(&budget),
                ))),
                codec,
                decryptor,
                keys,
                volume,
                in_set,
                split,
                ticket,
            };
            // Counted while it DECODES: the members abreast that its
            // writes, and theirs, go behind for.
            let abreast = budget.behind_in();
            let done = self.decode_here(job, width, crc_on_deliver);
            drop(abreast);
            let (out, refused) = match done.out {
                Some(behind) => {
                    let (out, refused) = behind.finish();
                    (Some(out), refused)
                }
                None => (None, None),
            };
            // A write the caller's writer refused after the decode's last
            // write is the caller's error and ends the operation, as the
            // write pipe's is; one the decode met is its error already.
            let (error, fatal, checksum_ok) = match (done.error, refused) {
                (None, Some(e)) => (Some(Error::caller(e)), true, Some(false)),
                (error, _) => (error, done.fatal, done.checksum_ok),
            };
            let verdict = if error.is_some() { None } else { done.verdict };
            Done {
                verdict,
                out,
                bytes: done.bytes,
                checksum_ok,
                error,
                fatal,
                yielded: done.yielded,
                name: done.name,
                mismatches: done.mismatches,
                spare: done.spare,
                working: done.working,
                last: done.last,
            }
        })
    }

    /// [`Bench::decode_with`] with the writer as the job carries it.
    fn decode_here<W: Write + Send>(
        &mut self,
        job: Job<PoolOut<W>>,
        width: usize,
        crc_on_deliver: bool,
    ) -> Done<W> {
        // Counts the BREADTH the same way the lanes count the width;
        // compiled out entirely without `test-support`. See `crate::probe`.
        #[cfg(feature = "test-support")]
        let _member = crate::probe::MemberGuard::enter();
        #[cfg(feature = "wait-census")]
        let _census = crate::probe::census::at(crate::probe::census::DECODE);
        // THE WIDTH IS THE DECODERS', NOT THE POLICY'S (API 8.4.2). It
        // used to be handed over as a policy whose `max_workers` was this
        // member's share, which made a memory field carry a thread count;
        // the policy now travels untouched, so the window bound, the
        // refusals and the BLAKE2sp team this member meets are exactly
        // the ones the sequential path would have given it.
        self.decoders.decode_width = width.max(1);
        let policy = self.policy;
        let Job {
            src,
            data,
            file,
            name,
            format,
            out,
            codec,
            decryptor,
            keys,
            volume: job_volume,
            in_set,
            split,
            ticket,
        } = job;
        // The caller's writer comes out of the carrier the walk put it in;
        // a piped one here would mean the pool offered a member it had
        // already given a worker, which `offloadable` forbids.
        let written = matches!(out, Out::Write(_));
        let out = match out {
            Out::Write(PoolOut::Carried(w)) => Out::Write(w),
            Out::Write(PoolOut::Piped(_)) => {
                unreachable!("a dispatched member carries the caller's own writer")
            }
            Out::Verify => Out::Verify,
        };
        let mut member = Member::of(
            Some(out),
            &file,
            format,
            keys,
            &mut self.blake,
            // The BLAKE2sp leaf team's ceiling is the operation's, not a
            // share of it: API 8.2 bounds each STAGE by `max_workers`, and
            // the team engages only on a batch large enough to be worth it,
            // so a member hashed on a worker asks for no more threads than
            // the same member hashed on the walking thread would. Under
            // `extract::TeamRule`'s other values the width is this
            // worker's share, as its decode's is.
            extract::blake_workers(&self.policy, &self.decoders),
        );
        member.in_set = in_set;
        // A split member's verdict needs its fragments' own, which the
        // deliverer does not see: it is finished here.
        let deferred = crc_on_deliver
            && split.is_none()
            && matches!(file.checksum, Some(crate::types::Checksum::Crc32(_)))
            && member.detach_crc().is_some();
        let (judge, more, split_volume) = match split {
            Some(split) => (
                split.checksum.map(|c| (crate::checksum::Crc32::new(), c)),
                Some(split.more),
                Some(job_volume),
            ),
            None => (None, None, None),
        };
        let wide = match (&codec, decryptor.as_ref()) {
            (extract::Codec::Stored, Some(cipher)) if cipher.is_cbc() => job_wide(),
            (extract::Codec::Stored, None) if job_wide_clear() => job_wide(),
            _ => 0,
        };
        if wide > 0 && job_wide_write() {
            member.wide_write = true;
        }
        // A stored member this worker WRITES to a file is cut here, into
        // aligned pieces at whole offsets, by its own readers
        // (`read::handed`): the worker is the writer's thread and holds
        // the member's key.
        let cut = written
            && wide > 0
            && !member.wide_write
            && crate::read::handed::stored_cut().is_some();
        // An encrypted one only where the cipher's cut is on (macOS).
        let cut = cut && (decryptor.is_none() || crate::read::handed::stored_cut_cipher());
        if cut {
            member.hand_over = Some(crate::read::handed::cut_here::<W>);
            member.hand_cipher = Some(crate::read::handed::cut_cipher_here::<W>);
            member.hand_hashed = Some(crate::read::handed::cut_hashed_here::<W>);
        }
        let (wide, beside_others) = match (written, job_wide_written()) {
            // Never: neither read wide nor cut (Windows, until its rows).
            (true, Written::Never) => (0, false),
            (true, Written::Beside) => (wide, true),
            _ => (wide, false),
        };
        // A clear one's readers are two at most, whatever the width.
        let wide = if cut && decryptor.is_none() {
            wide.min(CUT_LANES)
        } else {
            wide
        };
        let cut_when = if cut {
            stored_cut_when()
        } else {
            extract::CutWhen::Never
        };
        // The joined wide read takes a member that is only verified, one
        // whose writer is no file, and an encrypted one; a clear member
        // written to a file goes wide by the cut alone.
        let uncut = !written || member.wide_write || decryptor.is_some();
        let mut source = RangeRead {
            src,
            at: data.start,
            end: data.end,
            name: &name,
            more,
            judge,
            mismatches: Vec::new(),
            last: None,
            last_data: None,
            yielded: false,
            volume: split_volume,
            buf: std::mem::take(&mut self.read_buf),
            at_in_buf: 0,
            filled: 0,
            broken: false,
            wide,
            beside_others,
            cut: cut_when,
            uncut,
            held: None,
        };
        // Under the ledger of SPEC-API 8.4.1 item 8 (g), the member reads
        // its preemption flag at every point, and its growths are asked of
        // the ledger while its decode runs.
        let stop = ticket
            .as_ref()
            .map(|t| t.ledger.account().stop_of(t.worker));
        // What a preempted member decodes again from: a legacy member of
        // one range, the only kind the ledger lets be preempted.
        let again = match &codec {
            _ if ticket.is_none() => None,
            extract::Codec::Rar3 { dictionary } => Some(extract::Codec::Rar3 {
                dictionary: *dictionary,
            }),
            extract::Codec::Rar20 { dictionary } => Some(extract::Codec::Rar20 {
                dictionary: *dictionary,
            }),
            extract::Codec::Rar15 => Some(extract::Codec::Rar15),
            _ => None,
        };
        let floor = extract::window_of(&codec, data.end - data.start, self.policy.max_window);
        let mut tally = Polled {
            cancel: self.cancel.as_deref(),
            since: 0,
            stop: stop.as_deref(),
            silent: false,
        };
        if let Some(t) = &ticket {
            t.ledger.begin(t);
        }
        let held = ticket
            .clone()
            .map(|t| crate::ppmd::growth::hold(t, self.cancel.clone()));
        let mut past = false;
        let mut outcome = extract::decode(
            &mut source,
            &mut member,
            &mut self.blake,
            &mut tally,
            decryptor,
            codec,
            &mut self.decoders,
            &mut self.scratch,
            &policy,
            // A dispatched member never continues a chain: that is what
            // made it dispatchable, and it is also why there is no chain
            // in front of it to decode ahead of.
            false,
            None,
        )
        .and_then(|()| source.drain_split());
        past |= held.is_some_and(crate::ppmd::growth::Held::finish);
        if let (Err(_), Some(t), Some(codec)) = (&outcome, &ticket, again) {
            if t.ledger.asked(t.worker) {
                // PREEMPTED (item 8 (g) step 4): it let go of its window,
                // its model and its tables, so that its whole price
                // returns; it keeps its writer and the count of bytes the
                // writer was handed, and parks here, on its own worker.
                self.decoders.release_legacy();
                self.recharge();
                let kept = member.written;
                let out = member.out.take();
                t.ledger.park(t.worker, self.working());
                #[cfg(feature = "test-support")]
                crate::probe::note_parked(1);
                let back = t
                    .ledger
                    .wait_to_return(t.worker, floor, self.cancel.as_deref());
                #[cfg(feature = "test-support")]
                crate::probe::note_parked(-1);
                match back {
                    // Cancelled while parked: it decodes nothing again,
                    // and closes with the bytes its writer was handed.
                    Err(e) => {
                        member.out = out;
                        outcome = Err(e);
                    }
                    // Returned at the floor's price (step 5): from its
                    // first byte, from fresh state, handing its writer
                    // nothing until its output passes `kept`.
                    Ok(()) => {
                        member = Member::of(
                            out,
                            &file,
                            format,
                            None,
                            &mut self.blake,
                            extract::blake_workers(&self.policy, &self.decoders),
                        );
                        member.in_set = in_set;
                        member.skip = kept;
                        if deferred {
                            let _ = member.detach_crc();
                        }
                        source.at = data.start;
                        source.end = data.end;
                        source.at_in_buf = 0;
                        source.filled = 0;
                        source.broken = false;
                        source.yielded = false;
                        source.last = None;
                        source.last_data = None;
                        source.mismatches.clear();
                        source.held = None;
                        let mut tally = Polled {
                            cancel: self.cancel.as_deref(),
                            since: 0,
                            stop: stop.as_deref(),
                            silent: kept > 0,
                        };
                        #[cfg(feature = "test-support")]
                        {
                            crate::probe::note_returned();
                            if tally.silent {
                                crate::probe::note_silent(1);
                                while crate::probe::holding_silent()
                                    && !self
                                        .cancel
                                        .as_deref()
                                        .is_some_and(|c| c.load(Ordering::Relaxed))
                                {
                                    std::thread::sleep(std::time::Duration::from_millis(1));
                                }
                            }
                        }
                        // Priced at the floor, which no model outgrows.
                        let held = crate::ppmd::growth::hold(
                            crate::ppmd::growth::Ticket {
                                arena: None,
                                ..t.clone()
                            },
                            self.cancel.clone(),
                        );
                        outcome = extract::decode(
                            &mut source,
                            &mut member,
                            &mut self.blake,
                            &mut tally,
                            None,
                            codec,
                            &mut self.decoders,
                            &mut self.scratch,
                            &policy,
                            false,
                            None,
                        )
                        .and_then(|()| source.drain_split());
                        past |= held.finish();
                        #[cfg(feature = "test-support")]
                        if tally.silent {
                            crate::probe::note_silent(-1);
                        }
                    }
                }
            }
        }
        if let Some(t) = &ticket {
            // Its decode has ended, however it ended: the member's price
            // and growths return NOW, before it waits on the walk to take
            // its answer, and what this worker keeps for a later member is
            // its price until a grower wants it dropped ([`Bench::line`]).
            // A model larger than the member's price covered is not kept:
            // an arena never shrinks, and a later member is priced below
            // it.
            if past {
                self.decoders.release_rar3();
            }
            self.recharge();
            if t.more {
                t.ledger.between(t.worker);
            } else {
                t.ledger.ended(t.worker, self.working());
            }
            self.line = Some((Arc::clone(&t.ledger), t.worker));
        }
        // The buffer goes back whatever happened, so the next member this
        // worker takes reuses it.
        self.read_buf = std::mem::take(&mut source.buf);
        let mismatches = std::mem::take(&mut source.mismatches);
        // What the writer ACCEPTED (SPEC-API 4.4, `MemberOutcome::bytes`):
        // a member decoding again after preemption already handed its
        // writer `skip` bytes, and one that fails or is cancelled before
        // its second decode passes them has still handed them on.
        let bytes = member.written.max(member.skip);
        // A member of zero bytes is not failed by its packed bytes, here
        // as on the walking thread (`extract::empty_member_passes`).
        let outcome = match outcome {
            Err(e) if extract::empty_member_passes(&member, source.broken, &e) => Ok(()),
            other => other,
        };
        let (checksum_ok, error, fatal, verdict, out) = match outcome {
            // The deliverer finishes it, with the CRC32 it ran.
            Ok(()) if deferred => {
                let out = member.out.take();
                let unfinished = Box::new(Unfinished {
                    member: member.retarget::<()>(Some(Out::Verify)),
                    file: file.clone(),
                });
                (None, None, false, Some(unfinished), out)
            }
            // It was not refused, or it would never have been read. A split
            // member is judged by its LAST header alone (3.5.6); a leading
            // fragment whose field disagreed rides in `mismatches`.
            Ok(()) => (
                extract::verdict(
                    &member,
                    &mut self.blake,
                    source.last.as_deref().unwrap_or(&file),
                    false,
                ),
                None,
                false,
                None,
                member.out.take(),
            ),
            Err(e) => {
                let fatal = source.broken || extract::ends_operation(&e);
                (
                    Some(false),
                    Some(e.with_member(&name)),
                    fatal,
                    None,
                    member.out.take(),
                )
            }
        };
        self.recharge();
        let last = match (source.last.take(), source.last_data.take()) {
            (Some(hdr), Some(range)) => Some((hdr, range)),
            _ => None,
        };
        Done {
            last,
            out: match out {
                Some(Out::Write(w)) => Some(w),
                _ => None,
            },
            bytes,
            verdict,
            checksum_ok,
            error,
            fatal,
            yielded: source.yielded,
            name,
            mismatches,
            spare: Vec::new(),
            working: self.working(),
        }
    }

    /// Bring the process counters' charge for this bench's read window up
    /// to what it holds (its decoders charge their windows and its scratch
    /// themselves, `extract::decode`).
    pub(super) fn recharge(&mut self) {
        self.charge.set(self.read_buf.capacity() as u64);
    }
}

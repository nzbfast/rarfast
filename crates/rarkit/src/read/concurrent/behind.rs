//! A large member's WRITES behind its decode: the caller's writer owned by
//! a thread of its own, fed complete buffers in order through a queue of
//! two, while the worker that decodes the member goes on decoding.
//!
//! **Why.** A worker that decodes a member whole is also that member's
//! writer, so its ordered apply waits in the caller's `write` once every
//! output piece. Where several large members decode abreast, each apply is
//! a stage of its own and each pays that wait in full; moving the writes
//! onto a thread per member lets the decode and the write of one member
//! overlap. A member decoded ALONE is not taken: its writes measured no
//! gain behind it, and that is the single member's case
//! ([`writes_behind`]).
//!
//! **What it may not change.** Bytes, their order and every call the
//! caller's writer sees are the same: one buffer at a time, in order, on
//! one thread. A write the caller's writer refuses is told to the decode
//! at its next write, which then fails with the caller's own error, as it
//! fails on the decoding thread; a refusal after the decode's last write
//! is reported when the member ends, and either way before the member is
//! closed ([`Behind::finish`]). The member's `close` comes only after its
//! writer thread has written everything and been joined, so close,
//! metadata and naming keep their order. A flush waits for every write
//! handed over before it.
//!
//! **What it is charged.** The thread is one unit of the caller's width,
//! taken from the operation's lane budget only when one is free and never
//! waited for ([`crate::read::lanes::LaneBudget::writer_unit`]): a width
//! with no unit to spare, a width of one among them, keeps the writes on
//! the decoding thread. The buffers are a fixed few of a fixed size,
//! [`BUFFERS`] of [`BUFFER`], bounding the bytes queued whatever size the
//! decoder's pieces are, and they are charged to the process meter while
//! they live. A host that will not start the thread leaves the writes
//! where they were.

use super::*;

/// The size of one buffer handed to the writer thread.
pub(super) const BUFFER: usize = 1 << 20;

/// Buffers queued for the writer thread: the queue of two.
const QUEUED: usize = 2;

/// Buffers alive at once for one member: the queue, the one the writer
/// thread is writing and the one the decode is filling.
pub(super) const BUFFERS: usize = QUEUED + 2;

/// The smallest member, in declared bytes, whose writes may go behind it.
pub(crate) const BEHIND_FLOOR: u64 = 64 << 20;

/// The most members decoding at once for which writes go behind: past
/// it, the threads are more than the writes they hide.
pub(crate) const BEHIND_MOST: usize = 8;

/// PER SYSTEM, BY TIMED ROWS: whether several large members decoding
/// abreast write behind their decodes. ON for aarch64 macOS: three members
/// of 212 MB, 1.0 GB and 1.18 GB at `rar -m3` read 0.812x of the binary
/// with neither this nor the sparse extension on an M3 Ultra warm and
/// 0.866x on a cold copy of the archive, against 0.963x and 0.975x with
/// the extension alone (0.802x and 0.834x, 0.836x and 0.852x on two M1
/// Ultras), CPU about one percent up and peak RSS about 10 MiB. OFF elsewhere, where
/// the writes stay on the decoding thread: on a 12-thread Windows desktop
/// the same archive read 1.048x with it, and Linux has no rows yet.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) const WRITES_BEHIND: bool = true;
/// See the macOS `WRITES_BEHIND`.
#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) const WRITES_BEHIND: bool = false;

/// BENCH KNOB: `1` or `on` turns [`WRITES_BEHIND`] on, `0` or `off` turns
/// it off; read only by a `reader-knobs` build. Nothing ships setting it.
pub(crate) const WRITES_BEHIND_ENV: &str = "RARKIT_WRITES_BEHIND";

/// Whether writes may go behind at all: [`WRITES_BEHIND`], or its knob.
pub(crate) fn writes_behind_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        match crate::knob::reader_var(WRITES_BEHIND_ENV)
            .ok()
            .as_deref()
            .map(str::trim)
        {
            Some("1" | "on") => true,
            Some("0" | "off") => false,
            _ => WRITES_BEHIND,
        }
    })
}

/// The floor in force for a pool started on this thread: the engine's,
/// or a test's (`probe::set_behind_floor`). `None` where writes never go
/// behind ([`writes_behind_on`]).
pub(crate) fn behind_floor() -> Option<u64> {
    #[cfg(feature = "test-support")]
    if let Some(floor) = crate::probe::behind_floor() {
        return Some(floor);
    }
    writes_behind_on().then_some(BEHIND_FLOOR)
}

/// Whether a member dispatched whole may write behind its decode: a RAR 5
/// member, compressed, clear, in one piece, written to a writer of the
/// caller's, and at least `floor` declared bytes ([`behind_floor`]).
/// Whether it does is decided at its writes, by the members abreast of it.
pub(crate) fn writes_behind(
    floor: u64,
    written: bool,
    codec: &extract::Codec,
    encrypted: bool,
    split: bool,
    unpacked: Option<u64>,
) -> bool {
    written
        && !encrypted
        && !split
        && matches!(codec, extract::Codec::Rar5 { .. })
        && unpacked.is_some_and(|n| n >= floor.max(1))
}

/// What the decode writes into for a member whose writes may go behind.
pub(crate) struct Behind<'scope, 'env, W> {
    scope: &'scope Scope<'scope, 'env>,
    budget: Arc<crate::read::lanes::LaneBudget>,
    state: State<'scope, W>,
}

enum State<'scope, W> {
    /// On the decoding thread: not started yet, or never to be.
    Here { out: W, settled: bool },
    /// On a writer thread of its own.
    Away(Away<'scope, W>),
    /// Between the two, for the length of a move.
    Moving,
}

struct Away<'scope, W> {
    tx: Option<SyncSender<Vec<u8>>>,
    back: Receiver<Vec<u8>>,
    acks: Receiver<io::Result<()>>,
    current: Vec<u8>,
    refusal: Arc<Refusal>,
    handle: ScopedJoinHandle<'scope, W>,
    _unit: crate::read::lanes::WriterUnit,
    charge: crate::memory::Held,
    /// Buffers made for this member so far, never more than [`BUFFERS`].
    made: usize,
}

impl<'scope, 'env, W: Write + Send + 'scope> Behind<'scope, 'env, W> {
    pub(crate) fn new(
        out: W,
        scope: &'scope Scope<'scope, 'env>,
        budget: Arc<crate::read::lanes::LaneBudget>,
    ) -> Self {
        Behind {
            scope,
            budget,
            state: State::Here {
                out,
                settled: false,
            },
        }
    }

    /// Move the writes to a thread of their own, if the members abreast
    /// ask for it and a unit and a thread are to be had. Asked at every
    /// write until it is settled either way.
    fn maybe_go(&mut self) {
        let State::Here { settled, .. } = &mut self.state else {
            return;
        };
        if *settled {
            return;
        }
        let abreast = self.budget.behind();
        if !(2..=BEHIND_MOST).contains(&abreast) {
            // Alone so far, or too many: asked again at the next write
            // while alone, never again when too many.
            *settled = abreast > BEHIND_MOST;
            return;
        }
        let Some(unit) = self.budget.writer_unit() else {
            return;
        };
        let State::Here { out, .. } = std::mem::replace(&mut self.state, State::Moving) else {
            unreachable!("matched above");
        };
        let (tx, rx) = sync_channel::<Vec<u8>>(QUEUED);
        let (back_tx, back) = sync_channel::<Vec<u8>>(BUFFERS);
        let (ack_tx, acks) = sync_channel::<io::Result<()>>(1);
        let refusal = Arc::new(Refusal::default());
        let theirs = Arc::clone(&refusal);
        let op = crate::memory::op_slot();
        let started = crate::threads::scoped_with(self.scope, out, move |mut out: W| {
            let _op = crate::memory::enter(op);
            write_away(&mut out, rx, back_tx, ack_tx, &theirs);
            out
        });
        match started {
            Ok(handle) => {
                #[cfg(feature = "test-support")]
                crate::probe::note_behind();
                let mut charge = crate::memory::Held::default();
                charge.set((BUFFERS * BUFFER) as u64);
                self.state = State::Away(Away {
                    tx: Some(tx),
                    back,
                    acks,
                    current: Vec::with_capacity(BUFFER),
                    refusal,
                    handle,
                    _unit: unit,
                    charge,
                    made: 1,
                });
            }
            // No thread: the writes stay here, for good.
            Err(out) => {
                self.state = State::Here { out, settled: true };
            }
        }
    }

    /// Hand every write over, wait for the writer thread to finish them
    /// and give back the caller's writer, with what it refused, if it
    /// refused a write the decode did not meet.
    pub(crate) fn finish(self) -> (W, Option<io::Error>) {
        match self.state {
            State::Here { out, .. } => (out, None),
            State::Away(mut away) => {
                away.hand();
                away.tx = None;
                let out = match away.handle.join() {
                    Ok(out) => out,
                    Err(panic) => std::panic::resume_unwind(panic),
                };
                // Only an error still in the slot: one the decode met at a
                // write has left it, and is the decode's error already.
                let refused = away
                    .refusal
                    .error
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take();
                drop(away.charge);
                (out, refused)
            }
            State::Moving => unreachable!("a move completes inside one call"),
        }
    }
}

impl<'scope, W> Away<'scope, W> {
    /// Send the buffer being filled, if it holds anything, and take an
    /// empty one: one the writer thread gave back, or a new one while
    /// fewer than [`BUFFERS`] exist.
    fn hand(&mut self) {
        if self.current.is_empty() {
            return;
        }
        let Some(tx) = &self.tx else {
            self.current.clear();
            return;
        };
        let full = std::mem::take(&mut self.current);
        if tx.send(full).is_err() {
            // The writer thread is gone, which `finish` reports.
            self.tx = None;
            return;
        }
        self.current = match self.back.try_recv() {
            Ok(mut buf) => {
                buf.clear();
                buf
            }
            Err(_) => self.fresh(),
        };
    }

    /// A buffer once fewer than [`BUFFERS`] are out; past that, the next
    /// one the writer thread gives back, which is the bound on the bytes
    /// queued.
    fn fresh(&mut self) -> Vec<u8> {
        if self.made < BUFFERS {
            self.made += 1;
            return Vec::with_capacity(BUFFER);
        }
        match self.back.recv() {
            Ok(mut buf) => {
                buf.clear();
                buf
            }
            Err(_) => Vec::with_capacity(BUFFER),
        }
    }
}

impl<'scope, 'env, W: Write + Send + 'scope> Write for Behind<'scope, 'env, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.maybe_go();
        match &mut self.state {
            State::Here { out, .. } => out.write(data),
            State::Away(away) => {
                // Asked BEFORE the bytes are taken, so a decode that is
                // already refused produces nothing more.
                if away.refusal.refused() {
                    return Err(away.refusal.take());
                }
                let mut rest = data;
                while !rest.is_empty() {
                    let room = BUFFER - away.current.len();
                    let take = rest.len().min(room);
                    away.current.extend_from_slice(&rest[..take]);
                    rest = &rest[take..];
                    if away.current.len() == BUFFER {
                        away.hand();
                    }
                }
                Ok(data.len())
            }
            State::Moving => unreachable!("a move completes inside one call"),
        }
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.maybe_go();
        match &mut self.state {
            State::Here { out, .. } => out.write_all(data),
            _ => {
                let mut rest = data;
                while !rest.is_empty() {
                    let n = self.write(rest)?;
                    rest = &rest[n..];
                }
                Ok(())
            }
        }
    }

    /// Waits for every write handed over before it, then flushes the
    /// caller's writer on the thread that owns it.
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.state {
            State::Here { out, .. } => out.flush(),
            State::Away(away) => {
                if away.refusal.refused() {
                    return Err(away.refusal.take());
                }
                away.hand();
                let Some(tx) = &away.tx else {
                    return Err(away.refusal.take());
                };
                // An empty buffer is the flush mark.
                if tx.send(Vec::new()).is_err() {
                    away.tx = None;
                    return Err(away.refusal.take());
                }
                match away.acks.recv() {
                    Ok(answer) => answer,
                    Err(_) => Err(away.refusal.take()),
                }
            }
            State::Moving => unreachable!("a move completes inside one call"),
        }
    }
}

/// The writer thread's whole life: every buffer, in order, into the
/// caller's writer; an empty one is a flush, answered on `acks`. After a
/// refusal nothing more is written, and the buffers are still taken, so
/// the decode never waits on a writer that has stopped.
fn write_away<W: Write>(
    out: &mut W,
    rx: Receiver<Vec<u8>>,
    back: SyncSender<Vec<u8>>,
    acks: SyncSender<io::Result<()>>,
    refusal: &Refusal,
) {
    let mut failed = false;
    while let Ok(mut buf) = rx.recv() {
        if buf.is_empty() {
            let answer = if failed {
                Err(io::Error::other("the caller's writer refused this member"))
            } else {
                out.flush()
            };
            if let Err(e) = &answer {
                if !failed {
                    failed = true;
                    refusal.refuse(io::Error::new(e.kind(), e.to_string()));
                }
            }
            let _ = acks.send(answer);
            continue;
        }
        if !failed {
            if let Err(e) = out.write_all(&buf) {
                failed = true;
                refusal.refuse(e);
            }
        }
        buf.clear();
        let _ = back.try_send(buf);
    }
}

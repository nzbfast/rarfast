//! A RAR 3 text model that grows in a pool of members decoded at once,
//! under SPEC-API 8.4.1 item 8's second conforming rule, (g): preemption.
//!
//! The pool prices a non-solid member at its window, its FIRST START
//! block's `S` (the peek of item 8 (b), or 0 where nothing may be peeked)
//! and 84 KiB, and holds NO room idle beside it. A later, larger START
//! passes spec I 4.2's check from the member's own figures first; only
//! then is its growth asked of the operation's [`Ledger`], from room that
//! is free beside every price and every growth taken. Where the room is
//! short the pool drops to the floor (item 8 (a)) for the rest of the
//! operation, and the grower PREEMPTS younger members in flight, the
//! youngest first, one at a time: each stops at its next preemption point,
//! gives its whole price back and parks on its own worker, to decode again
//! from its first byte at the floor's price once every member priced below
//! the floor has ended. The oldest member in flight is never preempted,
//! and with every younger member preempted its growth fits as it fits at a
//! width of one.
//!
//! The ledger is the only state a grower, a victim and a parked member
//! share, and none of them waits on the walk: a member's price returns to
//! the ledger when its decode ends or when it parks, so a grower never
//! waits on an answer the walk has yet to take. The walk prices its
//! admissions against the same ledger, under its lock.
//!
//! The decode reaches its growth through [`before_arena`], on the thread
//! decoding the member, where [`hold`] has put the member's [`Ticket`] in
//! force for as long as its decode runs.

#![cfg_attr(not(feature = "parallel"), allow(dead_code))]

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use crate::{Error, ErrorKind, Result};

use super::{arena, OVERHEAD};

/// How often a waiting member looks at the operation's cancel flag.
const CANCEL_POLL: Duration = Duration::from_millis(10);

/// The most bytes [`first_start`] reads.
pub(crate) const PEEK_LEN: usize = 7;

/// The most a RAR 3 member's dictionary can declare (spec H3 3.1): what the
/// floor of item 8 (a) is at most beside [`super::MOST_HELD`].
pub(crate) const MOST_DICTIONARY: u64 = 4 << 20;

/// What a member admitted at a first START of `s0` bytes is priced at
/// beside its window: the arena up to `s0`, its base, and spec I 4.2's
/// 84 KiB (item 8 (g) step 1). `s0` is 0 for a member nothing may be
/// peeked of.
pub(crate) fn price_at(s0: u64) -> u64 {
    arena_at(s0).saturating_add(OVERHEAD)
}

/// The arena bytes [`price_at`] covers, which a growth is measured from.
pub(crate) fn arena_at(s0: u64) -> u64 {
    s0.saturating_add(u64::from(arena::BASE))
}

/// The first START block's `S`, read from the first bytes of a member's
/// packed data, where item 8 (b) permits the peek: the data opens, at its
/// first byte, with a PPM block header whose START bit is set (spec I 3.2:
/// the top bit and `0x20`), and the header, its memory byte, its escape
/// byte where it has one and its four range bytes are all in `head`.
/// `None` otherwise: the member opens with an LZ block, or a CONTINUE, or
/// its header is cut.
pub(crate) fn first_start(head: &[u8]) -> Option<u64> {
    let first = *head.first()?;
    if first & 0x80 == 0 || first & 0x20 == 0 {
        return None;
    }
    let whole = 2 + usize::from(first & 0x40 != 0) + 4;
    if head.len() < whole {
        return None;
    }
    Some((u64::from(head[1]) + 1) << 20)
}

/// Where a worker's member stands in the ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// No member: what the worker keeps for a later one is its price.
    Idle,
    /// A member in flight.
    Decoding,
    /// A member in flight that a grower has preempted, on its way to its
    /// next preemption point.
    Asked,
    /// A preempted member, its price given back, waiting to return.
    Parked,
}

/// One worker's line in the ledger.
struct Slot {
    /// What the worker's member was priced at, or what an idle worker
    /// keeps for a later one.
    price: u64,
    /// The growths its member has taken beyond its price.
    grown: u64,
    phase: Phase,
    /// Its member's place in archive order.
    order: u64,
    /// Whether its member was priced below the floor of item 8 (a).
    below: bool,
    /// Whether its member may be preempted.
    victim: bool,
    /// Raised when a grower preempts its member; read at each of the
    /// member's preemption points.
    stop: Arc<AtomicBool>,
    /// A grower wants what this IDLE worker keeps for a later member
    /// dropped (item 8 (g) step 2: "dropped first, on demand").
    drop_wanted: bool,
    /// This idle worker has dropped what it kept; nothing more to ask of
    /// it until its next member.
    bare: bool,
}

impl Slot {
    fn in_flight(&self) -> bool {
        matches!(self.phase, Phase::Decoding | Phase::Asked)
    }
}

/// What the ledger holds, read and written under its lock.
pub(crate) struct Account {
    slots: Vec<Slot>,
    /// The pool has dropped to the floor (item 8 (g) step 2): it admits
    /// nothing while a member priced below the floor is in flight or a
    /// parked member waits, and prices every member at the floor after.
    floor: bool,
}

impl Account {
    /// The working memory the pool has committed: every price and every
    /// growth taken, and what a parked member's worker still holds.
    pub(crate) fn committed(&self) -> u64 {
        self.slots.iter().fold(0u64, |sum, s| {
            sum.saturating_add(s.price).saturating_add(s.grown)
        })
    }

    /// The growths taken by members in flight, which the meter is charged
    /// for only when their members end.
    pub(crate) fn grown(&self) -> u64 {
        self.slots
            .iter()
            .fold(0u64, |sum, s| sum.saturating_add(s.grown))
    }

    /// Whether the pool has dropped to the floor.
    pub(crate) fn at_floor(&self) -> bool {
        self.floor
    }

    /// Whether the walk may admit a member now: always, until the drop to
    /// the floor; after it, once no member priced below the floor is in
    /// flight and no parked member waits to return (they are older than
    /// any member the walk has yet to admit).
    pub(crate) fn admits(&self) -> bool {
        !self.floor || (self.drained() && !self.slots.iter().any(|s| s.phase == Phase::Parked))
    }

    fn drained(&self) -> bool {
        !self.slots.iter().any(|s| s.in_flight() && s.below)
    }

    /// The walk dispatches the member at `order` to `worker` at `price`.
    pub(crate) fn dispatch(
        &mut self,
        worker: usize,
        price: u64,
        order: u64,
        below: bool,
        victim: bool,
    ) {
        let slot = &mut self.slots[worker];
        slot.price = price;
        slot.grown = 0;
        slot.phase = Phase::Decoding;
        slot.order = order;
        slot.below = below;
        slot.victim = victim;
        slot.drop_wanted = false;
        slot.bare = false;
        slot.stop.store(false, Ordering::Relaxed);
    }

    /// What `worker` holds or is priced at now.
    pub(crate) fn held_of(&self, worker: usize) -> u64 {
        self.slots[worker].price
    }

    /// The walk has taken `worker`'s answer, which said it keeps `held`
    /// for a later member.
    ///
    /// A worker whose member decoded under a ticket has told the ledger
    /// itself, under this lock, what it keeps ([`Ledger::ended`]), and may
    /// have told it again since, having dropped what it kept on a grower's
    /// ask ([`Ledger::dropped`]); a worker that wrote a piped member was
    /// idle throughout and told it the same way. Those figures are as new
    /// as the answer's or newer, so an IDLE slot is left as it stands.
    /// Writing the answer's figure over a drop counted a model nobody
    /// held, on a worker no grower would ask again (`bare`), and narrowed
    /// the pool for the rest of the operation (19 Nov 2026, DEC-3). Only a
    /// slot the worker never took up, dispatched and not decoded, is set
    /// from the answer here.
    pub(crate) fn answered(&mut self, worker: usize, held: u64) {
        let slot = &mut self.slots[worker];
        if slot.phase == Phase::Idle {
            return;
        }
        slot.price = held;
        slot.grown = 0;
        slot.phase = Phase::Idle;
    }

    /// The flag `worker`'s member reads at its preemption points.
    pub(crate) fn stop_of(&self, worker: usize) -> Arc<AtomicBool> {
        Arc::clone(&self.slots[worker].stop)
    }

    fn others_in_flight(&self, worker: usize) -> bool {
        self.slots
            .iter()
            .enumerate()
            .any(|(at, s)| at != worker && s.in_flight())
    }
}

/// One operation's account of item 8 (g).
pub(crate) struct Ledger {
    account: Mutex<Account>,
    turn: Condvar,
    /// The room every price and growth is measured against.
    room: u64,
    /// The operation's limit, which the live figure is measured against.
    limit: u64,
}

impl Ledger {
    /// A ledger for `workers` workers, every price measured against `room`
    /// and the live figure against `limit`.
    pub(crate) fn new(workers: usize, room: u64, limit: u64) -> Ledger {
        Ledger {
            account: Mutex::new(Account {
                slots: (0..workers)
                    .map(|_| Slot {
                        price: 0,
                        grown: 0,
                        phase: Phase::Idle,
                        order: 0,
                        below: false,
                        victim: false,
                        stop: Arc::new(AtomicBool::new(false)),
                        drop_wanted: false,
                        bare: false,
                    })
                    .collect(),
                floor: false,
            }),
            turn: Condvar::new(),
            room,
            limit,
        }
    }

    /// The account, under the ledger's lock.
    pub(crate) fn account(&self) -> MutexGuard<'_, Account> {
        self.account.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Wake whoever waits on the account (it changed).
    pub(crate) fn changed(&self) {
        self.turn.notify_all();
    }

    fn wait<'a>(&self, account: MutexGuard<'a, Account>) -> MutexGuard<'a, Account> {
        self.turn
            .wait_timeout(account, CANCEL_POLL)
            .unwrap_or_else(|e| e.into_inner())
            .0
    }

    /// Take a growth of `more` bytes for `worker`'s member (item 8 (g)
    /// step 2), from room that is free, preempting younger members where
    /// it is short. `Err(Cancelled)` when the operation is cancelled or
    /// the member is itself preempted while it waits; [`Ledger::asked`]
    /// tells the two apart.
    fn grow(&self, worker: usize, more: u64, cancel: Option<&AtomicBool>) -> Result<()> {
        let mut account = self.account();
        #[cfg(feature = "test-support")]
        let mut waited = false;
        let answer = loop {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed))
                || account.slots[worker].phase == Phase::Asked
            {
                break Err(Error::new(ErrorKind::Cancelled));
            }
            // Priced both ways, as the walk prices an admission: against
            // the room every price is measured in, and on top of what the
            // operation LIVE holds against the limit itself, the growths
            // granted and not yet charged added (a member's decoders are
            // charged to the meter when its decode ends).
            let live = crate::memory::op_current()
                .saturating_add(account.grown())
                .saturating_add(more);
            let fits = account.committed().saturating_add(more) <= self.room && live <= self.limit;
            if !fits {
                // What idle workers keep for a later member is dropped
                // first, on demand, and waited for.
                let mut asked = false;
                for (at, slot) in account.slots.iter_mut().enumerate() {
                    if at != worker && slot.phase == Phase::Idle && slot.price > 0 && !slot.bare {
                        slot.drop_wanted = true;
                        asked = true;
                    }
                }
                if asked {
                    #[cfg(feature = "test-support")]
                    crate::probe::note_drop_awaited(1);
                    account = self.wait(account);
                    #[cfg(feature = "test-support")]
                    crate::probe::note_drop_awaited(-1);
                    continue;
                }
            }
            // The width-one figure: with nothing else in flight, spec I
            // 4.2's check, already passed, is the whole of the answer.
            if fits || !account.others_in_flight(worker) {
                account.slots[worker].grown = account.slots[worker].grown.saturating_add(more);
                #[cfg(feature = "test-support")]
                crate::probe::note_growth(account.slots[worker].order);
                break Ok(());
            }
            if !account.floor {
                account.floor = true;
                #[cfg(feature = "test-support")]
                crate::probe::note_floor();
            }
            let mine = account.slots[worker].order;
            // One victim at a time: while one is on its way to its point,
            // wait for it; else the youngest younger member in flight.
            let asked = account
                .slots
                .iter()
                .any(|s| s.phase == Phase::Asked && s.order > mine);
            if !asked {
                let victim = account
                    .slots
                    .iter_mut()
                    .filter(|s| s.phase == Phase::Decoding && s.victim && s.order > mine)
                    .max_by_key(|s| s.order);
                if let Some(victim) = victim {
                    victim.phase = Phase::Asked;
                    victim.stop.store(true, Ordering::Release);
                    continue;
                }
                // Every younger member is preempted, and the room is
                // still short: wait for an older member to end. With none
                // older, wait for the younger ones that may not be
                // preempted (a member priced at the floor never grows and
                // ends without waiting on anything in the pool).
            }
            #[cfg(feature = "test-support")]
            if !waited {
                waited = true;
                crate::probe::note_grower_waiting(1);
            }
            account = self.wait(account);
        };
        #[cfg(feature = "test-support")]
        if waited {
            crate::probe::note_grower_waiting(-1);
        }
        answer
    }

    /// `worker` begins decoding the member `ticket` names: a member of a
    /// batch is in flight from here, under its batch's price. One already
    /// preempted stays so, and stops at its first point.
    pub(crate) fn begin(&self, ticket: &Ticket) {
        let mut account = self.account();
        let slot = &mut account.slots[ticket.worker];
        if slot.phase != Phase::Asked {
            slot.phase = Phase::Decoding;
            slot.stop.store(false, Ordering::Relaxed);
        }
        slot.order = ticket.order;
        slot.below = ticket.below;
        slot.victim = ticket.victim;
        slot.grown = 0;
    }

    /// `worker`'s member's decode has ended and the next member of its
    /// batch follows under the same price: its growths return.
    pub(crate) fn between(&self, worker: usize) {
        let mut account = self.account();
        let slot = &mut account.slots[worker];
        slot.grown = 0;
        if slot.phase == Phase::Asked {
            slot.phase = Phase::Decoding;
            slot.stop.store(false, Ordering::Relaxed);
        }
        drop(account);
        self.changed();
    }

    /// Whether `worker`'s member has been preempted.
    pub(crate) fn asked(&self, worker: usize) -> bool {
        self.account().slots[worker].phase == Phase::Asked
    }

    /// `worker`'s member stopped at a preemption point and let go of
    /// everything it held (item 8 (g) step 4): its price returns, and what
    /// the worker still holds (its read buffer, its scratch) is `held`.
    pub(crate) fn park(&self, worker: usize, held: u64) {
        let mut account = self.account();
        let slot = &mut account.slots[worker];
        slot.phase = Phase::Parked;
        slot.price = held;
        slot.grown = 0;
        slot.stop.store(false, Ordering::Relaxed);
        #[cfg(feature = "test-support")]
        crate::probe::note_preempted(slot.order);
        drop(account);
        self.changed();
    }

    /// Wait until `worker`'s parked member may return (item 8 (g) step 4):
    /// once the drop has drained, the earliest parked member in archive
    /// order, when the floor's `price` fits beside every other price, or
    /// when nothing else is in flight. It returns at that price, not to be
    /// preempted again. `Err(Cancelled)` if the operation is cancelled
    /// first.
    pub(crate) fn wait_to_return(
        &self,
        worker: usize,
        price: u64,
        cancel: Option<&AtomicBool>,
    ) -> Result<()> {
        let mut account = self.account();
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(Error::new(ErrorKind::Cancelled));
            }
            let mine = account.slots[worker].order;
            let first = !account
                .slots
                .iter()
                .any(|s| s.phase == Phase::Parked && s.order < mine);
            let live = crate::memory::op_current()
                .saturating_add(account.grown())
                .saturating_add(price);
            let fits = account.committed().saturating_add(price) <= self.room && live <= self.limit;
            if account.drained() && first && (fits || !account.others_in_flight(worker)) {
                let slot = &mut account.slots[worker];
                slot.phase = Phase::Decoding;
                slot.price = price;
                slot.grown = 0;
                slot.below = false;
                slot.victim = false;
                drop(account);
                self.changed();
                return Ok(());
            }
            account = self.wait(account);
        }
    }

    /// Whether a grower wants idle `worker` to drop what it keeps.
    pub(crate) fn drop_wanted(&self, worker: usize) -> bool {
        let account = self.account();
        let slot = &account.slots[worker];
        slot.phase == Phase::Idle && slot.drop_wanted
    }

    /// Idle `worker` dropped what it kept, and holds `held` now.
    pub(crate) fn dropped(&self, worker: usize, held: u64) {
        let mut account = self.account();
        let slot = &mut account.slots[worker];
        if slot.phase == Phase::Idle {
            slot.price = held;
            slot.drop_wanted = false;
            slot.bare = true;
        }
        drop(account);
        self.changed();
    }

    /// `worker`'s member's decode has ended, however it ended, keeping
    /// `held` for a later member: its price and growths return now, before
    /// the member waits on the walk.
    pub(crate) fn ended(&self, worker: usize, held: u64) {
        let mut account = self.account();
        let slot = &mut account.slots[worker];
        slot.price = held;
        slot.grown = 0;
        slot.phase = Phase::Idle;
        drop(account);
        self.changed();
    }
}

/// What the pool hands a member it dispatches under a ledger.
#[derive(Clone)]
pub(crate) struct Ticket {
    pub(crate) ledger: Arc<Ledger>,
    pub(crate) worker: usize,
    /// The arena bytes the member's price covers ([`arena_at`]); `None`
    /// for a member priced at the floor, which never needs to grow.
    pub(crate) arena: Option<u64>,
    /// The member's place in archive order.
    pub(crate) order: u64,
    /// Whether it was priced below the floor.
    pub(crate) below: bool,
    /// Whether it may be preempted.
    pub(crate) victim: bool,
    /// Whether more members of its batch follow it on its worker, under
    /// the batch's one price.
    pub(crate) more: bool,
}

/// A ticket in force on this thread.
struct Active {
    ticket: Ticket,
    cancel: Option<Arc<AtomicBool>>,
    /// The arena bytes the member may hold: its price's, raised by each
    /// growth it took.
    covered: u64,
    /// The largest arena the member's decode asked for.
    largest: u64,
}

thread_local! {
    static TICKET: RefCell<Option<Active>> = const { RefCell::new(None) };
}

/// Put `ticket` in force on this thread for one decode of its member,
/// until the value drops.
pub(crate) fn hold(ticket: Ticket, cancel: Option<Arc<AtomicBool>>) -> Held {
    let covered = ticket.arena.unwrap_or(u64::MAX);
    TICKET.with(|slot| {
        *slot.borrow_mut() = Some(Active {
            ticket,
            cancel,
            covered,
            largest: 0,
        });
    });
    Held(())
}

/// A ticket in force.
pub(crate) struct Held(());

impl Held {
    /// End the ticket. Answers whether the member's model asked for an
    /// arena larger than its price covered: it grew, or it was priced at
    /// the floor. Its worker then gives the arena back rather than keep
    /// it for a later member priced below it (an arena is never shrunk).
    pub(crate) fn finish(self) -> bool {
        let past = TICKET
            .try_with(|slot| {
                slot.borrow()
                    .as_ref()
                    .is_some_and(|a| a.largest > a.ticket.arena.unwrap_or(0))
            })
            .unwrap_or(false);
        drop(self);
        past
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let _ = TICKET.try_with(|slot| slot.borrow_mut().take());
    }
}

/// Called before a text model's arena is made `want` bytes, its arena
/// holding `held` now: where the member decodes under a ticket and `want`
/// passes what its price and its growths so far cover, the growth is asked
/// of the ledger first (item 8 (g) step 2). Spec I 4.2's check has passed
/// before this is asked. This is a preemption point too: a member
/// preempted while it waits stops here.
pub(crate) fn before_arena(want: u64, held: u64) -> Result<()> {
    TICKET
        .try_with(|slot| {
            let mut slot = slot.borrow_mut();
            let Some(active) = slot.as_mut() else {
                return Ok(());
            };
            active.largest = active.largest.max(want);
            if held >= want || want <= active.covered {
                return Ok(());
            }
            let more = want - active.covered;
            active
                .ticket
                .ledger
                .grow(active.ticket.worker, more, active.cancel.as_deref())?;
            active.covered = want;
            Ok(())
        })
        .unwrap_or(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_peek_reads_a_whole_start_header_at_the_first_byte_alone() {
        // START, order bits, memory byte 24: S of 25 MiB; four range bytes.
        assert_eq!(first_start(&[0xa5, 24, 1, 2, 3, 4]), Some(25 << 20));
        // With an escape byte, seven bytes are the whole header.
        assert_eq!(first_start(&[0xe5, 255, 7, 1, 2, 3, 4]), Some(256 << 20));
        assert_eq!(first_start(&[0xe5, 255, 7, 1, 2, 3]), None);
        // An LZ block, and a CONTINUE.
        assert_eq!(first_start(&[0x25, 24, 1, 2, 3, 4]), None);
        assert_eq!(first_start(&[0x85, 24, 1, 2, 3, 4]), None);
        assert_eq!(first_start(&[]), None);
    }

    /// Three members in flight under a room of 100: the oldest grows past
    /// what is free, so the youngest is preempted first, then the next.
    #[test]
    fn a_grower_preempts_the_youngest_first_one_at_a_time() {
        let ledger = Arc::new(Ledger::new(3, 100, u64::MAX));
        {
            let mut account = ledger.account();
            account.dispatch(0, 30, 0, true, true);
            account.dispatch(1, 30, 1, true, true);
            account.dispatch(2, 30, 2, true, true);
        }
        let grower = {
            let ledger = Arc::clone(&ledger);
            std::thread::spawn(move || ledger.grow(0, 60, None))
        };
        // The youngest is asked first, and only it.
        while !ledger.asked(2) {
            std::thread::yield_now();
        }
        assert!(!ledger.asked(1));
        ledger.park(2, 0);
        while !ledger.asked(1) {
            std::thread::yield_now();
        }
        ledger.park(1, 0);
        grower.join().expect("join").expect("grown");
        let account = ledger.account();
        assert!(account.at_floor());
        assert_eq!(account.committed(), 90);
        assert!(!account.admits());
    }

    /// A parked member returns once nothing priced below the floor is in
    /// flight, at the floor's price, the earliest first.
    #[test]
    fn a_parked_member_returns_after_the_drain_in_archive_order() {
        let ledger = Arc::new(Ledger::new(3, 1000, u64::MAX));
        {
            let mut account = ledger.account();
            account.dispatch(0, 30, 0, true, true);
            account.dispatch(1, 30, 1, true, true);
            account.dispatch(2, 30, 2, true, true);
            account.floor = true;
            account.slots[1].phase = Phase::Parked;
            account.slots[2].phase = Phase::Parked;
        }
        let later = {
            let ledger = Arc::clone(&ledger);
            std::thread::spawn(move || ledger.wait_to_return(2, 300, None).map(|()| 2))
        };
        let earlier = {
            let ledger = Arc::clone(&ledger);
            std::thread::spawn(move || ledger.wait_to_return(1, 300, None).map(|()| 1))
        };
        std::thread::sleep(Duration::from_millis(30));
        assert!(!earlier.is_finished() && !later.is_finished());
        // The member priced below the floor ends: the drop has drained.
        ledger.ended(0, 0);
        assert_eq!(earlier.join().expect("join").expect("returned"), 1);
        assert_eq!(later.join().expect("join").expect("returned"), 2);
        assert_eq!(ledger.account().committed(), 600);
    }

    /// DEC-3 (19 Nov 2026): a worker ends its member keeping 260, drops it
    /// on a grower's ask, and only then does the walk take the answer the
    /// worker sent when it ended (it said 260). The ledger keeps the drop.
    #[test]
    fn a_late_answer_does_not_undo_a_drop() {
        let ledger = Ledger::new(2, 400, u64::MAX);
        ledger.account().dispatch(0, 260, 0, true, true);
        ledger.ended(0, 260);
        assert_eq!(ledger.account().committed(), 260);
        ledger.account().slots[0].drop_wanted = true;
        assert!(ledger.drop_wanted(0));
        ledger.dropped(0, 1);
        ledger.account().answered(0, 260);
        let account = ledger.account();
        assert_eq!(account.committed(), 1);
        assert!(account.slots[0].bare);
        assert_eq!(account.slots[0].phase, Phase::Idle);
    }

    /// A slot dispatched and never taken up (the host would not start its
    /// worker) is set from the answer.
    #[test]
    fn an_answer_for_a_slot_never_taken_up_frees_its_price() {
        let ledger = Ledger::new(2, 400, u64::MAX);
        ledger.account().dispatch(1, 30, 0, true, true);
        ledger.account().answered(1, 0);
        let account = ledger.account();
        assert_eq!(account.committed(), 0);
        assert_eq!(account.slots[1].phase, Phase::Idle);
    }

    #[test]
    fn a_cancel_wakes_a_waiting_grower_and_a_parked_member() {
        let ledger = Arc::new(Ledger::new(2, 50, u64::MAX));
        {
            let mut account = ledger.account();
            account.dispatch(0, 30, 0, true, true);
            // A younger member that may not be preempted holds the room.
            account.dispatch(1, 10, 1, false, false);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let grower = {
            let (ledger, cancel) = (Arc::clone(&ledger), Arc::clone(&cancel));
            std::thread::spawn(move || ledger.grow(0, 40, Some(&cancel)))
        };
        std::thread::sleep(Duration::from_millis(30));
        cancel.store(true, Ordering::Relaxed);
        let error = grower.join().expect("join").expect_err("cancelled");
        assert!(matches!(error.kind(), ErrorKind::Cancelled));
        ledger.park(1, 0);
        let error = ledger
            .wait_to_return(1, 10, Some(&cancel))
            .expect_err("cancelled");
        assert!(matches!(error.kind(), ErrorKind::Cancelled));
    }
}

//! The writes behind a large member's decode (`read::concurrent::Behind`):
//! a test's floor in place of the engine's, and a count of the members
//! whose writes went to a thread of their own.

use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

thread_local! {
    /// The floor this thread's next extractions use in place of
    /// `read::concurrent::BEHIND_FLOOR`, read on the WALKING thread when the
    /// pool starts its workers, as the offload floor is read there.
    static BEHIND_FLOOR: Cell<Option<u64>> = const { Cell::new(None) };
}

/// Members whose writes went to a thread of their own, over the process.
static BEHIND_TAKEN: AtomicUsize = AtomicUsize::new(0);

/// Run this thread's next extractions with `bytes` as the floor of the
/// writes behind, or with the engine's own figure when `None`.
pub fn set_behind_floor(bytes: Option<u64>) {
    let _ = BEHIND_FLOOR.try_with(|c| c.set(bytes));
}

/// The floor this thread asked for, if it asked for one.
#[cfg(feature = "parallel")]
pub(crate) fn behind_floor() -> Option<u64> {
    BEHIND_FLOOR.try_with(Cell::get).unwrap_or(None)
}

/// Count one member whose writes went behind.
#[cfg(feature = "parallel")]
pub(crate) fn note_behind() {
    BEHIND_TAKEN.fetch_add(1, Ordering::Relaxed);
}

/// Members whose writes have gone behind so far, in this process.
pub fn behind_taken() -> usize {
    BEHIND_TAKEN.load(Ordering::Relaxed)
}

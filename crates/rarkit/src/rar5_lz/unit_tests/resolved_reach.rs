//! THE RESOLVED WALK'S REACH (`tape::RESOLVED_REACH`): a block the far
//! prefetch's gate admits, holding repeats its lane resolved, is applied
//! with its far list and the reach checked once a tape; it must leave the
//! shipped walk's bytes, drain pieces, repeat state and stop or error,
//! with enough history behind it and without.

use super::*;

/// A tape the far prefetch's gate admits and the repeat pass takes: one
/// fresh match in four reaches `FAR_GATE_DISTANCE` or further (at most
/// `max_far`), one operation in four is a repeat, and a repeat may read
/// the INCOMING registers only among the first operations. With `incoming`
/// the tape opens with a repeat of each incoming slot, which the pass keeps
/// as decoded and the walk replays from the live state.
#[cfg(feature = "parallel")]
fn far_repeat_tape(
    rng: &mut rarkit_testdata::Seeded,
    max_far: u64,
    incoming: bool,
) -> super::tape::BlockTape {
    shaped_tape(rng, max_far, incoming, 40)
}

/// [`far_repeat_tape`] with `repeats` in a hundred operations a repeat
/// (three in four of them a `REP`, the rest a `REP_LAST`) and the near
/// matches taking up what the repeats leave.
#[cfg(feature = "parallel")]
fn shaped_tape(
    rng: &mut rarkit_testdata::Seeded,
    max_far: u64,
    incoming: bool,
    repeats: u64,
) -> super::tape::BlockTape {
    use super::output::Window;
    use super::tape::{flush_run, tape_kind, BlockTape, TapeOp};
    let far_from = Window::FAR_GATE_DISTANCE as u64;
    let mut tape = BlockTape::default();
    if incoming {
        for k in [3u32, 1, 2, 0] {
            push_folded(&mut tape, TapeOp::new(tape_kind::REP, 4, k), false);
        }
    }
    let ops = 300 + rng.below(1700) as usize;
    for _ in 0..ops {
        let fold = rng.chance(500);
        let near_end = 100 - repeats;
        let rep_end = near_end + repeats * 3 / 4;
        match rng.below(100) {
            0..=14 => {
                let run = 1 + rng.below(8) as usize;
                for _ in 0..run {
                    tape.verbatim.push(rng.below(256) as u8);
                }
                flush_run(&mut tape.steps, run);
            }
            15..=39 => {
                let distance = far_from + rng.below(max_far - far_from + 1);
                let length = 2 + rng.below(11) as usize;
                let op = TapeOp::new(tape_kind::MATCH, length, distance as u32);
                push_folded(&mut tape, op, fold);
            }
            at if at < near_end => {
                let distance = 16 + rng.below(4096);
                let length = 2 + rng.below(11) as usize;
                let op = TapeOp::new(tape_kind::MATCH, length, distance as u32);
                push_folded(&mut tape, op, fold);
            }
            at if at < rep_end => {
                let length = 2 + rng.below(11) as usize;
                let op = TapeOp::new(tape_kind::REP, length, rng.below(4) as u32);
                push_folded(&mut tape, op, fold);
            }
            _ => push_folded(&mut tape, TapeOp::new(tape_kind::REP_LAST, 0, 0), fold),
        }
    }
    tape.verbatim
        .resize(tape.verbatim.len() + super::output::STRIDE_MAX, 0);
    tape
}

/// One tape applied after `history` bytes in a window of `declared` bytes:
/// through the shipped walk (`resolved` false), or as the lanes hand it
/// over (`resolved` true): its far list written, its repeats resolved, and
/// the resolved walk. Answers the outcome and, for the resolved arm,
/// whether the window admitted the tape's bound.
#[cfg(feature = "parallel")]
fn run_far_repeat(
    tape: &super::tape::BlockTape,
    history: &[u8],
    declared: u64,
    state: super::MatchState,
    resolved: bool,
) -> (SymbolOutcome, bool) {
    use super::filters::Filters;
    use super::output::{NoFilters, Window};
    use super::tape;
    use crate::carry::c_lz::codec::rar50::TapeApplied;

    let mut window = Window::new(declared, u64::MAX).unwrap();
    window.reset();
    assert!(!window.far_off(), "a stream the far prefetch hints");
    let mut sink = Pieces::default();
    window.literals_chunked(history, &mut sink, &mut NoFilters);
    let mut state = state;
    let mut filters = Filters::default();
    let unpacked = window.produced() + (1 << 40);
    let mut trusted = false;
    let result = if resolved {
        let mut tape = tape::BlockTape {
            steps: tape.steps.clone(),
            verbatim: tape.verbatim.clone(),
            ..Default::default()
        };
        tape::build_far_list(&mut tape);
        assert!(
            tape::far_gate_admits(&tape.steps),
            "the case is a far-prefetched block"
        );
        assert!(tape::listed(&tape).is_some(), "with its far list whole");
        assert!(
            tape::resolve_repeats(&mut tape),
            "and the repeat pass takes it"
        );
        assert!(
            tape::listed(&tape).is_some(),
            "keeping the list the lane wrote"
        );
        let end = tape.resolved.take().expect("resolved");
        trusted = window.admits_reach(end.reach_for_test());
        tape::apply_resolved(
            &tape,
            end,
            &mut state,
            &mut window,
            &mut filters,
            unpacked,
            &mut sink,
        )
    } else {
        tape::apply(
            tape,
            &mut state,
            &mut window,
            &mut filters,
            unpacked,
            &mut sink,
        )
    };
    let result = result
        .map(|a| matches!(a, TapeApplied::BlockDone))
        .map_err(|e| format!("{:?}", e.kind()));
    if result.is_ok() {
        let _ = window.drain(&mut sink, &mut filters, true);
    }
    (
        SymbolOutcome {
            result,
            produced: window.produced(),
            state,
            pieces: sink,
        },
        trusted,
    )
}

/// THE DIFFERENTIAL THE LEVER OWES: a far-prefetched block containing
/// repeats, with ENOUGH history (every fresh match in range, so the bound
/// holds and the walk copies with no range test), with history SHORT of the
/// block's bound by a byte or by much (the bound fails once and every copy
/// keeps its tests, the first one too far raising where the shipped walk
/// raises), and with a declared dictionary short of the bound. Incoming
/// registers, set and unset, ride through the checked path in every arm.
/// Non-vacuous: both the trusted and the checked walk run hundreds of
/// times, and the short arms fail.
#[cfg(feature = "parallel")]
#[test]
fn a_far_prefetched_block_of_repeats_applies_as_the_shipped_walk_with_and_without_history() {
    let mut rng = rarkit_testdata::Seeded::new(0x0f4e_5eed_7e9e_a75e);
    if !super::tape::resolved_reach() {
        // Where the lever does not ship, a far-prefetched tape is refused
        // by the repeat pass and keeps the listed walk, exactly as on main.
        let mut tape = far_repeat_tape(&mut rng, 1 << 20, false);
        super::tape::build_far_list(&mut tape);
        assert!(super::tape::far_gate_admits(&tape.steps));
        assert!(!super::tape::resolve_repeats(&mut tape));
        return;
    }
    let mut trusted_runs = 0usize;
    let mut checked_runs = 0usize;
    let mut failed_runs = 0usize;
    for seed in 0..240u32 {
        // Every fourth case: a dictionary of 2.5 MiB under bounds of up to
        // 3 MiB, behind 3.2 MiB of history; otherwise 4 MiB and bounds up
        // to 1 MiB.
        let short_dictionary = seed % 4 == 3;
        let (declared, max_far) = if short_dictionary {
            ((5 << 20) / 2, 3 << 20)
        } else {
            (4 << 20, 1 << 20)
        };
        let incoming = rng.chance(500);
        let tape = far_repeat_tape(&mut rng, max_far, incoming);
        let bound = tape
            .steps
            .iter()
            .filter(|op| op.kind() == super::tape::tape_kind::MATCH)
            .map(|op| op.distance as usize)
            .max()
            .expect("fresh matches");
        let history_len = if short_dictionary {
            (32 << 20) / 10
        } else {
            match seed % 4 {
                0 => bound,
                1 => bound + 1 + rng.below(1 << 20) as usize,
                _ => bound - 1 - rng.below(64 << 10) as usize,
            }
        };
        let history: Vec<u8> = (0..history_len).map(|i| (i * 7 + i / 251) as u8).collect();
        let mut state = super::MatchState::default();
        for slot in state.repeats.iter_mut() {
            *slot = if rng.chance(100) {
                0
            } else {
                1 + rng.below(history_len.min(declared as usize) as u64) as usize
            };
        }
        state.last_length = 2 + rng.below(30) as usize;
        let (control, _) = run_far_repeat(&tape, &history, declared, state, false);
        let (got, trusted) = run_far_repeat(&tape, &history, declared, state, true);
        assert_eq!(
            got, control,
            "seed {seed}: history {history_len}, bound {bound}, declared {declared}"
        );
        if trusted {
            trusted_runs += 1;
            assert!(
                !short_dictionary && history_len >= bound,
                "seed {seed}: trusted only where the bound holds"
            );
        } else {
            checked_runs += 1;
        }
        failed_runs += usize::from(got.result.is_err());
    }
    assert!(trusted_runs >= 80, "trusted walks: {trusted_runs}");
    assert!(checked_runs >= 80, "checked walks: {checked_runs}");
    assert!(failed_runs >= 40, "failing walks: {failed_runs}");
}

/// THE SPARSE EXTENSION (`tape::RESOLVE_SPARSE`): a block of mostly fresh
/// matches, with fewer repeats in its sample than the density gate asks
/// for, is resolved on its lane where the extension is on and refused
/// where it is off; resolved, it must leave the shipped walk's bytes,
/// drain pieces, repeat state and stop or error, with history enough for
/// its bound and short of it. Non-vacuous: every case is below the
/// density gate, most resolve, and both the trusted and the checked walk
/// run.
#[cfg(feature = "parallel")]
#[test]
fn a_block_of_mostly_fresh_matches_applies_as_the_shipped_walk_when_resolved() {
    use super::tape::tape_kind;
    let mut rng = rarkit_testdata::Seeded::new(0x5ba7_5e00_f7e5_4a11);
    let sparse_on = super::tape::resolved_reach() && super::tape::resolve_sparse();
    let mut resolved = 0usize;
    let mut trusted_runs = 0usize;
    let mut checked_runs = 0usize;
    let mut cases = 0usize;
    for seed in 0..200u32 {
        let declared = 4u64 << 20;
        let incoming = rng.chance(250);
        let tape = shaped_tape(&mut rng, 1 << 20, incoming, 2);
        let sample = &tape.steps[..tape.steps.len().min(256)];
        let repeats = sample
            .iter()
            .filter(|op| matches!(op.kind(), tape_kind::REP | tape_kind::REP_LAST))
            .count();
        if repeats * 32 >= sample.len() {
            // Dense enough for the gate as it was: not this test's case.
            continue;
        }
        cases += 1;
        let mut probe = super::tape::BlockTape {
            steps: tape.steps.clone(),
            verbatim: tape.verbatim.clone(),
            ..Default::default()
        };
        super::tape::build_far_list(&mut probe);
        let takes = super::tape::resolve_repeats(&mut probe);
        if !sparse_on {
            assert!(!takes, "seed {seed}: the density gate refuses it");
            continue;
        }
        if !takes {
            // A repeat past the opening ops reads an incoming slot: put
            // back as decoded, which the shipped walk then takes.
            assert!(probe.resolved.is_none());
            continue;
        }
        resolved += 1;
        let bound = tape
            .steps
            .iter()
            .filter(|op| op.kind() == tape_kind::MATCH)
            .map(|op| op.distance as usize)
            .max()
            .expect("fresh matches");
        let history_len = match seed % 3 {
            0 => bound,
            1 => bound + 1 + rng.below(1 << 20) as usize,
            _ => bound - 1 - rng.below(64 << 10) as usize,
        };
        let history: Vec<u8> = (0..history_len).map(|i| (i * 13 + i / 241) as u8).collect();
        let mut state = super::MatchState::default();
        for slot in state.repeats.iter_mut() {
            *slot = 1 + rng.below(history_len as u64) as usize;
        }
        state.last_length = 2 + rng.below(30) as usize;
        let (control, _) = run_far_repeat(&tape, &history, declared, state, false);
        let (got, trusted) = run_far_repeat(&tape, &history, declared, state, true);
        assert_eq!(
            got, control,
            "seed {seed}: history {history_len}, bound {bound}"
        );
        if trusted {
            trusted_runs += 1;
            assert!(
                history_len >= bound,
                "seed {seed}: trusted only where the bound holds"
            );
        } else {
            checked_runs += 1;
        }
    }
    assert!(cases >= 100, "cases below the density gate: {cases}");
    if sparse_on {
        assert!(resolved * 2 >= cases, "resolved {resolved} of {cases}");
        assert!(trusted_runs >= 40, "trusted walks: {trusted_runs}");
        assert!(checked_runs >= 20, "checked walks: {checked_runs}");
    }
}

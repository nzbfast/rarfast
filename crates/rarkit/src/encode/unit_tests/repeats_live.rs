//! The repeated distance model's masks: `Repeats::live_at` and
//! `Repeats::holds` answer what the slot loops they stand for answered.

use super::*;

/// The slots the lazy parse's scoring took a repeated match at, by the
/// loop it ran before the mask: each slot in order, skipped where it is
/// empty or repeats an earlier slot's distance, then where either of its
/// first two bytes differs.
fn live_by_loop(repeats: &Repeats, span: &[u8], at: usize) -> u32 {
    let mut live = 0;
    for k in 0..lz::REPEATS {
        let held = repeats.distance[k];
        if held == 0 || repeats.distance[..k].contains(&held) {
            continue;
        }
        let source = at - held as usize;
        if span[source] != span[at] || span[source + 1] != span[at + 1] {
            continue;
        }
        live |= 1 << k;
    }
    live
}

/// A span of few distinct bytes, so two byte agreements are common, with
/// a run of one byte (every distance agrees) and a stretch of scrambled
/// bytes (almost none does).
fn agreeing_span(seed: u64) -> Vec<u8> {
    let mut rng = rarkit_testdata::Seeded::new(seed);
    let mut span: Vec<u8> = (0..3000).map(|_| b"abc"[rng.index(3)]).collect();
    span.extend_from_slice(&[b'z'; 300]);
    span.extend_from_slice(&rarkit_testdata::scramble(seed ^ 0x5eed, 700));
    span
}

/// Repeated distance models of every shape at `at`: filled slots a prefix
/// (as the parse keeps them) and not, slots repeating an earlier one, the
/// nearest distance and the farthest one `at` allows.
fn models(rng: &mut rarkit_testdata::Seeded, at: usize) -> Vec<Repeats> {
    let mut out = Vec::new();
    let pick = |rng: &mut rarkit_testdata::Seeded| -> u32 {
        match rng.index(5) {
            0 => 0,
            1 => 1,
            2 => at as u32,
            _ => 1 + rng.index(at.min(40)) as u32,
        }
    };
    for _ in 0..24 {
        let mut distance = [0u32; lz::REPEATS];
        for slot in &mut distance {
            *slot = pick(rng);
        }
        if rng.chance(300) {
            distance[3] = distance[rng.index(3)];
        }
        if rng.chance(300) {
            let filled = rng.index(lz::REPEATS + 1);
            for slot in &mut distance[filled..] {
                *slot = 0;
            }
        }
        out.push(Repeats {
            distance,
            last_length: 0,
        });
    }
    out
}

#[test]
fn the_live_mask_is_the_slot_loop_at_every_position() {
    let mut compared = 0usize;
    let mut set = [0usize; lz::REPEATS];
    for seed in 0..3u64 {
        let span = agreeing_span(seed);
        let mut rng = rarkit_testdata::Seeded::new(seed ^ 0x11fe);
        // Every position with a byte after it, the span's last two
        // included; a distance is at most `at`.
        for at in 1..span.len() - 1 {
            for repeats in models(&mut rng, at) {
                let want = live_by_loop(&repeats, &span, at);
                assert_eq!(
                    repeats.live_at(&span, at),
                    want,
                    "seed {seed} at {at} distances {:?}",
                    repeats.distance
                );
                for (k, count) in set.iter_mut().enumerate() {
                    *count += (want >> k & 1) as usize;
                }
                compared += 1;
            }
        }
    }
    assert!(compared > 100_000, "{compared}");
    // Every slot is live somewhere, so no bit is left untested.
    assert!(set.iter().all(|&n| n > 1000), "{set:?}");
}

#[test]
fn holds_is_slot_of_found() {
    let mut rng = rarkit_testdata::Seeded::new(0x401d5);
    for _ in 0..20_000 {
        let mut distance = [0u32; lz::REPEATS];
        for slot in &mut distance {
            *slot = rng.index(6) as u32;
        }
        let repeats = Repeats {
            distance,
            last_length: 0,
        };
        for asked in 0..7u32 {
            assert_eq!(
                repeats.holds(asked),
                repeats.slot_of(asked).is_some(),
                "{distance:?} asked {asked}"
            );
        }
    }
}

/// A distance past the position stops the scoring as the loop did: the
/// loop subtracted it from `at` and read there, and so does the mask.
#[test]
#[should_panic]
fn a_distance_past_the_position_stops_as_before() {
    let span = vec![b'a'; 64];
    let repeats = Repeats {
        distance: [40, 0, 0, 0],
        last_length: 0,
    };
    let _ = repeats.live_at(&span, 10);
}

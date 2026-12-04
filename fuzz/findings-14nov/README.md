# Fuzz sweep, 14 Nov 2026

Every target of both fuzz trees, run for at least an hour with debug
assertions (cargo-fuzz's default build: release, debug assertions and
overflow checks on, AddressSanitizer), with rarkit's default features and
again with them off. Run by the campaign driver on a 32 core aarch64
macOS box, untimed, one process a target, `-timeout=60
-rss_limit_mb=2048 -max_len=65536`, every encoder pool capped at two
threads by `RAYON_NUM_THREADS`.

## What was added before the runs

- Seeds of archives rarkit's own writer made (`w-*` in six seed
  directories; `crates/rarkit/tests/fuzz_written_seeds.rs` writes them):
  RAR 5 and RAR 2.9, 3.0 and 4.0 at every level, solid, split, encrypted,
  header encrypted, with recovery records, a comment and the lock, each
  also damaged.
- `crates/rarkit/fuzz:f_extract_raw`: `f_extract_any`'s properties over a
  RAW archive, so the written seeds are extracted at all.
- The no-default-features build: `bench-internals` and `test-support`
  compile without `parallel` now. Nine targets need `parallel` itself and
  are not run there: `f_extract_parallel`, `f_extract_batches`
  (`extract_parallel`), `rar5_window_edge`, `rar5_member`,
  `rar5_filter_offload` (scheduled decode probes), the three
  `rar5_oracle_*` (through `oracle_support.rs`), and `read_seam` (the seam
  is a `parallel` module; it stops on its first input there by design).

## What was found, and where it went

| target | what | outcome | test |
|---|---|---|---|
| `rar5_oracle_reframe` | `extract_parallel` refused a chain head's replay for its whole dictionary, `LimitExceeded(Window)`, where `extract` admits the head at its reach | FIXED, `read/extract/reading.rs` | `replayed_head_window_need` |
| `f_extract_raw`, `f_extract_any` | decode-ahead closed a member whose data runs past its volume's end, which the sequential walk ends on unclosed (SPEC-API 4.4) | FIXED, `Driver::note_past_source` | `ahead_damaged_header_one_close` |
| `rar5_oracle_stream` | a compressed RAR 5 member of zero bytes with its solid bit clear carried the chain on, where SPEC-F 3.6.2 D1 and the reference start afresh | FIXED, `read/extract.rs` `continues_chain`; the unit test that pinned the old rule restated | `rar5_empty_member_bit_clear` |
| `ppm_block` | the target asserted the pre 8 Oct rule (no copy past the cap); spec I 3.3 writes a copy whole | target bound corrected | `ppm_copy_past_the_cap` |
| `f_extract_any` | a `LimitExceeded`'s `needed` differs between entry points (the meter holds the look-ahead) | target compares resource and limit, as `f_extract_parallel` does; the figure's definition is an open question | |
| `rar5_oracle_stream` | the old engine writes over the bytes before an empty filter span | old engine's class `ORACLE_EMPTY_SPAN` | `oracle_classes_14nov` |
| `rar5_oracle_reframe` | the old engine refuses a solid pair as "exceeds dictionary" | far distance class widened | `oracle_classes_14nov` |
| both oracle targets | two old-engine readings rarkit and unrar 7.23 share, not yet classed | pinned, OPEN | `oracle_classes_14nov` |
| `f_extract_raw` | decode-ahead closes a damaged RAR 4 family directory failed that the sequential walk passes | OPEN, cause not found | `ahead_damaged_header_one_close` (ignored) |
| `f_extract_raw` | decode-ahead ends on `Truncated` where the sequential walk ends on `LimitExceeded(TextModel)` (a damaged RAR 2.9 PPM member, `ahead-text-model-or-truncated.extract-raw-input`) | OPEN | |
| `write_members` | slow units, at most 24 s single threaded under ASan, under the 60 s timeout | not a hang | |

## The oracle targets' hour

Both stop within seconds on the open old-engine shapes, so they had their
hour in libFuzzer fork mode with `-ignore_crashes=1`:
`rar5_oracle_stream` 132,625 executions and 207 stops,
`rar5_oracle_reframe` 921,784 executions and 166 stops. Every stop was
replayed with `RAR5O_DUMP` and the archive extracted with reference unrar
7.23: in 168 and 138 of them rarkit's member is unrar's (the old engine's
side). 23 reframe stops are SPEC-H2 3.1's chosen difference (a kept
filter span the stream does not complete is `FilterRange` in rarkit; the
reference passes the member). One stream stop was the empty member bug
above.

`unexplained/` holds the rest: 38 `rar5_oracle_stream` inputs and 6
`rar5_oracle_reframe` inputs where rarkit's reader and unrar 7.23 write
different bytes for members that carry no checksum (so both say OK),
some from the first byte of the archive's first member with no filter
record in the stream. They are open: whether each is a
chosen difference of SPEC-H2 (block tails, cut symbols, tables) or a
rarkit defect is not settled here. Replay one with
`RAR5O_DUMP=a.rar fuzz/target/<triple>/release/<target> <input>`.

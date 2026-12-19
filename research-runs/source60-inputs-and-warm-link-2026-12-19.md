# Warm source32 and source60 inputs linked into generated cold CPIM

Date: 2026-12-19 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Only Android `libCoreADI.so`, Bionic and development ptrace tooling was used.
No Windows artifact was used or modified. Production Rust contains arithmetic,
structural constants and static read-only lookup arrays; it does not read an
Apple image, capture, native heap/frame/RW or subprocess.

## Warm 32-byte input to cold source32a

Write provenance in the unified stream shows that the independent source
buffer consumed by cold `source32a` is written by the already measured warm
`source32` final stage at `0xB309B`. A fresh same-process corpus was captured
with the correct repeated-PC occurrences: stage1 final `0xAACE8` occurrence 32,
two-pass final `0xB2E59` occurrence 2 and final `0xB309F` occurrence 32.

`adi_freeze` gained `--trace-stop-pc-occurrence=N` for these repeated final
PCs, and `transpile_warm_source32.py` now accepts the shorter variable-length
trace. `warm_source32::generate_warm_source32` links initial -> two-pass ->
final, replacing each stage's captured source workspace with the preceding Rust
output. The existing full-state gate passes on **2/2 lineages** with the initial
source workspace zeroed.

## Four source60-input producer circuits

The 60-byte input consumed by `transform_source60` is not a captured constant.
It is assembled by four small exact-store circuits:

| Stage | Circuit | Stores |
|---|---:|---:|
| A | `15×41+1` | offsets `0..16` |
| B | `3×36+1` | offsets `16..20` |
| C | `19×36+1` | offsets `20..40` |
| D | `19×36+1` | offsets `40..60` |

Each semantic state is GP + a `0x4500` frame + relocated RW + the 60-byte output
workspace. A uses three static lookup pages; B/C/D use four. A also passes all
**16 per-round checkpoints on both lineages**.

Dump-PC occurrence counting is global over the trace. The corrected capture
therefore uses A final occurrence 16, B initial/final occurrences 1/4, C
initial/final occurrences 5/24 and D initial/final occurrences 25/44. Earlier
corpora that treated B/C/D initials as occurrences 1/2/3 were rejected; the
generated arithmetic itself did not change.

A reads initial output offsets `1..15` before writing them. Those seed bytes
are written by a preceding scattered-store producer in the same buffer and
remain an explicit semantic boundary. B/C/D read no initial output and are
linked solely by Rust output handoff. This milestone therefore does not claim a
zero-workspace source60 input.

## Complete CPIM integration

`cold_heap_chain` now accepts optional private roots for the warm and
source60-input corpora. When present it:

1. zeroes the warm initial source workspace and generates the 32-byte field;
2. executes the four source60-input circuits with linked output handoff;
3. compares both generated values with the captured cold-stage boundaries;
4. substitutes them into source32a/source60 and runs the full cold chain.

Result on **2/2 same-process lineages**: `generated independent inputs=4`,
complete generated CPIM **276/276 bytes**, with captured CPIM used only as an
expected oracle.

## Remaining boundaries

The A seed's preceding producer, earlier GP/frame/RW genesis for the warm and
source60-input stages, the D4 31-byte allocator-state input, upstream
provenance of the eight digest channel words and auxiliary 3/23-byte fields
remain open. Complete End/WarmState provenance, native CLI removal and
clean/live Apple `ec=0` acceptance are not claimed.

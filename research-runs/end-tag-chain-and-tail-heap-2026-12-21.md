# End tag chain library, exact tail heap reads, tag-round XMM narrowing

Date: 2026-12-21 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Only Android captures and pure Rust mutation tests were used. No Windows
artifact was used or modified.

## Tag chain library

`end_tag_chain::transform_tag_chain` extracts the measured same-process
handoff sequence (tag_round -> middle0 -> middle1 -> middle2 -> middle3
-> tagfinal) from the flat corpus gate into a production entry point:
the round state is advanced in place, registers/XMM/frame/heap/RW flow
between stages, and the 16-byte tag buffer is carried into the final
serializer's source/tail fields. The new corpus gate reproduces both
1024-byte round buffers, the final 16-byte tag and the final state tail
on **2/2 flat states**.

## Tail heap: trace RBW is incomplete, core logging is exact

Trace-based read-before-write for the tail heap (union over six
captures, 1968 bytes) failed the corpus gate: the native trace covers
only the first iterations (7002 records), while the generated core
loops its 3370-instruction block 34 times, so heap read offsets in
later iterations are absent from the trace. The exact heap read set was
therefore measured by temporarily instrumenting the generated core's
heap reader (development-only patch, reverted afterwards), yielding a
6792-byte union over both lineages in 225 ranges.
`canonicalize_tail_memory` now preserves exactly those ranges; the gate
passes on **2/2 lineages**. Lesson: for looping cores whose traces are
prefix-truncated, RBW must be validated against core execution, not
only the trace prefix.

## Tag-round XMM narrowing

Per-register XMM zero mutations (with canonical GP/memory applied) show
the union of output-required XMM registers is {9, 10, 11, 14, 15}
(XMM11 panics when zeroed on both lineages). `canonicalize_tag_round_memory`
now zeroes the other XMM registers; the gate still matches on **2/2**.

## Remaining boundaries

Tail heap genesis (the 6792 preserved bytes are dynamic state), pretail
source genesis, End initial state, allocator layout derivation, D4
31-byte input provenance (a stack-buffer copy chain), digest-word
provenance, auxiliary fields, complete End assembly and live Apple
acceptance remain open.

# Warm 384-byte source producer closed as a Rust circuit

Date: 2026-12-04 · Branch: `rnd/phase1-standalone-anisette` · Track: B

Only the Android x86_64 `libCoreADI.so` / `libstoreservicescore.so`, Bionic and
`adi_native_offline` development oracle was used. No Windows artifact was used
or modified. Unicorn and ptrace remain development-only.

## Measured decomposition

The producer is not a monolithic End lift. Its repeated stream has **9,511
instructions per round**. Two independent native lineages execute identical PCs
for all 23 complete rounds and the final partial round: **219,336 compared PCs**
from entry through the final boundary, with no divergent record.

The exact execution boundary is:

```text
entry 0xF9FAB
23 × 9,511 instructions
+ 582 final-prefix instructions
= 219,335 executed instructions
stop after 0xFA817, before 0xFA81B (record 219,335)
```

Starting at the earlier candidate `0xFA1B1` would have crossed producer rounds
and executed part of an extra iteration. It was rejected as a generation
boundary. The final partial round is checked against the same measured prefix;
no additional store or next-round instruction is executed.

All 16 producer stores execute in every round and the full circuit overwrites
**384/384 source bytes**. Six events absent from the earlier change-based watch
log were stores of unchanged values, not skipped stores or alternate control
flow. The source has **no reads**, so its initial contents are not an input.

## Explicit semantic input

Read-before-write and effective-address census over every executed record
reduces the native memory dependency to:

- the 16-entry GP register file;
- a **3,072-byte frame** (`0xC00`, with 739 initial-read bytes);
- **10 per-case 64-bit CoreADI RW words** (80 bytes), kept as semantic state and
  not converted into static ELF contents;
- **368 bytes of PTM**, exactly `PTM[0x28..0x198]` = 23 fragments of 16 bytes;
- actual-read, non-executable lookup data on **13 static pages**.

There are no source reads, other heap accesses, RW/PTM writes, calls, SIMD
registers or native subprocess dependencies in the circuit. The only new flag
form was `neg` feeding `cmovae`; the shared emitter now records exact `NEG`
CF/ZF semantics and the flag audit accepts that measured producer.

`tools/transpile_warm_source.py` rejects changed PC periods, unclassified reads
or writes, source reads, incomplete RW/PTM/source coverage, and any replay or
native-final mismatch. Generated Rust contains arithmetic and static read-only
lookup data, not Apple executable bytes, an image, a capture path or expected
output.

## Same-process checkpoint gate

For each lineage, canonical Unicorn replay first proves every native PC through
the final boundary and then exports **25 same-process checkpoints**: initial
state plus one after each of the 24 measured round transitions. Replay final
GP/frame/source must equal the native post-final-store dump before a bundle is
written. Private bundles are `0600` in a `0700` directory.

The Rust gate passes on **2/2 lineages, 25/25 checkpoints each**, comparing the
complete GP file, 3,072-byte frame and 384-byte source at every transition. A
second independent run starts with an all-zero source workspace and reaches the
same complete final state and returned 384 bytes on both lineages. This rules
out captured-source substitution and confirms that no initial source byte is
consumed.

The resulting source also matches the independent same-run `source384.bin`
captured at the later direct-copy entry.

## Boundary that remains open

This closes the **original 384-byte source producer over an explicit pre-loop
state**, not complete WarmState genesis.

The generated source is not yet the warm OTP `direct_copy` field. A same-epoch,
same-lineage comparison shows that the warm-entry field differs from this
source and from the direct-copy destination's initial contents. Therefore a
post-copy transformation remains between this circuit and
`WarmState.direct_copy`; substituting the generated source directly would be
incorrect.

Still open:

1. the post-copy transformation and same-lineage End → own WarmState → OTP gate;
2. generation of this circuit's initial GP/frame state from earlier End stages;
3. source32 and any actually required auxiliary-field provenance;
4. complete cold Start/End and clean-environment/live Apple acceptance.

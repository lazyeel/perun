# Canonical genesis of the source60-prevbuf external qword

Date: 2026-12-20 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Only the existing Android corpus and pure Rust tests were used. No Windows
artifact was used or modified. Production executes Rust arithmetic only; it
does not call malloc, read a capture or load a native library.

## Provenance of the external word

The prevbuf circuit reads one external qword at canonical address
`0x7ffff7877d40`. In the unified stream its last writer is record 239122:
`mov [r14], rdx`, preceded by `lea rdx, [rax + r8]`. `r8` is the `movabs`
immediate `0x652e6f47650b2aa0`. `rax` is the return value of the preceding
`malloc(0xB0)` call through the `[rbp-0x168]` entry slot, and on both lineages
it equals `OUTPUT_ADDRESS - 0x1C`. Hence, wrapping modulo 2^64:

```text
qword = (0x7ffff780f25c - 0x1c) + 0x652e6f47650b2aa0
```

`source60_prevbuf::apply_canonical_input` installs exactly this address and
word for the canonical no-ASLR Android layout. It is a layout genesis step,
not a native call.

## Differential result

The prevbuf gate now applies the canonical input (and zeroes the output
workspace) before transforming, and still passes complete
GP/frame/input/output checkpoints on **2/2 lineages**. The cold-chain gate
applies the same canonicalization before `generate_source60_input_from_prevbuf`
and still reports `generated independent inputs=8` with **276/276 CPIM bytes
on 2/2 lineages**.

## Remaining boundaries

The canonical allocator addresses themselves (output buffer and qword field)
remain layout constants; deriving the allocator layout from SPIM/entropy/
identity is still open. Earlier GP/frame genesis for the prevbuf, seed, warm
and source60-input stages, the D4 31-byte allocator-state input, upstream
provenance of the eight digest channel words and auxiliary 3/23-byte fields
remain open. Complete End/WarmState provenance, native CLI removal and
clean/live Apple `ec=0` acceptance are not claimed.

# Pre-planter entry GP ABI canonicalized to RBP only

Date: 2026-12-15 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Only pure Rust mutation tests over the existing private Android corpus were
used. No Windows artifact was used or modified. Production reads no native
register file or high-heap snapshot and executes no subprocess.

## Mutation result

Starting from the already validated zero-frame/zero-RW chain, each of the 16
entry GP values was independently replaced by zero. The test catches addressing
panics and compares all 160 body-A bytes against the same-process native CPIM.

On **both lineages**:

- zeroing any of RAX, RBX, RCX, RDX, RSI, RDI, RSP and R8–R15 preserves body-A;
- only zeroing RBP prevents the measured chain from completing.

Thus static read-before-write was deliberately not mistaken for output
necessity. Dynamic high-heap words used to produce RBX/R12 and the other CFF
entry values are not required semantic inputs for the measured result.

## Production ABI and differential gate

`preplanter::canonicalize_entry_registers` preserves only RBP and zeros every
other GP. `apply_canonical_genesis` applies the existing 52-byte frame and
28-relocation RW initialization and then this canonical ABI. The original
`apply_genesis` remains available for exact native checkpoint comparisons.

The private integration gate proves on **2/2 same-process lineages** that the
canonical state contains only RBP and still preserves final heap, depot and
**160/160 body-A bytes**. It does not claim equality of the final native GP
file. An opt-in `PERUN_PREPLANTER_GP_CENSUS=1` rerun reproduces the individual
16-register mutation table; the default gate itself checks the combined
RBP-only state, so the result does not depend on an optional diagnostic.

## Remaining boundaries

This closes entry-GP/high-heap provenance for measured body-A, not all of cold
Start. Earlier cold-field inputs (including the D4 31-byte input), upstream
provenance of the eight digest channel words, auxiliary 3/23-byte fields,
complete End and clean/live Apple acceptance remain open. No fully synthetic
`ec=0` is claimed by this milestone.

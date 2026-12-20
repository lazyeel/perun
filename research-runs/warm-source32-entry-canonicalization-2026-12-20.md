# Warm source32 entry GP/memory canonicalization

Date: 2026-12-20 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Only Android captures (the v3 cold source32 traces, identified by matching
the private corpus entry registers) and pure Rust mutation tests were used.
No Windows artifact was used or modified.

## GP census

Independent zero mutations (`PERUN_WARM_SOURCE32_GP_CENSUS=1`) show:

- initial needs RDX/RBP/R9/R12; RDX is the source pointer
  `0x7ffff780f2a4`, the rest are preserved scalars/RBP;
- two-pass needs RAX/RCX/RDX/RDI/RBP/R8/R9/R10/R11/R13/R14; RDI is
  `LIB+0x184060`, R9 is the source pointer, the rest are preserved;
- final needs RBX/RCX/RDI/RBP/R8/R9/R10/R12/R13/R14/R15; canonical pointers
  are R8=`LIB+0x186158`, R13=`LIB+0x184060`, R14=`LIB+0x186108`,
  R15=`LIB+0x48c0`, the rest are preserved.

Combined canonical GP runs match output and final frame on **2/2 lineages**.

## Memory RBW

Read-before-write over the exact traced segments (identical on both
lineages):

| Stage | Frame | Low | High | RW | Source |
|---|---:|---:|---:|---:|---:|
| initial | 59 B in 5 ranges | 0 | 0 | 0 | 0 read |
| two-pass | 280 B in 22 ranges | 0 | 596 B | 4 qwords | 16 B (`16..32`) |
| final | 8 B (`0x30a0`) | 16 B | 0 | 1 qword | 31 B (`1..32`) |

`canonicalize_source32_initial_memory` zeroes low/high/RW and the frame
outside RBW, deriving the frame qwords at `0x4498` (`RBP-0x44b0`) and
`0x44b0` (`SOURCE_ADDRESS`). `canonicalize_source32_two_pass_memory`
zeroes the frame outside its 280 RBW bytes, the low heap outside no reads,
and the high heap outside its 596 RBW bytes (127 ranges), zeroes the
unused RW word, and preserves the RBW high/RW bytes as explicit inputs. `canonicalize_source32_final_memory`
zeroes high heap and unused RW/frame/low bytes, deriving the low qword at
`0x108` as `LIB+0x186080`.

Canonical GP+memory runs reproduce each stage output on **2/2 lineages**,
and the cold gate (which applies all three canonicalizations) still
reports `generated independent inputs=8` with **276/276 CPIM bytes**.

## Remaining boundaries

Warm-stage explicit inputs remain: initial/final scalar frame and RW
bytes, two-pass frame/high/RW bytes and scalar GP, plus the earlier
allocator-layout derivation, D4 31-byte input, digest-word provenance,
auxiliary fields, complete End and live Apple acceptance.

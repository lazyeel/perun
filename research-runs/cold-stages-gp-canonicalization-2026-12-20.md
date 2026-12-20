# Cold D4/F8 entry GP canonicalization

Date: 2026-12-20 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Method: independent per-register zero mutations over the private D4/F8
corpora (`PERUN_COLD_STAGES_GP_CENSUS=1`), followed by combined canonical
runs. No Windows artifact was used or modified.

## Results

- **D4** needs RAX/RCX/RDI/R9/R12/R14/R15. Canonical form preserves
  RAX/RCX/RDI/R12/R14/R15, installs R9=`LIB+0x48c0`, and zeroes the rest —
  including RBP, which this circuit does not use.
- **F8** needs RAX/RCX/RDX/RSI/RBP/R10/R11/R12/R13. Canonical form preserves
  RAX/RCX/RDX/RSI/RBP/R11, installs R10=`LIB+0x48c0`, derives
  R12=`RBP-0x44b0` (frame+0x50) and R13=`COLD_ADDRESS`
  (`0x7ffff78a22a0`, the cold-buffer base), and zeroes the rest.

`canonicalize_cold_d4_registers` and `canonicalize_cold_f8_registers` in
`cold_stages` implement these ABIs. Combined canonical runs reproduce the
native cold output and final frame on **2/2 lineages**, and the cold gate
(which applies both) still reports `generated independent inputs=8` with
**276/276 CPIM bytes**.

## Memory follow-up (same day)

Read-before-write over the v2 exact traces shows D4 reads **no** initial
frame or cold bytes (only its external 31-byte input and static data),
so `canonicalize_cold_d4_memory` zeroes the frame. F8 reads exactly
**11 frame bytes** at `0x51..0x5c` and no initial cold bytes;
`canonicalize_cold_f8_memory` preserves those 11 explicit bytes and
zeroes the rest of the frame. Canonical GP+memory runs reproduce the
cold outputs on **2/2 lineages**.

## Remaining boundaries

D4/F8 still take the captured cold buffer (zeroed by the caller), the
11 F8 key bytes, and — for D4 — the 31-byte allocator-state input whose
provenance remains open. Allocator layout derivation, digest-word
provenance, auxiliary fields, complete End and live Apple acceptance
remain open.

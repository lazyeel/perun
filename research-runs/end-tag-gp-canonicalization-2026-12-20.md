# End pre-tail/tail/tag GP canonicalization

Date: 2026-12-20 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Method: independent per-register zero mutations over the private End
corpora (opt-in `PERUN_END_*_GP_CENSUS` blocks in the corpus tests),
followed by combined canonical runs. No Windows artifact was used or
modified.

## Results (output-required GP; frame preserved where noted)

- **pretail**: RAX/RBX/RCX/RDX/RSI/RDI/RBP/R8/R12/R15. RSI is derived as
  `TAIL_ADDRESS` (`0x7ffff78335b5`); the rest preserved scalars. Canonical
  run matches the 544-byte output on **2/2 lineages**.
- **tail**: RCX/RDX/RBP/R8/R9/R10/R11/R13/R14/R15 preserved (all scalars
  differ across lineages). Canonical run matches output on **2/2**.
- **tag_round**: RDX/RBP/R9 preserved; R12=`HIGH+0x3300`,
  R14=`LIB+0x24790` derived. Canonical run matches both 1024-byte buffers
  on **2/2**.
- **final4**: RBX/RBP/R9 preserved; R11=`RBP-0x43b0`, R13=`RBP-0x43d0`,
  R12=`LIB+0x48c0` derived. Canonical run matches output+frame on **2/2**.
- **middle0**: only RBP affects the tag output; RDX additionally
  preserved for frame equality. Canonical matches tag+frame on **2/2**.
- **middle1**: only RBP affects tag output; RAX/RBX/RSI/R13/R15
  additionally preserved for frame equality. Canonical matches
  tag+frame on **2/2**.
- **middle2**: only RBP affects tag output; RAX/RBX/R8/R9/R13/R14
  additionally preserved for frame equality (union over lineages).
  Canonical matches tag+frame on **2/2**.
- **middle3**: RDI/RBP. RDI is derived as `TAIL_ADDRESS+0x220`.
  Canonical matches tag+frame on **2/2**.
- **tagfinal**: RAX/RBX/RCX/RDX/RSI/RBP/R8/R10/R11/R14/R15 preserved.
  Canonical run matches the 16-byte output on **2/2**.

Functions: `canonicalize_pretail_registers`, `canonicalize_tail_registers`,
`canonicalize_tag_round_registers`, `canonicalize_final4_registers`,
`canonicalize_tag_middle{0,1,2,3}_registers`,
`canonicalize_tagfinal_registers`. Chain tests (round -> middle0 ->
middle1 -> middle2 -> middle3 -> tagfinal) still pass with native GP
flow; canonicalization is applied only at independent entry boundaries.

## Remaining boundaries

End stage memory (frame/heap/RW/XMM) genesis, initial End state,
allocator layout derivation, D4 input, digest words, auxiliary fields,
complete End assembly and live Apple acceptance remain open.

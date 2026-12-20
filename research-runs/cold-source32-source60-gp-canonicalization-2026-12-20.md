# Cold source32/source60 entry GP canonicalization

Date: 2026-12-20 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Method: independent per-register zero mutations over the private cold
same-process corpus (`PERUN_COLD_SOURCE32_GP_CENSUS=1` in the cold gate),
comparing generated output and final frame against unmutated self-oracle
runs. No Windows artifact was used or modified.

## Results

- **source32a** needs RBX/RCX/RDI/RBP/R9/R12/R13/R15. Canonical form
  preserves RBX/RCX/RBP/R9/R13, derives RDI=`RBP+0x3f20`, installs
  R12=`LIB+0x184060` and R15=`LIB+0x7fd0`, zeroes the rest.
- **source32b** needs only RBX/RSI/RBP/R13/R14; all preserved, rest zero.
- **source32c pass 1** needs RAX/RDX/RSI/RBP/R9/R10/R11/R12/R13/R15;
  canonical form preserves scalars/RBP and installs R11=`LIB+0x184060`.
- **source32c pass 2** additionally needs RCX.
- **source60** needs RAX/RBX/RCX/RDX/RSI/RBP/R9/R10/R11/R12/R14/R15;
  canonical form preserves scalars/RBP and installs R9=`LIB+0x48c0`,
  R14=`LIB+0x24a90`, R15=`LIB+0x44c20`.

`canonicalize_source32a_registers` (in `end_source32a`),
`canonicalize_source32b_registers` (in `end_source32b`),
`canonicalize_start_source32c_pass{1,2}_registers` (in `start_source32c`)
and `canonicalize_source60_registers` (in `end_source60`) implement these
ABIs. The cold gate applies them by default and still reports
`generated independent inputs=8` with **276/276 CPIM bytes on 2/2
lineages**.

## Remaining boundaries

These stages still take captured frame/heap/RW state in the cold gate.
Their memory RBW/genesis, the D4/F8 cold-stage GP/memory, allocator
layout derivation, digest-word provenance, auxiliary fields, complete
End and live Apple acceptance remain open.

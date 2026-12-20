# Prevbuf and seed entry GP ABIs canonicalized by mutation

Date: 2026-12-20 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Only pure Rust mutation tests over existing private Android corpora were used.
No Windows artifact was used or modified.

## Method

Static read-before-write overstates entry register necessity. Following the
pre-planter GP census, each GP was independently zeroed in the captured
initial state (with canonical prevbuf input / captured seed input) and the
circuit was rerun, comparing generated output and final frame. An opt-in
environment variable reproduces the full 16-register tables.

## Results

Prevbuf: zeroing any GP except RBP (frame geometry) and R12 preserves
output+frame on both lineages; R12 is the canonical dispatch-table pointer
`LIB_BASE+0x48c0`. `canonicalize_entry_registers` preserves RBP, installs
that R12, and zeroes the rest.

Seed: zeroing any GP except RBP, R11 and R15 preserves output+frame; RBP/R11/
R15 panic when zeroed. R11 is the canonical static pointer
`LIB_BASE+0x184060` on both lineages. R15 is an explicit scalar input (equal
on the two A5-entropy lineages, so it is preserved rather than hardcoded).
`canonicalize_entry_registers` preserves RBP+R15, installs canonical R11,
and zeroes the rest.

Both canonical runs still produce the native output and final frame on
**2/2 lineages**. The cold-chain gate applies both canonicalizations and
still reports `generated independent inputs=8` with **276/276 CPIM bytes**.

A maps-segment classification pitfall was found and fixed during this work:
pointer offsets must be computed against `LIB_BASE`, not against the start of
a LOAD segment in `maps.txt` (seed R11 is `LIB+0x184060`, not `LIB+0x60`).

## Remaining boundaries

Source60-input A–D entry GP canonicalization (many needed pointers/scalars,
with B→C and C→D GP handoffs partially preserved), earlier frame/RW genesis
for prevbuf/seed/warm/source60-input stages, allocator-layout derivation,
the D4 31-byte allocator-state input, digest-word provenance, auxiliary
fields, complete End and live Apple acceptance remain open.

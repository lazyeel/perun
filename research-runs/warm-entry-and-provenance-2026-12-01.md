# Warm entry ABI canonicalization and source provenance

Date: 2026-12-01 · Branch: `rnd/phase1-standalone-anisette` · Track: B

All native measurements in this note use only the Android x86_64 oracle and
Bionic runtime. No Windows binary is used as an oracle or modified.

## Entry GP/XMM necessity

`tests/warm_register_census.rs` independently zeroes each entry GP and each XMM
on all seven provisioned states and runs `run_otp`. This is a necessity test,
not a correlation table.

Only six GP values are required on **7/7 states**:

- `RCX`, `RDX`, `RSI`, `RDI`, `R8` — the four public OTP output arguments;
- `DS_ID` (the remaining public argument);
- `RSP` — the wrapper's stack context.

`RAX`, `RBX`, `RBP`, and `R9` through `R15` can be zeroed without changing the
OTP. Every one of the sixteen XMM registers can also be zeroed on all seven
states. These values are loader ABI context, not secret End products.

`WarmState::to_case_bundle` now canonicalizes the unused GP values and all XMM
registers to zero. PERUNST v1 is unchanged: tag 8 still preserves the original
entry GP/XMM for a lossless container round-trip, while the Rust loader supplies
only the six meaningful GP values to the computation. The existing **7/7
seal → open → run_otp** gate passes after this change, and a hermetic unit test
pins the canonical mapping.

This removes any need to derive native entry GP/XMM from `adi.pb`. A Rust OTP
loader can create its own output buffers and stack context.

## Source32 and optional fields

Hardware watch on the actual 32-byte source range found readers at `0xA747D`,
`0xCEFD3`, `0xCE7EC`, `0xCE61E`, `0xCE751` and `0xD4656`, with no producer
during End. This is consistent with `end_source32a` consuming that field as an
input. It is **not** the A→B→C output, which lives at `0x7ffff78a22a4`.

The optional 3- and 23-byte ranges produced no events for the measured end1
lineage. They remain optional and must not be synthesized from a different
lineage's capture.

## The 384-byte source

The original descending copy loop at `0xFEA44` and `0xFEA6E` writes 383 bytes
before its final store, with no destination writes before it. This is a copy,
not the original generator. The source address is allocator-dependent and must
not be hardcoded: a fixed low-address watch was correctly rejected as a model.

Watching the actual allocated source for the current run exposed the following
write sites:

```text
0xFA1DA  0xFA4AD  0xFA6B9  0x11D1B3  0x11D313  0x11D38C
0x11D568 0x1200A2 0x120792 0x126BA9  0x1270FE
```

The first observed producer writes source offset 3 and reads lookup data at
CoreADI RVA `0x167D3`. Additional sites at `0xFD8CF`, `0xFD8F9`, `0x12004E`,
`0x120737`, `0x126B58`, `0x1270A6`, `0x12DAFA` and `0x12E53F` are readers, not
producers. These are the next small circuit boundaries for deriving the source
from provisioning inputs, not a claim that its generation is closed.

No 384-byte match exists in PTM, SPIM, CPIM, the native state file, CoreADI,
store-services or the native harness. A direct `0xcea3d` copy proves the later
consumer, not this source's genesis. The 2.5M-record cap used for the earlier
watch is not treated as an End return checkpoint.

## Product boundary

The product path is now clearer:

- Entry ABI is canonical and needs no native entry register file.
- Tag-8 source32 is an input to `end_source32a`, not A→B→C output.
- The remaining End-derived dynamic inputs are the 384-byte source and any
  actually required optional fields. Their producer sites are measured, but
  their semantics are not yet implemented.
- The Apple `adi.pb` decryptor and the End tail/tag chain are not needed for
  the Rust End → PERUNST v1 → Rust OTP consumer path. They remain Apple interop
  work, not a prerequisite for the warm loader.

Next: decompose the measured 384-byte producers and verify Rust End → own
WarmState → OTP without native `adi.pb`, captured WarmState fields or a native
entry register file.

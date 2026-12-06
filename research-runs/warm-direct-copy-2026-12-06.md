# Warm direct copy generated without the captured field

Date: 2026-12-06 · Branch: `rnd/phase1-standalone-anisette` · Track: B

Only the Android x86_64 oracle, Bionic and development ptrace/Unicorn tooling
was used. No Windows artifact was used or modified.

## Correction of the previous inference

The earlier report inferred a post-copy transformation by comparing captures
from different processes. Those processes had different stack geometries, so
that inference is **withdrawn**. Same-process effective-address and final-state
measurements prove that there is no arithmetic post-copy transformation.

The warm value is a shifted direct-copy window:

```text
direct_copy[0..384] = source_bytes[4..388]
```

A focused copy trace has a 32-PC period. Rounds 0..190 share that period; the
last round changes only the measured exit dispatch. `0xFEA35/0xFEA5F` read
source offsets 387 down to 4, while `0xFEA44/0xFEA6E` write destination offsets
383 down to 0. The last required destination store is at record 6,123; no later
destination write occurs. The copied bytes are not XORed or otherwise changed.

## Why the original 384-byte circuit needed a measured extension

The direct window consumes 380 bytes from the original 384-byte source and four
bytes immediately following it. Those four bytes are written by the same
producer in the next partial round, not by `end_final4` or a separate finalizer.

The exact direct-generation boundary is therefore:

```text
24 × 9,511 instructions
+ 479 instructions through 0xFA6B9
= 228,743 executed instructions
stop before 0xFA6C1
```

Both independent lineages execute identical PCs for all 24 full periods and the
479-instruction prefix. The prefix performs 13 stores into a 16-byte following
scratch block. `WarmSourceState.tail` preserves the whole block; only its first
four bytes enter the direct window. The other three unwritten positions are not
falsely required from a zero-initialized workspace. No write to the required
388-byte range occurs after this boundary.

Direct mode consumes 384 PTM bytes (24 fragments of 16), while the original
source-only mode consumes 368. The remaining state is unchanged: GP registers,
a 3,072-byte frame, ten per-case RW words and 13 static read-only lookup pages.

The development tracer gained independent `--trace-rec-after` and
`--trace-norec-after` record-window controls. They allow a single process to
capture the exact producer interval and then continue without a multi-gigabyte
trace to the copy consumer. These controls are development-only and introduce
no production dependency.

## Differential and product gates

For each of two lineages, canonical replay proves every native PC through the
new boundary and native final GP/frame/source/tail state before exporting
checkpoints. Rust then passes:

- the original source path: **2 × 25 checkpoints** and zero-source final parity;
- the direct path: **2 × 26 checkpoints**, including all 13 measured tail stores;
- zero-initialized source+tail direct generation: **2/2 native direct values**;
- same-process native `0xCEA39` direct buffer: **384/384 bytes on 2/2**;
- first-384-byte stability after round 24 and required-source stability through
  the copy consumer: **2/2**.

`generate_warm_direct_copy` uses no captured direct bytes, Apple image, capture
read or native subprocess. Static tables remain non-executable lookup data;
relocated RW words remain explicit per-case state.

Finally, the generated direct value replaces the captured field in a `tb-end1`
`WarmState` and passes the complete product consumer gate:

```text
generated direct copy
→ PERUNST v1 seal
→ open
→ WarmState::to_case_bundle
→ Rust run_otp
→ native OTP equality
```

That integration test does not read the captured direct field or native
`adi.pb`. The original **7/7 compact WarmState** gate also remains green.

## Remaining boundary

This closes direct-field generation over an explicit pre-loop semantic state,
not complete cold Start/End. The pre-loop GP/frame genesis, source32 and any
actually required auxiliary 3/23-byte fields still need provenance. Full
617-byte `ProvisioningEnd`, clean-environment removal of native execution and
live Apple acceptance remain open.

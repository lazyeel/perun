# Linked cold-Start circuits reproduce the complete 276-byte CPIM

Date: 2026-12-15 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Only Android `libCoreADI.so`, `libstoreservicescore.so`, Bionic and development
ptrace tooling was used. No Windows artifact was used or modified. The new
production path reads no native heap/frame/RW/depot, store-time tape, Apple
image or subprocess.

## Same-process corpus

One capture per lineage now contains twelve checkpoints: source32a/b/c, the
second source32c pass, D4, source60, F8, pre-planter, post-planter, first mixer
read, digest entry and the complete digest final boundary.

The two streams differ by seven early wrapper/libc records before source32a.
They were not incorrectly rejected as a circuit divergence: from source32a
onward, **957,298 PCs are exactly equal**, including every checkpoint, with
SHA-256 `e93b280643467fa715188484a3df5b0e0996d4f1198552517ec2597ee14d083c`.
The corpus exporter retains strict entry alignment by default and adds explicit
`--align-source32a --digest` for this measured case. Raw states remain
`0600/0700` and are not committed.

## Production chain

`start::generate_cpim_from_cold_state` now executes:

```text
ColdHeapFields
  -> 160-byte generated heap
  -> 52 frame bytes + 28 relative-relocation words + RBP-only GP ABI
  -> planter and post-planter MixerState
  -> body A and generated 192-byte depot
  -> canonical eight-word digest-stage ABI
  -> session16 and 276-byte CPIM layout
```

The eight digest channel words and earlier cold-field semantic inputs remain
explicit in `ColdStartInputs`; no output or tape is consulted by the algorithm.

## Full-CPIM differential result

On **2/2 same-process lineages**, the private gate passes the existing complete
heap/frame/RW/body-A checks and then compares the new full producer against the
captured CPIM used only as an expected oracle. The result is **276/276 CPIM
bytes per lineage**.

Run with:

```text
PERUN_COLD_HEAP_CHAIN_DIR=/home/admin/perun/target/private-cold-cpim-chain \
  cargo test -p perun-adi-core --test cold_heap_chain -- --nocapture
```

The gate increments a separate `complete CPIM=2/2` result only when the digest
checkpoint bundle is present; older cold-heap corpora remain compatible.

## Remaining boundaries

This is a complete CPIM circuit over explicit semantic inputs, not yet a fully
synthetic Apple provisioning attempt. Earlier source-state genesis, the D4
31-byte allocator-state input, upstream provenance of the eight digest channel
words and auxiliary 3/23-byte fields remain open. Complete End/WarmState
provenance, native CLI removal and clean/live Apple `ec=0` acceptance are still
required.

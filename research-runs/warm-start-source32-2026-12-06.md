# Start source-32 stages implemented in pure Rust

Date: 2026-12-06 · Branch: `rnd/phase1-standalone-anisette` · Track: B/C

Only the Android x86_64 oracle, Bionic and development ptrace/Unicorn tooling
was used. No Windows artifact was used or modified.

## Producer attribution

`rsegvyrt87` (`ProvisioningStart`, store-services RVA `0x1D3010`) produces the
32-byte warm source field. End does not need to generate it. The optional 3- and
23-byte auxiliary fields have no writes in this Start interval and remain a
separate, later provenance problem.

The source-32 work decomposes into three small GP-only circuits instead of a
monolithic Start lift:

| Stage | Measured PCs | Store boundary |
|---|---:|---|
| Initial | `185 × 31 + 1` | after the 32nd `0xAACE4` store |
| Two-pass | `3,153 + 402` | after the second `0xB2E54` store |
| Final | `51 × 31 + 1` | after the 32nd `0xB309B` store |

All periods and final prefixes match on two independent lineages after alignment
by producer PC. There are no calls, conditional native branches or unclassified
memory regions in these circuits. The two-pass stage reads the second half of
its input; the final stage reads 31 input bytes. The initial stage reads no
source byte and overwrites all 32 positions.

## Exact checkpoint instrumentation

Record numbers can shift between processes, so an earlier record-indexed dump
corpus was rejected rather than treated as an algorithm failure. The development
tracer now supports:

```text
--dump-pc=PC:OCCURRENCE:ADDR:SIZE:TAG
```

It captures memory before the specified occurrence of an exact PC. Initial
states use the first producer store; final states use the required occurrence
of the following instruction, after the final store. The PC stream and all six
semantic checkpoints now come from the same process and stack geometry.

The shared explicit state contains GP registers, a `0x4500` frame, 512 low-heap
bytes, `0x2800` high-heap bytes, five per-case RW words and the 32-byte source.
Relocated RW remains semantic state. Static non-executable lookup requirements
are one, nine and three pages respectively.

## Differential result

`tools/transpile_warm_source32.py` rejects changed periods, wrong final stores,
unexpected source/RW read sets, unknown memory and unclassified writes. Private
initial/final states stay `0600` in a `0700` directory.

The Rust gate passes on **2/2 lineages and all three stages**, comparing the
complete GP file, frame, low/high heap, RW words and 32-byte source at every
boundary. It also proves:

- initial-stage output equals the two-pass input on both lineages;
- two-pass output equals the final-stage input on both lineages;
- zero-initialized initial source produces the same complete initial-stage
  checkpoint, so no captured source is substituted;
- the resulting source equals the corresponding warm field on the measured
  lineage.

Production contains arithmetic and static read-only lookup data, not Apple
machine code, an image, capture reads, expected output or native subprocesses.

## Remaining boundary

The source buffer is linked across the three stages, but the native gaps that
establish each stage's GP/frame state are not yet generated. Auxiliary 3/23-byte
provenance, complete cold Start, initial warm-source frame genesis and final
clean/live acceptance remain open. A source-32 value from one lineage is never
substituted into another.

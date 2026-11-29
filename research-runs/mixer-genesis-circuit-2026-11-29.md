# Post-planter MixerState genesis: five measured Rust circuits

Date: 2026-11-29 · Branch: `rnd/phase1-standalone-anisette` · Track: C

## Result

`mixer_genesis::transform_post_planter` now executes the complete measured path
from the last planter-loop tail to the instruction immediately before the first
mixer read. Two independent same-process native streams pass every semantic
checkpoint. The generated `MixerState` then passes the existing ten-round mixer
and reproduces **160/160 body-A bytes on both inputs**.

This closes the post-planter circuit over an **explicit initial semantic state**.
It is not yet cold SPIM/entropy-only CPIM generation: construction of that first
post-planter state remains a separate integration boundary. Digest-state
genesis, full synthetic Apple acceptance, End genesis and clean-environment
acceptance are also unchanged.

## Exact interval and decomposition

The ptrace stream starts at CoreADI RVA `0xDD511`, contains **401,312 records**,
and stops at the first mixer-read instruction `0xE6B54`. The 256th and final
planter tail `0xE26DE` is file record **171,016**. The remaining suffix has
**230,295 records / 3,998 unique PCs**, with identical PC streams for the
sequential and `0xA5` inputs.

The first mixer instruction is a boundary, not part of genesis. Therefore the
last tail stage has 2,662 instructions and the final checkpoint is taken before
`0xE6B54`; no next-stage instruction is executed to simplify looping.

| Rust stage | Measured circuit | Repetitions | Semantic role |
|---|---:|---:|---|
| `mixer_prefix` | 130 instructions | 1 | Bridge from the final planter tail |
| `mixer_loop759` | 759 instructions | 159 | First repeated transform |
| `mixer_bridge` | 581 instructions | 1 | Inter-loop bridge |
| `mixer_loop415` | 415 instructions | 256 | Second repeated transform |
| `mixer_tail` | 2,662 instructions | 1 | Final stores before the mixer boundary |

The two repeated periods were verified across every iteration on both inputs,
not inferred from a short sample. Large straight-line stages are split into
512-instruction Rust functions only to bound compiler stack frames; this does
not introduce additional semantic boundaries.

## Semantic state and static data

`MixerGenesisState` contains:

- 16 general-purpose registers;
- a `0x6000`-byte frame;
- a `0xB0`-byte genesis heap;
- a 192-byte depot;
- a `0x5000`-byte relocated CoreADI RW region.

Read census established that the genesis heap needs sixteen bytes before the
old 160-byte mixer heap. Its exact layout is therefore a **16-byte header plus
the 160-byte mixer heap**; `to_mixer_state` selects only the latter. Relocated
RW bytes remain per-case state rather than static ELF contents.

Static lookup pages are collected only from actual memory reads on both input
streams. LEA is not counted as a read. The stages use respectively **1, 1, 1,
11 and 5 non-executable lookup pages**. Production contains arithmetic and
read-only arrays, with no Apple ELF/machine-code image, capture file access or
native subprocess.

## Same-process checkpoint discipline

`adi_freeze --dump-rec=N` dumps file record `N+1`, because the entry record is
not counted. For a suffix checkpoint at zero-based suffix index `S`, the native
file record is `171017 + S`, so the required option is `dump-rec=171016 + S`.
The final stop-RVA record takes a separate tracer branch and does not process
`dump-rec`; final memory is captured with `--dump-mem` at that same pre-mixer
stop.

Each private case file contains six consecutive complete states: initial,
after each of the five stages, and the pre-mixer result. No checkpoint or stack
geometry is mixed between processes. Raw states and the two private reference
CPIMs remain under `target/private-cores/mixer-genesis` with `0700/0600`
permissions.

## Verification

The development generator is:

```text
python3 tools/transpile_mixer_genesis.py \
  --case1 sequential=/home/admin/rig/cases/tb-mixer-genesis-chain1 \
  --case2 a5=/home/admin/rig/cases/tb-mixer-genesis-chain2 \
  --image /home/admin/rig/WORK/libs/libCoreADI.so \
  --out-dir crates/perun-adi-core/src \
  --state-dir target/private-cores/mixer-genesis --stage all
```

The private differential gate is:

```text
PERUN_MIXER_GENESIS_DIR=/home/admin/perun/target/private-cores/mixer-genesis \
  cargo test -p perun-adi-core --test mixer_genesis_corpus -- --nocapture
```

It checks full registers/frame/heap/depot/RW equality after every stage on
**2/2 inputs**, checks the combined public transform, and then checks the
existing mixer against **160/160 body-A bytes per input**.

## Remaining boundary

The next Track-C task is to construct the initial post-planter state from the
already independent planter, SPIM and entropy/session components, then repeat
this same checkpoint and CPIM gate without an explicit native state input.
Only after the following digest state is also generated should a fully
synthetic CPIM be sent to Apple with `ec=0` required.

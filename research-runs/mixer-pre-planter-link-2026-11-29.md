# Linking pre-planter state to MixerState without a post-planter oracle

Date: 2026-11-29 · Branch: `rnd/phase1-standalone-anisette` · Track: C

## Result

`mixer_genesis::transform_from_pre_planter` now links the existing pure-Rust
planter directly to all five post-planter circuits. On two canonical core
lineages (sequential and `0xA5` entropy), the complete path

```text
explicit pre-planter state + SPIM
  -> planter
  -> 130 + 759×159 + 581 + 415×256 + 2,662 instructions
  -> MixerState
  -> ten-round mixer
```

reproduces every downstream-visible checkpoint field and **160/160 body-A
bytes per input**. No native post-planter checkpoint is read on this generation
path. The original explicit post-planter gate still passes complete state
parity independently on both ptrace and canonical-core checkpoint chains.

This is not yet cold SPIM/entropy-only Start. The pre-planter register frame,
heap and relocated RW state are still explicit semantic inputs, and the digest
state is generated separately.

## Initial-read measurement

`tools/analyze_mixer_genesis_inputs.py` performs an instruction-level
read-before-write census over the complete 230,294-instruction genesis suffix.
The two inputs use identical address offsets:

| Region | Initial bytes needed | Written bytes |
|---|---:|---:|
| `0x6000` frame | 1,276 | 8,764 |
| `0xB0` genesis heap | 160 | 0 |
| 192-byte depot | 0 | 0 |
| `0x5000` relocated RW | 96 | 0 |

The frame input includes:

- three 256-byte planter windows (`+0x0C50`, `+0x1280`, `+0x1F30`);
- the first 176 schedule bytes;
- a further 256-byte planter-generated table at `planter+0x2980`;
- 76 bytes of pointers/scalars outside those tables.

The remaining 96 RW bytes are twelve eight-byte fields, unchanged by the
planter. The 160 heap input bytes are likewise already present at pre-planter
entry. This measurement replaces any need to substitute a complete native
post-planter frame.

## Full-state planter executor

The planter generator now supports two entry modes over the same measured
4,709-instruction arithmetic body:

- the existing synthetic minimal frame, used by `expand_planter` for schedule
  and seven public windows;
- an explicit `MixerGenesisState`, retaining the register and frame projection
  needed by the linked post-planter path.

Frame addressing uses the state's actual RBP. The second mode runs the same
fifteen rounds, post-schedule setup and 256 window iterations; it does not read
a native result state. The table at `planter+0x2980`, previously omitted from
`PlanterWindows`, is preserved automatically by executing the full circuit.

One downstream scalar comes from the small native block-0 prologue rather than
the shared round body. Its exact measured producer is:

```text
0xDD7B0  movabs rcx, 0x5786769405fc6795
0xDD7BA  add    rcx, rax          ; rax = DEPOT_BASE from the first call
0xDD7C1  mov    r13, rcx
0xDD876  mov    [rbp-0xcb0], r13
0xDD893  mov    [rbp-0xe30], r13
```

The Rust executor constructs this semantic value from the opcode immediate and
canonical `DEPOT_BASE`; it does not copy a relocated qword from a capture.

## Explicit projection boundary

Two external prologue calls occupy 97 and 95 records. Their scratch leaves 65
frame bytes outside the measured post-planter initial-read set unreconstructed.
The linked gate rejects every difference outside eleven measured scratch ranges
and separately requires exact registers, heap, depot, RW, subsequent derived
fields and body-A. Those 65 bytes are **not claimed as generated native state**.
In particular, the result is a semantic projection for the validated mixer
path, not a byte-complete replay of every unused stack scratch location.

## Private gates

Canonical core corpus:

```text
PERUN_MIXER_GENESIS_DIR=/home/admin/perun/target/private-cores/mixer-genesis-core \
  cargo test -p perun-adi-core --test mixer_genesis_corpus -- --nocapture
```

This runs both tests:

1. all five post-planter stages match six complete same-process checkpoints and
   feed the mixer on 2/2 inputs;
2. the linked pre-planter path matches the downstream-visible projection and
   body-A on 2/2 inputs without a post-planter oracle state.

The independent ptrace corpus remains usable at
`target/private-cores/mixer-genesis`; its second test reports a skip because it
intentionally has no canonical pre-planter core inputs. Raw pre/post states,
SPIM and CPIM files remain local with `0700/0600` permissions.

## Next boundary

Generate the explicit pre-planter semantic state itself from SPIM, identity and
entropy/session stages, and derive the subsequent digest state. Only then is a
fully synthetic CPIM and Apple `ec=0` attempt justified. Full End/WarmState
construction and clean-environment acceptance remain separate tracks.

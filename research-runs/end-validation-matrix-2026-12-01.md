# End tag middle2/middle3: native and post-validation mutation matrix

Date: 2026-12-01 · Branch: `rnd/phase1-standalone-anisette` · Track: B

## Result

The flat End tag suffix now has **12 distinct validated inputs plus one baseline
replay validation**. Five independent native provisioning lineages and seven
post-validation semantic-state mutations execute identical PCs through the tag
interval. All five native states and all eight replay bundles (seven mutations
plus baseline) pass full Rust `middle2` and `middle3` checkpoint parity.

There is no divergent instruction in any of the **13 streams**. As with the
mixer matrix, this is strong evidence against an accidental two-input CFF model,
not a proof for every possible PTM/TK value.

## Five independent native lineages

The successful cases are:

- `tb-end1`;
- `tb-serial1`;
- `tb-end-break1`;
- `tb-end-noaslr`;
- `tb-write1`.

They use their valid `0xA5` Start entropy and lineage-specific epoch. Other
stored lineages with missing original entropy were rejected by native End before
`0x149170` and are not counted. Epoch-shifted, ASLR and raw PTM/TK mutation
attempts likewise failed wrapper validation; none is reported as a PC result.

All five native traces have **52,066 records** and identical full-stream SHA-256
`3081561c8c92337f…`. The measured tag interval through record 51,362 has
SHA-256 `84c1f3d1b35c0686…`. Per-stage hashes are also identical for
`pre_middle2`, `middle2`, `middle3` and the wrapper suffix.

`tools/prepare_end_matrix.py` exports three same-process checkpoints per case:
`33096`, `37612`, `51362`. The Rust gate then proves complete GP/XMM/frame/heap/
RW/tag equality after `middle2` and `middle3` on all five.

## Post-validation replay

Direct PTM/TK mutations are rejected by the public wrapper before the measured
tag entry. To test the computation rather than wrapper validation, the replay
starts at `0x149170` with a same-process snapshot containing:

- CoreADI image plus captured dynamic state;
- stack, heap and relocated RW;
- Bionic libc image and captured dispatch/RW state;
- canonical no-ASLR TLS page and FS/GS ABI base;
- entry GP/XMM state from the native trace.

The baseline must match **all 51,362 native PCs** before any mutation is
accepted. The additional target record is only the stop boundary. No public
wrapper result, native state-file substitution or expected output is used to
force the path.

Seven variants then mutate semantic state directly:

| Variant | Mutation |
|---|---|
| `heap64` | one heap byte XOR `0x01` |
| `heap128` | one heap byte XOR `0x80` |
| `tagzero` | 16-byte prior tag zeroed |
| `tagff` | 16-byte prior tag set to `0xFF` |
| `pagezero` | full 16 KiB dynamic heap page zeroed |
| `pageff` | full 16 KiB dynamic heap page set to `0xFF` |
| `pageprng` | full 16 KiB deterministic PRNG page |

Every variant reaches the same boundary with **51,363 records including the
stop record**, identical full and per-stage PC hashes, and no first difference.
These are explicitly **post-validation CFF robustness inputs**, not successful
Apple provisioning cases.

The Rust gate passes complete middle2/middle3 checkpoint equality on the seven
variants and the baseline. Together with the five native lineages this gives
**12 distinct semantic inputs plus the replay baseline**, and **13/13 full
checkpoint bundles** if the baseline is counted as a stream.

## Commands

Native matrix:

```text
python3 tools/analyze_end_matrix.py
python3 tools/prepare_end_matrix.py --out target/private-cores/end-tag-matrix
PERUN_END_TAG_MATRIX_DIR=/home/admin/perun/target/private-cores/end-tag-matrix \
  cargo test -p perun-adi-core --test end_tag_flat_corpus \
  extended_middle_matrix_matches_every_checkpoint -- --nocapture
```

Post-validation replay:

```text
python3 tools/replay_end_matrix.py \
  --case /home/admin/rig/cases/tb-end-replay-base \
  --native-trace /home/admin/rig/cases/tb-end-tagflat-full1/end-serializer.trace.bin \
  --coreadi /home/admin/rig/WORK/libs/libCoreADI.so \
  --libc /home/admin/rig/WORK/sysroot/lib64/libc.so \
  --support-core target/private-cores/mttwist32nd-seq/core-planter-entry.bin \
  --out target/private-cores/end-replay-matrix
PERUN_END_TAG_MATRIX_DIR=/home/admin/perun/target/private-cores/end-replay-matrix \
  cargo test -p perun-adi-core --test end_tag_flat_corpus \
  extended_middle_matrix_matches_every_checkpoint -- --nocapture
```

Raw provisioning and semantic-state files remain private with `0700/0600`
permissions. Production Rust files contain no capture reader, native subprocess
or replay schedule.

## Remaining boundary

This matrix closes the measured hidden-branch concern for `middle2/middle3` on
the tested classes; it does not derive their initial states from provisioning
inputs. WarmState work must separately trace generation of the 384-byte source,
actual source32 input and optional 3+23 fields. In particular, tag-8 source32 is
`end_source32a` input, not the A→B→C output.

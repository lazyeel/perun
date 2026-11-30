# Mixer genesis: 13-input PC/semantic matrix and identity/epoch attribution

Date: 2026-11-30 · Branch: `rnd/phase1-standalone-anisette` · Track: C

## Result

The full native interval `0xDD511 → 0xE6B54` now has an expanded differential
matrix. **Ten independent native cases and three extreme arena replays execute
the identical 401,312-record PC stream**, with no divergent instruction. Every
per-stage RVA-stream SHA-256 also matches. The same cases pass the pure-Rust
post-planter/pre-planter circuits and the ten-round mixer with **160/160 body-A
bytes per input**.

This substantially reduces the risk of a hidden data-dependent CFF branch on
the measured input classes. It is not a proof for every possible SPIM/entropy
value; the gate now reports the first divergent record/RVA if a future input
leaves the measured path.

## Ten native cases

The matrix contains:

| Class | Cases |
|---|---|
| Controlled entropy | sequential, `0xA5`, `0xFF`, `0x01`, reverse sequential, deterministic PRNG |
| Independent network SPIM+identity | `tb-end2`, `tb-serial1`, `tb-prov1`, `tb-prov2` |

The four independent SPIMs have distinct SHA-256 values. No new Apple request
was needed. Each case records pre-planter, post-planter and pre-mixer state in
one process, with GP-only 152-byte trace records.

All ten streams have:

```text
records        = 401312
full RVA SHA   = 90af0dcf77cc633a…
last RVA       = 0xE6B54
```

Per-stage hashes are also identical for `planter`, `prefix`, `loop759`,
`bridge`, `loop415`, `tail` and the first-mixer boundary record.

The all-zero entropy run did not reach the measured entry and is **not**
counted as a PC result. All-zero and all-`0xFF` arena coverage was obtained
separately below rather than misreporting that runtime failure as a branch.

## Extreme arena replay

The native wrapper rejects modified all-zero/all-`0xFF` SPIMs with `-45033`
before `0xDD511`. This is wrapper validation, not a computational CFF branch.
For the three synthetic cases, the development replay starts from the same
canonical pre-planter checkpoint and replaces only the measured 240-byte arena
`SPIM[8:248]`:

- `arena-zero`: all 80 live arena bytes zero;
- `arena-ff`: all 80 live arena bytes `0xFF`;
- `arena-prng`: deterministic 80-byte sequence.

All three again produce **401,312 records**, the same full hash and identical
per-stage hashes. No native wrapper result or reference CPIM is used for these
cases; the final native semantic state is compared directly.

## Pure-Rust gates

`prepare_mixer_matrix.py` refuses to export any case whose PC stream differs
from the baseline. It emits only private initial/final semantic states, SPIM
and CPIM into a `0700` directory with `0600` files.

The Rust matrix test proves:

- **10/10:** `transform_post_planter` matches complete final registers, frame,
  heap, depot and relocated RW state;
- **10/10:** `transform_from_pre_planter` matches the documented
  downstream-visible projection and body-A;
- **3/3 extreme arenas:** the pre-planter path matches the same projection and
  the final native state;
- **13/13:** the independent ten-round mixer produces 160/160 body-A bytes.

The 65 explicitly unmodelled external-prologue scratch bytes remain outside
that projection; no new exception was added for the matrix.

Commands:

```text
python3 tools/analyze_mixer_matrix.py
python3 tools/prepare_mixer_matrix.py --out target/private-cores/mixer-matrix
PERUN_MIXER_MATRIX_DIR=/home/admin/perun/target/private-cores/mixer-matrix \
  cargo test -p perun-adi-core --test mixer_genesis_corpus \
  extended_native_matrix_matches_both_rust_paths_and_body_a -- --nocapture
PERUN_MIXER_ARENA_DIR=/home/admin/perun/target/private-cores/mixer-arena \
  cargo test -p perun-adi-core --test mixer_genesis_corpus \
  extreme_arena_matrix_matches_native_state_and_body_a -- --nocapture
```

## Identity/epoch attribution at pre-planter entry

A separate three-case experiment holds SPIM and sequential entropy fixed:

1. baseline;
2. `identity[0] ^= 1`;
3. `epoch += 3600`.

Case-directory path lengths are equal, so stack geometry is controlled. Each
native checkpoint is packed immediately after its run into a private snapshot;
subsequent case cleanup cannot mix or discard measurements.

Comparison is restricted to the previously measured **1,276 required frame
bytes + 160 initial heap bytes + 96 RW bytes**, registers and CPIM sections.

| Change | Registers | Required frame | RW | Initial heap |
|---|---:|---:|---:|---|
| `identity[0] ^= 1` | 0 | 0 | 0 | **20 bytes `0x48..0x5b`** |
| `epoch += 3600` | 0 | 0 | 0 | **2 bytes `0x8e..0x8f`** |

The CPIM counters independently confirm the attribution model:

| Section | Identity flip | Epoch shift |
|---|---:|---:|
| session16 | 0 | 0 |
| Body A first 64 bytes | 0 | 0 |
| Body A middle 64 bytes | 64 changed | 0 |
| Body A final 32 bytes | 31 changed | 32 changed |
| 32-byte digest | 32 changed | 32 changed |
| Body B | 0 | 0 |

The identity case has 31 rather than 32 differing bytes in the final Body A
region because one output byte happens to compare equal; this is not a claim
that the region has only 31 dependent bytes.

Thus, within the measured post-planter input set, identity and epoch enter
through precise heap slots, not the required frame, RW qwords or entry register
file. This is a localization result, not yet a generator for those heap bytes.
It also prevents incorrectly assigning epoch exclusively to `DigestInputs`.

## Next gates

- Apply the same PC-divergence method to End `middle2/middle3` on independent
  PTM/TK inputs, with output-state parity in addition to PC hashes.
- Generate the attributed heap slots from entropy/identity/epoch rather than
  reading them from a pre-planter checkpoint.
- For WarmState, trace the producers of the 384-byte range, actual source32
  input and optional 3+23 fields in one Start→End→OTP process. The tag-8
  source32 is `end_source32a` input, **not** A→B→C output.

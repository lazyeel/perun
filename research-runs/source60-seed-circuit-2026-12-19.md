# Straight-line source60 seed producer linked into cold CPIM

Date: 2026-12-19 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Only Android `libCoreADI.so`, Bionic and development ptrace tooling was used.
No Windows artifact was used or modified. Production Rust contains arithmetic
and static read-only lookup arrays; it reads no Apple image, capture, native
memory state or subprocess.

## Exact producer interval

PC periodicity and write provenance were measured before lifting. The last
dispatch transfer before the seed stores lands at `0xC8A6C`; from there the
two lineages execute **3,366 fall-through instructions** with no call, return
or jump, ending after the final seed store at `0xCBE8B` and stopping before
`0xCBE8E`. The PC streams are identical on both lineages.

The semantic state is GP + a `0x4500` frame + a `0x2800` high heap + `0x5000`
relocated RW + the 60-byte output workspace. Census results:

- frame: 345 read bytes, 252 written bytes;
- high heap: 612 initial-read bytes, no writes;
- relocated RW: eight initial-read qwords, no writes;
- output: all initial bytes `0..16` read, then each written exactly once;
- static data: 32 read bytes on eight lookup pages.

A dedicated same-process capture starts at `0xC8A6C` (its first occurrence in
the Start stream) and records initial/final checkpoints at `0xCBE8E`.

## Differential and integration result

`source60_seed::transform_source60_seed` is generated as seven chunks of at
most 512 instructions. It passes complete GP/frame/high/RW/output checkpoints
on **2/2 lineages**.

`generate_source60_input_from_seed` installs the generated 16-byte seed into a
zeroed stage-A output workspace and then executes the linked A→B→C→D handoff.
The cold-chain gate, with `PERUN_SOURCE60_SEED_DIR` present, reports
`generated independent inputs=6` (warm, seed and source60-input per lineage)
and still reproduces **276/276 CPIM bytes on 2/2 lineages**.

## Remaining boundary

The seed circuit reads the previous output buffer's first sixteen bytes. In
the unified stream those bytes are last written by sixteen stores at
`0xBC3D7`, spaced 183 records apart and ending at record 1,449,537; that
producer's entry and genesis remain the next explicit boundary. Earlier
GP/frame/RW genesis for the
seed, warm and source60-input stages, the D4 31-byte allocator-state input,
upstream provenance of the eight digest channel words and auxiliary 3/23-byte
fields remain open. Complete End/WarmState provenance, native CLI removal and
clean/live Apple `ec=0` acceptance are not claimed.

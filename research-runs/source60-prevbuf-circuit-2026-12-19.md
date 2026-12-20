# Previous-buffer producer for the source60 seed generated

Date: 2026-12-19 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Only Android `libCoreADI.so`, Bionic and development ptrace tooling was used.
No Windows artifact was used or modified. Production Rust contains arithmetic
and static read-only lookup data; it reads no Apple image, capture, native
memory state or subprocess.

## Exact producer interval

Write provenance for the sixteen bytes read by the seed circuit shows sixteen
stores at `0xBC3D7`, spaced 183 records apart. PC decomposition gives an
82-instruction prefix from the dispatch exit target `0xB8DD0`, followed by
fifteen identical 183-instruction blocks: **82 + 15×183 = 2,827 executed
instructions**, stopping before `0xBC3DC`. The entry PC occurs once earlier in
the Start stream, so the capture selects occurrence 2; the final boundary is
occurrence 16. Segment PCs are identical on both lineages.

The semantic state is GP + a `0x4500` frame + one external 8-byte input + the
60-byte output workspace. Census: 56 initial frame-read bytes, 92 frame-write
bytes, one external qword read, 32 static-read bytes, and output writes
`0..16` exactly once with no output reads. The external input address is
derived from the trace during generation, not copied as a captured field.

## Differential and integration result

`source60_prevbuf::transform_source60_prevbuf` passes complete
GP/frame/input/output checkpoints on **2/2 lineages** with a zeroed initial
output workspace.

`generate_source60_input_from_prevbuf` installs the generated previous buffer
into the seed state, then executes the seed and linked A→B→C→D circuits. The
cold-chain gate with `PERUN_SOURCE60_PREVBUF_DIR` present reports
`generated independent inputs=8` and still reproduces **276/276 CPIM bytes on
2/2 lineages**.

## Remaining boundaries

The external qword's genesis, earlier GP/frame genesis for the prevbuf, seed,
warm and source60-input stages, the D4 31-byte allocator-state input, upstream
provenance of the eight digest channel words and auxiliary 3/23-byte fields
remain open. Complete End/WarmState provenance, native CLI removal and
clean/live Apple `ec=0` acceptance are not claimed.

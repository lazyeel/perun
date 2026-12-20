# Source60 chain entry GP/memory canonicalization

Date: 2026-12-20 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Only Android captures and pure Rust mutation tests were used. No Windows
artifact was used or modified. Raw state bytes are not reproduced here.

## Method

Entry boundaries were narrowed in three measured steps per stage:

1. read-before-write (RBW) over the exact traced segment;
2. independent per-register zero mutations for GP;
3. per-range and per-byte XOR/zero mutations for frame/RW, comparing the
   generated output bytes.

Opt-in censuses remain in the tests:
`PERUN_SOURCE60_INPUTS_GP_CENSUS`, `PERUN_SOURCE60_INPUTS_MEMORY_CENSUS`,
`PERUN_PREVBUF_FRAME_CENSUS` and `PERUN_SOURCE60_SEED_FRAME_CENSUS`.

## Source60-input A-D GP

Zero mutations show stage A needs scalar RCX/RDX/RDI/R8/R10/R14 preserved,
with canonical static pointers R11=`LIB+0x186108`, R13=`LIB+0x184060`,
R15=`LIB+0x186158`. Stages B/C/D need RBX/RDX/RDI/RBP preserved; their
pointer registers are canonicalized as R8=`LIB+0x24a90`,
R9=`LIB+0x44c20`, R11=`RBP-0x43d0/-0x4420/-0x4400` (B/C/D),
R12=`LIB+0x14150`, R13=`LIB+0x186158`, R14=`OUTPUT+0x10/+0x14/+0x28`
(B/C/D), R15=`LIB+0x186108`. All other GP are zeroed. Canonical runs match
output and final frame on **2/2 lineages**.

## Source60-input A-D frame/RW

RBW is tiny and identical on both lineages:

| Stage | Frame RBW | RW RBW |
|---|---:|---:|
| A | 0 bytes | 24 bytes (`0x23d0` qword, `0x4084` dword, `0x4108` qword, `0x4158` dword) |
| B | 3 bytes (`0x131..0x134`) | 16 bytes (same minus `0x23d0`) |
| C | 19 bytes (`0xe1..0xf4`) | 16 bytes |
| D | 19 bytes (`0x101..0x114`) | 16 bytes |

Keeping only RBW bytes (zeroing all other frame/RW) still produces the
native output. Per-range zeroing shows every RBW range is output-required
as a range; per-byte XOR confirms the B/C/D frame bytes and the shared RW
dwords/qword, except three high bytes of A's `0x23d0` qword which are
individually inert and preserved anyway as part of the range.

`canonicalize_source60_input_{a,b,c,d}_memory` zeroes all non-RBW
frame/RW, derives the RW qword at `0x4108` as `DATA_ADDRESS+0x4080`, and
preserves the remaining frame/RW ranges as explicit semantic inputs.
Canonical GP+memory runs match the generated output on **2/2 lineages**.

## Prevbuf frame

RBW over the 2,827-instruction segment is **48 bytes** in five ranges:
`0x120..0x130`, `0x3740..0x3748`, `0x3a18..0x3a20`, `0x3f38..0x3f40`,
`0x4390..0x4398`. Per-byte XOR mutations show the last-but-one and last
qwords (`0x3a18`, `0x4390`) are output-inert, leaving **32 required bytes**
in three ranges. The qword at `0x3740` is the address of frame+0x120
(`RBP-0x43e0`) on both lineages and is derived. `canonicalize_entry_frame`
zeroes the rest of the frame and preserves the 16-byte key at `0x120` and
the scalar at `0x3f38` as explicit inputs. The generated previous buffer
still matches on **2/2 lineages**.

## Seed frame

RBW over the 3,366-instruction seed segment is **112 frame bytes** in
eight ranges; the high heap (612 bytes) and RW (eight qwords) are also
read-before-write but remain captured inputs for now. Keeping only the
frame RBW bytes still produces the native seed. Zeroing any RBW range
diverges or panics; per-byte XOR confirms every byte except the high
halves of the three dword pairs at `0x4340`, `0x4380` and `0x4450`, which
are preserved as part of their ranges. The eight qwords at `0x35e8` are
HIGH-heap pointers (`HIGH+0x100/0x1a00/0x2400/0x1500/0x1000/0xb00/0x600/0x1f00`)
and the qword at `0x3970` is `OUTPUT_ADDRESS`; both are derived by
`canonicalize_entry_frame`. The remaining scalar frame ranges stay
explicit inputs.

## Integration

`cold_heap_chain` applies the A-D GP/memory canonicalizations and the
prevbuf/seed canonical GP/frame forms by default. It still reports
`generated independent inputs=8` and **276/276 CPIM bytes on 2/2 lineages**.

## Remaining boundaries

Explicit preserved inputs remain: prevbuf key/scalar frame bytes, seed
scalar frame ranges plus its 612 high-heap bytes and eight RW qwords,
A-D frame ranges and shared RW scalars, warm-stage entry state, the
canonical allocator layout behind the hardcoded layout addresses, the
D4 31-byte allocator-state input, digest-word provenance, auxiliary
fields, complete End and live Apple acceptance.

# Complete 32-byte digest stage over a generated body-A depot

Date: 2026-12-14 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Only Android `libCoreADI.so`, Bionic and development ptrace tooling was used.
No Windows artifact was used or modified. Production contains straight-line
Rust arithmetic, no Apple image, capture read, store-time tape or native
subprocess.

## Exact interval and corrected boundary

A new same-process capture starts at the first mixer read `0xE6B54` and records
all eight named post-store digest boundaries plus the initial/final semantic
states. The two independent entropy lineages execute exactly the same **75,379
PCs** through the final boundary.

The actual digest stage is **149 straight-line instructions** from `0xFBDDE`
through `0xFC15F`, stopping before `0xFC162`. It performs **32/32 digest byte
stores**. An earlier candidate stopping at `0xFC110` was rejected: it covered
only 29 bytes and omitted B9, BD and BE, produced at `0xFC124`, `0xFC142` and
`0xFC15F`. A separate capture with incorrectly hand-computed absolute PCs was
also rejected rather than interpreted as missing digest work.

The complete read/write census found no unclassified memory and **zero static
lookup pages**. The generated core therefore contains arithmetic and explicit
GP/frame/depot state only.

## Differential result

`digest_stage::generate_body_and_digest` now links:

```text
MixerState -> existing Rust body_a -> complete 192-byte depot
           -> 149-instruction digest stage -> 32 digest bytes
```

On **2/2 same-process lineages**, the gate:

- matches body A against the same-process CPIM;
- proves the generated body-A depot equals the native digest-input depot;
- zeros the captured stage depot before calling the production API, so no
  native digest/body bytes are substituted;
- matches the complete final GP, frame and depot state at `0xFC162`;
- matches all **32/32 digest bytes** against the same-process CPIM.

Private states and CPIMs remain `0600` under `0700`. Run with:

```text
PERUN_DIGEST_STAGE_DIR=/home/admin/perun/target/private-digest-stage \
  cargo test -p perun-adi-core digest_stage -- --nocapture
```

## Remaining bridge

This removes the captured depot and the store-time `DigestInputs` tape from the
new production path. Digest-stage **GP/frame genesis is still explicit**.
After the existing `body_a`, the native digest-entry frame differs at 762
positions on both lineages, so a bridge is required. A stage-local
read-before-write census narrows that bridge to **RCX, RDX, R8, R14, RBP and 32
frame bytes** (`RBP-0x368`, `RBP-0xC0..0xB0`, `RBP-0x68` and `RBP-0x40`);
those required fields do not survive the old `body_a` unchanged, and no initial
depot byte is read by the 149-instruction circuit. Moreover, nine initial
2,546-PC mixer periods repeat exactly, while the tenth diverges after 306
instructions. Output/depot equality is therefore not misreported as a complete
native GP/frame replay.

Pre-planter entry GP/high-heap genesis, this digest-stage bridge, auxiliary
3/23-byte provenance, complete End and clean/live Apple acceptance remain open.
No fully synthetic `ec=0` is claimed by this milestone.

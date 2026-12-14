# Compact digest-stage ABI needs only eight channel words and RBP

Date: 2026-12-14 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Only the existing Android-derived corpus and pure Rust tests were used. No
Windows artifact was used or modified. Production reads no native frame, tape,
Apple image or subprocess.

## Minimal semantic input

Read-before-write analysis of the complete 149-instruction digest stage shows
that it needs only:

- `RCX`, `RDX`, `R8`, `R14` and the `RBP` frame geometry;
- eight bytes at `RBP-0x368` for the encoded depot base;
- sixteen bytes at `RBP-0xC0`, and eight bytes each at `RBP-0x68` and
  `RBP-0x40`.

No initial depot byte is read. These are exactly the existing eight
`DigestInputs` plus RBP: `a8` is loaded from `RBP-0xC0` into R13 later, so it is
not an additional input. The depot base is reconstructed from the first store's
opcode: `depot + 0xA5 - 0xA879896BFA039870`, not copied from a native pointer.

`DigestStageState::from_digest_inputs` initializes every unrelated GP/frame
byte to zero and writes only those required values.
`generate_body_and_digest_from_inputs` then runs the existing mixer and complete
32-store stage without a native stage frame or store-time tape.

## Verification

A hermetic test proves the canonical stage output equals the compact
`generate_digest` formula on an independent vector. The private same-process
gate additionally proves on **2/2 lineages**:

- every required canonical GP and 32 frame bytes equals the native stage entry;
- generated body A and all 32 digest bytes match the full-stage path and CPIM;
- all unrelated state may be zero without changing those outputs.

This supersedes the need to reproduce the 762 differing frame positions noted
in `research-runs/digest-stage-circuit-2026-12-14.md`; only the compact inputs
are semantically relevant.

## Remaining boundary

The eight channel words still need upstream genesis from SPIM/identity/epoch
and mixer stages. This milestone closes their ABI and the complete downstream
circuit, not their provenance. Pre-planter entry GP/high-heap state, auxiliary
3/23-byte fields, complete End and clean/live Apple acceptance remain open. No
fully synthetic `ec=0` is claimed.

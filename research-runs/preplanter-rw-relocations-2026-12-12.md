# Required pre-planter RW words generated from relative relocations

Date: 2026-12-12 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Only Android ELF/relocation metadata and the existing private native corpus were
used. No Windows artifact was used or modified. Production reads neither an ELF
nor a captured RW region and executes no native subprocess.

## Provenance

The combined pre-planter→first-mixer read-before-write set contains **224 RW
bytes**, organized as 28 non-overlapping eight-byte words. Their ELF bytes are
zero, so copying the original file would be incorrect. Every one of the 28
addresses instead has an `R_X86_64_RELATIVE` entry. For both unified lineages and
all ten existing mixer-matrix cases, the runtime value is exactly:

```text
CoreADI_load_base + relocation_addend   (mod 2^64)
```

The values need not point into a mapped image: many are intentionally opaque
CFF values. That does not change their relocation semantics. They remain
per-layout semantic state, not static lookup bytes.

`PrePlanterLayout` now carries `core_adi_base`, and
`preplanter::apply_rw_genesis` writes all 28 words from committed structural
addends. No runtime relocated value is embedded. A unit test uses a non-native
base to prove that the algorithm follows the supplied layout rather than a
captured pointer.

`preplanter::apply_genesis` combines this with the previously closed 52-byte
frame initialization.

## Differential result

The same-process integration gate passes on **2/2 lineages**:

- zero exactly those 224 native RW bytes, regenerate them, and recover the
  complete native `0x5000`-byte RW region byte-for-byte;
- run the generated heap/frame/RW path through the final projected checkpoint
  and reproduce 160/160 body-A bytes;
- zero the **entire** frame and RW region, generate only the required 52+224
  bytes, and still match final registers, heap and depot plus 160/160 body-A
  bytes. Other initial RW bytes are therefore inert for the measured chain.

## Remaining boundaries

Entry GP and the dynamic high-heap words that produce some GP values remain
explicit. In particular, RBX/R12 are read from a dynamic high-heap region and
were not misclassified as static constants. Digest-word genesis, auxiliary
3/23-byte provenance, complete End, native CLI removal and clean/live Apple
acceptance remain open. No fully synthetic `ec=0` is claimed by this milestone.

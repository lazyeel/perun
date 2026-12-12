# All required pre-planter frame bytes are generated from entropy and layout

Date: 2026-12-12 · Branch: `rnd/phase1-standalone-anisette` · Track: C

Only Android `libCoreADI.so`, `libstoreservicescore.so`, Bionic and the
development native/ptrace harness were used. No Windows artifact was used or
modified. Production executes Rust arithmetic and the existing session KDF; it
does not read a native frame, load Bionic or invoke a subprocess.

## Measurement before implementation

The interval after the final F8 store through `0xDD511` contains **254,603
records** and 11,161 unique PCs. Exact periodic runs were identified before any
decomposition, including four `0xA65F0`/`0xA66C0` families, `0xD1284`, `0xD5117`
and the `0xD4…/0xD5…` loop series. No monolithic Start lift was introduced.

A combined read-before-write census from pre-planter entry through the first
mixer read gives the actual initial boundary: **52 frame bytes, 160 heap bytes
and 224 relocated RW bytes**. This is intentionally different from the older
post-planter-only 1,276-frame/96-RW measurement. Android/Bionic call records
were decoded from their own development images; including them did not change
the required-region offsets. Both lineages have the same normalized offsets and
producer RVAs.

The generated 160-byte heap was already closed in
`research-runs/cold-heap-chain-2026-12-06.md`. The 52 frame bytes decompose into
six stores:

| Store | Size | Independent producer |
|---|---:|---|
| `RBP-0x44D0` | 16 | existing `session16_from_entropy` |
| `RBP-0x650` | 8 | zero-extended `0xA0 + 0x78324AC5` |
| `RBP-0x770` | 4 | immediate `0x03D7FB3A` from `0xDC2F7` |
| `RBP-0xE00` | 8 | pointer to the session block at `RBP-0x44D0` |
| `RBP-0x11D8` | 8 | cold allocation result from `malloc(0xA0)` |
| `RBP-0x168` | 8 | per-layout Bionic `malloc` entry |

The allocation scalar is derived from the two opcode constants around the
`0xA0` allocation, not copied from a register snapshot. The allocation result
is the cold heap base in the canonical layout. Pointer values remain explicit
`PrePlanterLayout` inputs because relocation/allocation addresses are not
universal constants. `CANONICAL_ANDROID` describes only the measured no-ASLR
development layout; no native call is made through either pointer.

## Differential result

`preplanter::apply_frame_genesis` writes exactly the six measured segments and
preserves every unrelated byte. The private same-process gate now proves two
properties on **2/2 lineages**:

1. Zero only the 52 native input bytes, regenerate them, and recover the exact
   complete native pre-planter frame. The generated heap and frame then pass
   the established final projected-state checkpoint and 160/160 body-A bytes.
2. Zero the **entire** frame, regenerate only those 52 bytes, and still match
   final registers, heap, depot and relocated RW plus 160/160 body-A bytes.
   Thus every other initial frame byte is inert for the measured chain, not
   silently copied from a capture.

The corpus exporter now takes each controlled 40-byte entropy input explicitly
and stores it `0600` under the private `0700` corpus. Raw entropy, SPIM, CPIM,
register states and native expected heaps are not committed.

Run the combined gate with:

```text
PERUN_COLD_HEAP_CHAIN_DIR=/home/admin/perun/target/private-cold-heap-chain \
  cargo test -p perun-adi-core --test cold_heap_chain -- --nocapture
```

## Remaining boundaries

This closes required pre-planter **frame** genesis, not complete cold Start.
The entry GP file and 224 relocated RW bytes remain explicit semantic inputs;
their necessity/loader genesis is the next boundary. Digest-word genesis,
auxiliary 3/23-byte provenance, complete End, native CLI removal and clean/live
acceptance remain open. No fully synthetic Apple `ec=0` is claimed here.

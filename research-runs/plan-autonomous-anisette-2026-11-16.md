# Final plan — replace the Apple ADI engine with an independent Rust implementation (Android lane)

Date: 2026-11-16 · Branch: `rnd/phase1-standalone-anisette` · Status: active campaign plan

Synthesised from six independent review opinions (2026-11-16) plus the repository's own
audit trail (`anisette-input-provenance-audit-2026-11-10.md`, RESEARCH.md §5.11f–h and the
2026-11-13 strategy correction). Every claim below is anchored to code, a measured RVA/opcode,
or a run already in `research-runs/`.

## 0. What "replace the ADI engine" means, exactly

The Anisette headers are NOT produced by CPIM assembly. The producer is `ADI_OTPRequest`
(`qi864985u0`) running over the persisted state file (`adi.pb`):

| Stage | Export | Dispatch opcodes | Rust status |
|---|---|---|---|
| ProvisioningStart | `rsegvyrt87` | `0x716bd86c` | oracle-anchored assembler (CPIM anatomy, depot unloader, body-A mixer math, digest arithmetic are real; session16, Body B, WeaveFeeds transition, mixer-14 pre-tail, digest word producers, `expand_planter` are not) |
| ProvisioningEnd | `uv5t6nhkui` | `0x0b2b3196` | nothing |
| OTPRequest | `qi864985u0` | `0xcfe0b46a`, `0x3e58e7f9` ×2 | nothing |
| GetLoginCode | `aslgmuibau` | status check | protocol-level only (not needed for tokens) |

Two distinct "autonomies", tracked separately:

- **Warm autonomy (product):** provision once (oracle or Rust), then a pure-Rust
  OTPRequest over `adi.pb` produces `X-Apple-I-MD` / `X-Apple-I-MD-M` forever.
  This is what anisette servers actually need. Does NOT require planter genesis.
- **Cold autonomy (research frontier):** Rust performs the full
  Start→End→OTP cycle from a fresh SPIM and Apple accepts it (`ec=0`).

Both are in scope (the stated goal is full engine replacement); warm-first because it is
the shortest path to a shippable deliverable and is the author's own 2026-11-13 correction.

## 1. Ground truth established on 2026-11-16 (local rig)

The capture rig was rebuilt locally and the full live cycle succeeded on the first run:

- Apple Music 4.9.6 APK (136 MB, sha256 `9aab4e3bfd44b509…`) → 18 x86_64 libs
  (`libCoreADI.so` 1,596,128 B; `libstoreservicescore.so` 2,391,768 B).
- Android x86_64 system image `x86_64-21_r05` → Bionic sysroot (linker64 + 195 libs) via debugfs.
- NDK r27c (`android-ndk-r27c`, clang 18.0.3) builds the harness.
- Apple trust anchors verified against the CI-pinned SHA-256 fingerprints
  (`b0b1730e…`, `63343abf…`).
- Live run: GSA lookup 200 (25,682 B) → startMachineProvisioning 200 (1,109 B) →
  SPIM 347 B → CPIM 276 B (session=1827188078) → finishMachineProvisioning 200 (1,440 B)
  → ptm/tk → ProvisioningEnd rc=0 → `GetLoginCode=0` → OTP minted. Exit 0.

Consequences: captures no longer depend on CI, `ADI_CAPTURE_AGE_RECIPIENT`, or GDB;
the multi-session corpus can be grown locally under the usual privacy rules
(0700 dirs, 0600 files, raw bytes never committed — hashes/sizes only).

## 2. Gate 0 — determinism (blocks everything differential)

Replays with fixed inputs still differ in ~207/276 CPIM bytes while Body B is stable
(run #106/#111 lineage). Only `gettimeofday` was frozen; `getrandom`, `/dev/urandom`,
`clock_gettime`, vDSO, `getpid/gettid`, ASLR and stack junk were not controlled.
Method (from the reviews, adopted as-is):

1. **Full entropy freeze** as a native ptrace tool (NOT gdb — hw-watchpoints crash on
   Bionic, and vDSO never raises syscalls):
   - child spawned with `PTRACE_TRACEME` + `personality(ADDR_NO_RANDOMIZE)`;
   - `getrandom`, `openat(/dev/urandom)` + reads → deterministic stream;
   - `clock_gettime`, `gettimeofday`, `time` → fixed epoch;
   - vDSO pages patched after execve (COW via `PTRACE_POKEDATA`);
   - `getpid/gettid` → fixed values;
   - per-source **hit counters reported** — a zero-hit freeze is not a controlled source.
2. **Bisection per source**: freeze one source at a time; a collapse of CPIM/OTP variance
   identifies the causal input. Reject the hypothesis `session16 = RNG` or confirm it.
3. **Warm seed correctness**: replay seeded with the exact post-End state
   (`adi-state-after-end.bin` + identity), not a mutated `WORK/adi-data` after OTP probes.

Acceptance: on a fixed warm state, N ≥ 5 replays produce byte-identical CPIM (276/276)
AND byte-identical MID (60) / OTP (28). Any residual drift = named uncontrolled source.

## 3. Track A — lift `OTPRequest` (first deliverable)

Smallest surface: warm `adi.pb` (fingerprint-stable across OTP calls per run #121),
outputs 60+28 B, dispatch opcodes known. No planter, no network needed for parity.

1. **Behavioural matrix** (existing `ADI_CAPTURE_DIR` + `ADI_OTP_REPEAT_PROBE`):
   same state × {t+0, +1s, +31s, +62s}, across ≥3 independent warm states, frozen-time
   runs, restored-state reruns. Classify: MID static per provisioning? OTP = f(state,
   time) or f(state, time, counter) or f(state, entropy)? (state fingerprint stability
   already excludes a persisted counter).
2. **Whole-function dynamic trace** of the OTP dispatch region (0xcfe0b46a + 2×0x3e58e7f9):
   batch instruction trace (ip+regs) over the call, then backward def-use from the
   final stores to the 60/28-byte output buffers. Tools: new ptrace batch tracer
   (`tools/adi_step_trace.c`) with a Python def-use analyser; gdb only for spot anchors.
3. **Lift to Rust**: `perun-adi-core/src/state.rs` (adi.pb reader: which bytes are read)
   and `perun-adi-core/src/otp.rs`. Captured registers/memory may be the TEST oracle,
   never the production input.

Acceptance: byte-exact MID(60)+OTP(28) vs native, on ≥3 independent warm states × ≥3
time points, both in-process replays and fresh-process replays. Then a live GSA request
with Rust-generated headers on a state provisioned by the oracle.

## 4. Track B — `ProvisioningEnd` + `adi.pb` format

1. Trace `uv5t6nhkui` (0x0b2b3196) from entry to the state-file write on disk;
   capture which bytes of session/ptm(487)/tk(16)/identity flow into which output bytes.
2. Resolve the `session: u32` returned by Start into the actual internal StartContext
   (the saved handle is NOT the context; take End's real read-set).
3. Rust serializer for the state. Cross-validation both ways:
   - Rust-produced `adi.pb` fed to native OTPRequest → byte-identical MID/OTP;
   - native-produced `adi.pb` fed to Rust OTPRequest → byte-identical.
   A pragmatic note (opinion #6): byte-compatibility with Apple's disk format is useful
   for hybrid testing but the end product only needs Rust-End ⇆ Rust-OTP agreement on a
   versioned own format. Apple disk-format fidelity is NOT a hard requirement.

Acceptance: two-way parity as above, plus load/save round-trip invariance.

## 5. Track C — Start/CPIM genesis (cold autonomy; runs in parallel)

Per-byte GDB reverse is retired as the primary method (traces #95–#111 proved it:
CFF produces many equivalent blocks per logical write and routes per-session). The
replacement is whole-function batch trace + automated def-use lifting over a
multi-SPIM corpus:

1. **Planter genesis** (`expand_planter(spim, identity)`): trace the phase between
   transform entry (0x87554) and the mixer phase (0xE6B54), covering the five known
   writers (`0xE2441`, `0xE2508`, `0xE25C2`, `0xE26AA`, `0xE24C9`) and the fam1 source
   producer `mov [rbp-0x11a8], rcx @0xdd511`. The value-transforms are bijective
   (fam1 x^0x3B, fam2 x^0x67, fam3 (x^1)+0xC7), so permutation structure comes from the
   SOURCE — lift the producer of `[rbp-0x11a8]`, not the per-window relabels. Corpus:
   ≥3 fresh SPIMs × ≥3 identities (explains sparse-vs-256/256 window variance).
   SiMBA/Z3 reduction over the linearised slice (pattern after `tools/transpile_simd.py`).
2. **Six oracle-anchored boundaries to close**, each with its own differential test:
   (a) WeaveFeeds 11-word round transition; (b) mixer-14 pre-tail input (remove the
   `if mixer == 13 { Some(inp.mul) }` tape feed); (c) 8 digest word producers (anchor
   measurement on the eight block stores, not on post-write register snapshots matched
   against reference CPIM sums); (d) session16; (e) Body B (52 B); (f) planter windows.
3. Final form: `generate_cpim(spim, identity, state)` with zero reads of reference
   CPIM, tapes, or captured planter; `selectors()`/`WeaveFeeds` on the production path.

Acceptance: byte-exact CPIM on ≥3 fresh SPIMs not used during formula derivation,
plus a live `finishMachineProvisioning` `ec=0` with a Rust CPIM for a fresh SPIM.

## 6. Track D — integration + live verdict

- API: `perun-adi-core`: `provision(identity) -> state`, `otp(state) -> MID+OTP`;
  CLI `perun anisette` serves headers with NO libCoreADI.so / Bionic / C stand in the
  runtime path (the Bionic oracle remains as an explicitly invoked research tool).
- Live ladder per stage: cold provisioning → fresh-SPIM CPIM accepted (ec=0) →
  Rust End → Rust OTP → a real GSA sign-in consuming the headers.
- Final acceptance run happens in a clean environment where the Apple `.so`s, Bionic
  linker and capture dirs are physically absent.
- Server-side notes that shape the live harness (Oct–Nov 2026): `X-Mme-Client-Info`
  platform must match the ADI platform (Android lane = Android profile);
  `gsd.apple.com` rejects `text/x-xml-plist` (use `text/xml`); `apptokens` developer
  flow has separate platform checks. Not blockers for this lane, but avoid misreading
  edge-403 as a crypto failure.
- CI split: offline golden vectors (committed, from the private corpus, as
  sizes/hashes with raw kept private) as the regression gate; live smoke as an optional
  manual job (rate limits / WAF).

## 7. Standing rules

- Evidence ladder: Observed → Reproduced → Explained → Independently implemented →
  Accepted live. Only the last two count as progress toward the goal.
- No oracle-anchored selection in the product: digest sum-matching, session16/Body B
  copies, mixer-14 tape feeds must die before integration.
- One instrument, one variable: every capture binds library SHA, identity, SPIM,
  state, CPIM, tapes, MID/OTP in the private manifest; public reports carry only
  sizes/hashes/RVAs/opcodes/counts.
- Byte-parity with the oracle ≠ acceptance by Apple. Track the ec/live ladder separately.
- Known traps: Bionic gdb hw-watchpoint crash (use ptrace tools), loader-deadlock
  under held linker-mutex (container restart), two-libc boundary (oracle stays a
  separate process in its own mount namespace), vDSO invisible to syscall tracers.

## 8. Instrumentation built for this plan

- `tools/adi_freeze.c` — native ptrace entropy freezer with per-source hit counters (Gate 0).
- `tools/adi_step_trace.c` + `tools/step_trace_defuse.py` — whole-function batch
  instruction tracer (ip+regs) and offline def-use analyser for Tracks A–C.
- Existing: `adi_lifecycle_trace_gdb.py` (entry/return correlation), JSONL validators,
  `capture_manifest.py` — retained for the capture contract, now driven by local runs.

## 9. Sequencing

| Order | Item | Gate |
|---|---|---|
| 0 | local rig (done 2026-11-16) | live ec=0 |
| 1 | Gate 0 freeze + bisect — **DONE 2026-11-16**, see `research-runs/gate0-determinism-2026-11-16.md` | N≥5 byte-identical warm replays ✅ |
| 2 | Track A: OTP matrix → trace → lift | byte-exact on ≥3 states × ≥3 times |
| 3 | Track B: End trace → state format → lift | two-way parity |
| 4 | Track C: planter genesis → six boundaries | CPIM without reference inputs |
| 5 | Track D: integration + live verdict | GSA sign-in with pure-Rust headers |

Tracks A and B are strictly sequential in verification (A's read-set maps the state
format B must write). Track C proceeds in parallel against its own criteria.

---

## 10. Status and corrections — 2026-11-21 (measured, not re-planned)

This section supersedes any earlier row it contradicts. It is a status report on the
plan as written, not a new plan. Measurements are by replay of `gcore` checkpoints
on the Android `libCoreADI.so` oracle in Unicorn, plus direct inspection of
`crates/perun-adi-core` and `crates/perun-adi-bionic`. The plan text above is left
intact so the delta is auditable.

### Tracks, against evidence

| Plan item | Plan said | Measured now |
|---|---|---|
| Gate 0 | done | done (N=5 warm replays byte-identical; MID=f(state), OTP=f(state, epoch), 60 s quantum, entropy reads dead). |
| Track A, `OTPRequest` | "closed" (RESEARCH 2026-11-18) | **Not closed as specified.** §3.3 asks for `state.rs` + `otp.rs`; there is no `otp.rs`. What exists is `warmvm.rs`, an interpreter for a lifted IR of one captured execution, with libc call-site replays and 4.79 MiB of memory seeds. That is a trace verifier, not a generator. Its `otp()` only reads VM memory at `otp_addr`; I verified the OTP bytes are *not* pre-seeded there (`pre_seeded_equals_native=False` on all five cases), so the VM does compute them, but the computation is a transcription of the recorded stream, not an independent algorithm. |
| Track B, `ProvisioningEnd` + format | measured | `state.rs` implements the PERUNST v1 container and the Apple codec. There is **no Rust ProvisioningEnd** (`fp_dh_38fa04bb` is not lifted), so §4.3's two-way parity cannot be run yet. |
| Track C, Start/CPIM genesis | six boundaries open | SPIM anatomy and the Body B splice are closed. `session16` is entropy-derived but its KDF is not identified, so it is not implementable. The digest is assembled by comparing candidate words against the reference CPIM (oracle-anchored selection). The planter *window law* is now closed; the *producer* is not. |
| Track D, integration + live | live ladder | `perun adi-android headers` spawns `sudo unshare -m --propagation private` + the native `adi_native` with Apple's own libraries. §6's acceptance (clean env with no Apple `.so`, Bionic or capture dirs) therefore cannot be demonstrated today. |

### Corrections to specific lines

1. **§5.1, the value-transform model is wrong and must be rewritten.** It reads
   "the value-transforms are bijective (fam1 x^0x3B, fam2 x^0x67, fam3 (x^1)+0xC7), so
   permutation structure comes from the SOURCE — lift the producer of `[rbp-0x11a8]`,
   not the per-window relabels".
   On seven captured lineages every canonical window is exactly
   `w[i] = c ^ XOR_{k : bit k of i set} basis[k]`, with basis bytes of GF(2) rank 8.
   So a window is a full affine map with **eight** basis bytes, not a constant XOR
   relabel, and `w[i] = i ^ K` does not hold anywhere: the basis is *not* powers of two
   on any of A1, A2, B, C, D, E, F. The named constants also mismatch measurement:
   fam2's constant is `0x07`, not `0x67`; fam3's is `0x39`, not `(x^1)+0xC7`.
   The inference "permutation structure comes from the source" is backwards: replaying
   random arenas keeps the same affine law with the same constants but drops the basis
   below rank 8, and the tables then repeat. **Bijectivity is a property of the basis,
   not of the source.** The `[rbp-0x11a8]` producer is not the source of the windows:
   at the checkpointed instruction `0xDD511` (`mov [rbp-0x11a8], rcx`) the slot holds
   `0xd`, while the measured input is a 240-byte arena in `libCoreADI+0x19B600`.
2. **§5.1, the corpus design answers a non-question.** "≥3 fresh SPIMs × ≥3 identities
   (explains sparse-vs-256/256 window variance)". The sparse snapshots are the *pre-loop*
   dumps: at `0xDD511` the windows at `+0xC50`, `+0xD60`, `+0x1280`, `+0x1390`, `+0x1A00`
   are all zero and are trivially affine. Sample only after the loop tail `0xE26DE`.
   Identity is also not an input to this stage: the read census shows the stage reads
   the arena (240 bytes), its own frame (16 bytes) and static image tables, with zero
   reads of any identity buffer, and `arena == SPIM[8:248]` byte for byte.
3. **Window count.** "four 256-byte windows" / "five known writers" is stale. Seven
   windows are written by one-byte stores inside a single 256-iteration loop
   (`0xE1F74..0xE26DE`): the five canonical affine ones plus two extras. The fifth
   window at `+0x1F30` is therefore *proven canonical* by mechanism, which retires the
   earlier "a fifth S-box candidate, not a proven fifth member" note. Both extras are
   complete permutations on every capture and never obey the affine law.
4. **§3.3 names a file that does not exist.** There is no `crates/perun-adi-core/src/otp.rs`.
5. **§5.3's acceptance is not met.** `generate_body_from_tapes` still requires
   `zone26_tape.txt`, `pair_wp_words.txt`, `live_prov_out.bin`, and `pair_depot.bin`;
   `generate_digest_from_tapes` still selects candidates by matching the reference CPIM
   (oracle-anchored); `assemble_cpim_from_oracle_capture` still copies session16 and
   Body B from the reference CPIM. So "zero reads of reference CPIM, tapes, or captured
   planter" is not achieved.
6. **§7's standing rule is currently violated in code.** Digest sum-matching against
   the reference CPIM is still in `digest.rs`; session16 and Body B are still copied in
   `OracleCaptureInputs`; and `if mixer == 13 { Some(inp.mul) }` is still present at five
   sites in `body_a.rs` (lines 160, 472, 1054, 1302, 1520). Either those lines change or
   the plan must say plainly that integration has not started.
7. **§8 lists an instrument that is not in the repo.** `tools/adi_step_trace.c` is absent
   (only `step_trace_defuse.py` is present). Either it is restored or removed from the list.
8. **§6's CI split has no committed golden vectors.** The golden-vector regression gate
   named in §6 does not exist yet: the corpus-consuming tests are env-gated and skip in
   CI. That is also how `matrix3.rs` was able to fail on every run from `fb713f7` to
   `0ec829f`/`8a93d9a` before being fixed at `9010444`.

### What actually closed since the plan

- The arena slice is exact: `arena = SPIM[8:248]`, 240/240 across A1/A2/C/D, and only
  `arena[160:240]` reaches the windows (all 160 prefix bytes individually inert).
- The stage is a fixed straight-line circuit: 171 016 instructions, identical `RBP`/`RSP`,
  1852 frame stores and one SHA-256 of the executed PC sequence, identical for the real
  arena and for unrelated random arenas. The earlier reading of `0xDD946` as an S-box
  round is withdrawn: it sits inside the CFF dispatcher.
- The schedule is read back, not dead: 16 dword loads at `0xE0C1F..0xE117D` consume
  `schedule[0xB0..0xF0)`. Patching that slice moves 51 of 63 canonical parameters;
  patching `schedule[0x00..0xB0)` moves none.
- The cross-block coupling is one byte at `p ^ 3`, affine at 16/16 positions, with a
  linear part that depends only on `q % 4` and is identical across blocks, lineages and
  random contexts (four rank-8 tables). Only the affine constant varies with context.
- The canonical window law is closed: nine bytes per window, rank 8 on all seven
  captures, with a byte-exact `Window::from_params` round trip. `Params`,
  `Window::params`, `PlanterWindows::canonical_params` and `canonical_basis_ranks` are
  in the crate and gated by the corpus test.

### Remaining queue, in plan order

1. The fifteen round maps `R_b` that turn an arena block into a schedule block, i.e.
   `arena[160:240]` (80 bytes) → the 64 live bytes at `planter+0x18D0`. Everything after
   them is closed. This is the whole of the planter genesis still open.
2. Decide what Track A is: keep `warmvm` as a named trace verifier, or write `otp.rs`.
   Right now there is no Rust OTP implementation to validate.
3. Rust `ProvisioningEnd` serializer, then the Rust-End ⇄ Rust-OTP parity gate.
4. Track D's real acceptance: a run whose process contains no `libCoreADI.so`, no Bionic
   linker and no capture directory. The current CLI cannot pass it.
5. Restore or delete `tools/adi_step_trace.c`, and add the committed golden vectors §6
   calls for, so that a green CI run stops meaning "all parity checks skipped".

---

## 11. Planter implementation closed — 2026-11-22

The planter item in §10's Track-C row and item 1 of its remaining queue is now
**done**. `expand_planter(spim) -> Result<PlanterWindows, PlanterError>` is a
pure-Rust function in `perun-adi-core`; it takes no identity and reads no native
image, capture, clock or external state. `schedule_from_arena` and
`window_tables_from_arena` expose the intermediate boundaries for differential
tests and for synthetic, possibly non-permutation outputs.

The implementation is generated by `tools/transpile_planter.py` from the Android
oracle's executed streams (development only). It transcribes 3,092 shared-round
instructions, 1,138 setup instructions and one 479-instruction window body;
unsupported semantics fail generation. The production files contain no Apple
machine code, ELF, Bionic or capture dependency. Static, non-executable lookup
tables are Rust arrays. The original CFF dispatch is represented by structured
Rust control flow only where the executed successor was measured invariant.

Verification changes the §10 status as follows:

* schedule: byte-exact on A1/A2/B/C/D/E/F, 240/240 for every case;
* full expansion: byte-exact on all seven windows for every case, including both
  non-affine extras (12,544 window bytes total, zero differences);
* committed CI: three synthetic schedule SHA-256 vectors and three synthetic
  concatenated-seven-window SHA-256 vectors run without the private corpus;
* private inputs: the seven SPIM links and captures remain local `0600/0700` and
  are not committed.

This also corrects §10's shorthand "everything after them is closed": the tail
had a measured law but no producer implementation. It is now transcribed too,
so there is no remaining planter `R_b` or schedule-to-window task. The rest of
§10's queue is unchanged: independent OTP, Rust `ProvisioningEnd`, removal of
oracle-anchored CPIM/digest inputs, Track-D clean execution, and broader golden
coverage are still open. The planter goldens satisfy §6 for this component, not
for the whole ADI/Anisette corpus.

---

## 12. `session16` measured producer status — 2026-11-22

Track C's `session16` item is now decomposed but **not closed**. Full formulas,
validation counts and open gates are in `research-runs/session16-kdf-2026-11-22.md`.
The raw entropy/session artifacts remain local `0600/0700`.

* The final sixteen-store loop is isolated and byte-exact. It uses 83,566 dynamic
  instructions but only 457 unique PCs. Its entire input is the generated
  624-word state page plus `R14`, established by two-way transplantation.
* The 40-byte entropy draw initializes Bionic `arc4random`: ChaCha20 with a
  32-byte key and 8-byte IV, 1,024-byte buffer, reinitialization from its first
  40 bytes, and LE words from offset 40. The initial and next three native
  returns match this construction exactly on the sequential controlled draw.
* The 624-word MT19937-shaped initializer is measured, not guessed from standard
  KDFs. The exact initial recurrence matches 624/624 words; the 624-iteration
  first mix and 623-iteration second mix match all 50 captured snapshots each.
  The second loop preserves `i=2` from the first loop's wrap. The formulas and
  buffer-update masks are committed in the note.
* Plain digest/`init_by_array`/`seed_seq` candidates are rejected. The twist now
  reproduces the native post-twist state **on all 624 words** for the sequential
  draw; all first/second-loop stores and the final store match too. Exact opcode
  and matrix corrections are in `session16-kdf-2026-11-22.md` § 7.
* Output is still not closed: post-XOR `R14` is not reproduced at the session
  checkpoint from the same replay, held-out final-word parity/`y` state remains
  to be proven, and the fourth key-buffer slot is still open. No `session16.rs`
  or CPIM autonomy is claimed.

Next: reconcile replay/output and final-word parity on held-out draws, close the
fourth slot, implement `session16_from_entropy([u8;40])` in pure Rust with
hash-only CI goldens, then return to WeaveFeeds, mixer-14 and the eight digest
words. Track A's independent OTP and Track B's Rust `ProvisioningEnd` remain
open as stated in §10.

---

## 13. `session16` key/output reconciliation — later 2026-11-22

Two items marked open in §12 are now resolved, with the evidence boundary kept
explicit:

* The fourth key slot is `B(out1)`; the full native order is seed `A(out0)` and key
  `[B(out4), B(out2), B(out3), B(out1)]`. The pure-Rust `session.rs` implements
  the measured ChaCha/`arc4random` and seed/key component, including RFC and
  hash-only tests. It is not yet the complete `session16` generator.
* Correctly selected native twist-start checkpoints now replay through all sixteen
  session stores byte-exactly on sequential and `0xA5` (102,025 instructions, 457
  unique PCs each). The former post-XOR `R14` mismatch was an invocation-boundary
  error, not an additional missing output transform.

Track C is still open: the compact formula must work from raw entropy without a
captured twist checkpoint, including repeated-twist final-word behavior, matrix
parity and cursor state, then pass held-out `0x11`/`0x22`. Only after that gate
may `session16_from_entropy([u8;40])` replace the copied CPIM field. The remaining
queue is otherwise unchanged: WeaveFeeds, mixer-14, eight digest-word producers,
Rust `ProvisioningEnd`, independent OTP, and clean-environment integration.

---

## 14. Track C `session16` component closed — final 2026-11-22

The `session16` item is now **independently implemented**:
`session16_from_entropy([u8;40]) -> [u8;16]` in `perun-adi-core/src/session.rs`.
It has no production capture/native dependency. The final model contains:

* the entropy/ChaCha seed and four-word key schedule;
* 32 exact rounds of the first twist family (624/624 on every measured round);
* the `0xA65F9` family with general old-final-word upper/new-first-word parity,
  the executed final add and exact non-textbook temper MBA;
* the **120-byte predecessor** whose nonzero-advance rule derives the 31/32 (and
  potentially later) session boundary instead of accepting a captured count;
* the same nonzero-advance session output, including the measured 17-store/five-
  word reverse-sequential case and immediate termination at destination zero.

Acceptance for this component: 12/12 distinct native inputs and 13/13 captures
match byte-for-byte, including held-out `0x11`/`0x22`, both predecessor lengths
and both session store counts. Public CI uses twelve SHA-256-only goldens;
`PERUN_SESSION16_DIR` enables a separate full-byte private gate (12/12 green).
Workspace tests and Clippy are green. See `session16-kdf-2026-11-22.md` § 9.

This changes only the Track-C `session16` row. CPIM integration has not yet
consumed the function, and `OracleCaptureInputs` still represents the old copied
boundary. Next in Track C: WeaveFeeds, mixer-14 and the eight digest-word
producers, then zero-reference CPIM integration. Track A's independent OTP,
Track B's Rust `ProvisioningEnd` and Track D's clean-environment run remain open.

---

## 15. Mixer 14 shortcut removed — 2026-11-23

The mixer-14 item is now closed. The executed pre-tail formula is
`v = planter_1A00[x] ^ 0x8D`, `mul = low8(v²)`, followed by the ordinary lane-B
zone tail and `0xF2`. The legacy tape selector is `DH ^ 0x5D`, so no finalized
output byte is consumed. `mixer14_inputs` implements the boundary and all five
`Some(inp.mul)` exceptions have been removed from production and tests.

Verification: native pre-tail parity 10/10, private Rust differential gate 10/10,
hermetic synthetic unit test, workspace tests and Clippy green. The next Track-C
item is the WeaveFeeds transition. It is measured as one identical 2,546-PC
circuit per round on sequential and `0xA5` (624 reads, 86 writes, all 160 mixer
stores observed), but is not yet implemented. Digest-word producers and full
CPIM integration remain open; Tracks A/B/D are unchanged.

---

## 16. Digest answer-side oracle removed — 2026-11-24

The digest resolver no longer selects words by matching reference CPIM sums.
Three depot watchpoints yielded 24 real write events on each of sequential and
`0xA5`. Eight named post-store RIP/register pairs now construct `DigestInputs`
directly (`0xFBDFB/RCX`, `0xFBE18/W8`, `0xFBEC2/W6`, `0xFBF12/W2`,
`0xFBF85/W1`, `0xFBFFE/W3`, `0xFC044/W5`, `0xFC110/W4`).

`generate_digest_from_tapes` reads only the store-time tape, never the reference
CPIM. The old candidate loops were removed from production and ignored tests;
`read_paired_cpim` is test-only. Both captures pass 32/32 digest bytes, and the
new private gate passes 2/2. Synthetic fail-closed tests, workspace tests and
Clippy are green.

This closes the answer-side selection issue, not upstream SPIM/entropy genesis of
the digest state. WeaveFeeds and the initial mixer key-state are still required
before zero-reference CPIM integration. Tracks A/B/D are unchanged.

---

## 17. WeaveFeeds round circuit closed — 2026-11-24

The WeaveFeeds transition is now implemented in pure Rust as
`mixer::body_a(&mut MixerState) -> [u8;160]`. Sequential and `0xA5` execute one
identical 2,546-PC straight-line circuit per round, with two CFF jumps and no
calls/libc. `tools/transpile_mixer.py` validates both streams and ten static data
pages, then emits exact arithmetic and read-only arrays. It does not emit Apple
machine code, an image or capture reads.

The full private gate passes 2/2 inputs and 160/160 body-A bytes on each, covering
all ten rounds and all sixteen 16-byte heap blocks. Workspace tests and Clippy
are green. This is a generic algorithm over `MixerState`, not a CPIM playback or
answer-side candidate lookup.

The remaining Track-C boundary is the **genesis of `MixerState`** from
SPIM/entropy: 16 registers, the 0x6000-byte frame/key/planter state and 160 heap
bytes. The circuit takes that state explicitly, so it must not be mistaken for a
complete SPIM-only CPIM generator. M14, session16 and digest store-time selection
are already closed. Next: initial mixer genesis and zero-reference integration;
Tracks A/B/D remain open.

---

## 18. Capture-free CPIM over semantic state — 2026-11-24

`start::generate_cpim_from_state(StartInputs)` now produces the complete 276-byte
CPIM from a validated SPIM, 40-byte entropy draw, `MixerState` and
`DigestInputs`. It computes session16, all 160 body-A bytes and the 32-byte
digest, then splices Body B from SPIM. No reference CPIM, depot, zone/mixer tape,
Apple image or native process is read on the generation path.

The new same-run corpus proves **276/276 bytes on sequential and `0xA5`. An
initial 32-byte mismatch was a test-lineage error (mixer and digest captured in
different runs), corrected by atomically capturing core + watchpoints + CPIM.
Workspace tests and Clippy are green.

This completes the capture-free integration over explicit semantic state, not
its cold genesis. Remaining Track C: produce `MixerState` and the subsequent
digest state from SPIM/entropy. Rust `ProvisioningEnd`, independent OTP and
Track-D clean-environment acceptance remain open.

---

## 19. Track A independent warm OTP implemented — 2026-11-24

`otp::run_otp` now executes the warm path without reading a trace or replaying a
callee's recorded register state. The 92 external calls reduce to seven semantic
operations: malloc/free, `lstat`, frozen `gettimeofday`, and three pthread rwlock
functions (four more PLT entries are aliases). A deterministic arena preserves
memory, Bionic's exact stat layout is written from real metadata, epoch is an
explicit input, and rwlocks return zero.

The independent gate passed **5/5 epochs** with no `otp-trace.bin` or recorded
callee state, and now also passes two additional same-run post-End states at a
shared epoch: **7/7 states** total. Their first bundles exposed a shifted heap
capture (`0x7ffff7890000` instead of the declared `0x7ffff77ff000` arena), which
overlapped CoreADI RW state; recapturing the correct range required no OTP code
change. The lifter now rejects inconsistent overlapping seeds. Workspace tests
and Clippy are green. This supersedes `warmvm`'s trace-verifier boundary and
supplies the requested independent `otp.rs`.

Remaining Track-B/product work: construct the semantic warm state from the own
provisioning record and implement `ProvisioningEnd`, then prove Rust-End ⇄
Rust-OTP and clean acceptance. Cold `MixerState` genesis and the native CLI
subprocess remain open.

---

## 20. Track B 34-block circuit implemented — 2026-11-25

`end_tail::transform_tail` is an independent pure-Rust implementation of one
3,370-instruction block circuit, executed 34 times and verified at 544/544 bytes
on two independent states. It has no capture/native dependency; nine static
non-executable pages are its only tables. `TailState` explicitly separates
intermediate-state genesis from this completed arithmetic boundary.

Same-run offline Start→End captures reproduce CPIM/session and native state
without network access. They also correct the old serializer interpretation:
`0x170de0` produces `state[0x35..0x255)`, `0x149170` changes the next sixteen
bytes, and a 1,570-record tail changes the final four. Relocated RW bytes are
semantic state, not static ELF contents. `provisioned-at.bin` now round-trips
through the PERUNST capture CLI. Details and remaining boundaries are in
`research-runs/end-tail-circuit-2026-11-25.md`.

This is not yet full `ProvisioningEnd`. Next: derive the intermediate 544+16
bytes, close the earlier 0x35-byte header and 16+4-byte trailer, then integrate
End with the own warm-state loader and Rust OTP. Track C/D remain unchanged.

---

## 21. Track B pre-tail circuit implemented — 2026-11-25

`end_pretail::transform_pretail` closes the producer preceding the 34-block
circuit. It executes 137 arithmetic instructions 543 times plus the final
one-byte store, uses one static lookup page, and passes 2/2 independent states
at 544/544 bytes each. Source and destination are separate 544-byte regions;
the final store boundary prevents an out-of-range read instead of hiding it.

Both pre-tail and tail are now independently implemented and verified. Their
initial semantic/key/frame states are still explicit inputs, so full End is not
claimed. Next: derive those states from provisioning inputs, close the earlier
0x35-byte header and 16+4-byte trailer, then prove End → own state → OTP.

---

## 22. Warm executor is independent of trace schedules — 2026-11-25

`otp::run_otp` now intercepts ABI calls by current RIP and stops at the wrapper
return address read from the initial stack. It no longer consumes recorded
`rec_call`/`rec_ret`, `stop_rec`, stub states or libc memory deltas. The gate
clears those fields and zeroes the bundle's expected OTP before execution;
7/7 states still match. This removes the trace-schedule dependency from the
future own warm-state loader, but does not itself implement that loader or End.

---

## 23. Source-generation component — 2026-11-26

`end_source60::transform_source60` implements a 42-instruction source circuit
as 59 iterations plus the final measured store, verified at 60/60 bytes on two
independent states. The shared generator now supports all three layouts and
their exact final-store boundaries. A separate producer is a direct 384-byte
copy, while `0xcddf5` reduces to an indexed XOR of four sources.

Source-generation is therefore being decomposed into small algorithms rather
than a monolithic `vdfut768ig` lift. Full End still requires the remaining
source stages, initial semantic states, the 16-byte tag, and integration with
the own record and warm OTP.

---

## 24. Linked source-32 circuits — 2026-11-26

`end_source32a` (53 instructions) and `end_source32b` (156) each run 31
circuits plus the final measured store and match 32/32 bytes on two states. The
integration gate additionally proves A → B on both inputs. The generator now
handles parent frames above RBP and collects lookup pages across all repeated
circuits, while emitting only one core per stage. All previous gates and the
full workspace test suite remain green.

---

## 25. Third source-32 stage and the 64-round tag boundary — later 2026-11-26

`end_source32c` closes the third linked 32-byte stage: a 3,416-instruction
pass, a 20-instruction bridge and a second pass match 32/32 bytes on two
states, with B → C integration verified. The sixteen producer PCs are byte
stores executed twice each, not sixteen two-byte stores. `movabs` and
width-limited `rol` joined the strict emitter. A shared census correction no
longer treats LEA as a memory read: all six End table modules were regenerated
without executable-text pages, and generation rejects static pages outside the
read-only image region. Every differential gate stayed green.

The following 16-byte tag stage now has an exact sub-boundary as well: records
12,060..32,604 of `0x149170` are a 64 × 321-instruction SSE circuit producing
two 1,024-byte heap buffers. `end_tag_round` now implements this subcircuit and
passes **2/2 states with 2 × 1,024/1,024 bytes each** (2026-11-27). Its exact
entry is `0x156780`; a capture three instructions later was rejected. Portable
SSE helpers, six read-only pages and twelve sparse page-zero ranges are enough,
with no ELF header, executable image or production capture dependency.

The final serializer is also independent now: `end_tagfinal` implements the
432-instruction block at `0x16b72a..0x16bded` and passes **2/2 states at 16/16
bytes**. Full same-run traces with record-indexed dumps supplied its semantic
input after a late breakpoint changed the CFF route. The prefix and unique
middle suffix connecting the two implemented components remain open, and no
standard hash primitive is claimed. Full End, record-to-warm-state loading and
clean acceptance are still unclosed.

---

## 26. Fixed header and the middle-suffix measurement — 2026-11-27

`end_header` closes the earlier 0x35-byte boundary as a fixed structural prefix:
**185/185 valid post-End snapshots** agree, a private two-state gate and a
hermetic SHA-256 test are green. No provisioning-input copies are involved.

A backward register/flag/dynamic-memory slice from the final tag to the SSE-loop
boundary retained **18,573 of 19,190 instructions**. This rejects global def-use
as a useful shortcut for the remaining middle suffix. It must be decomposed by
semantic stages; a nearly monolithic lift is not accepted as a small circuit.
Full End, initial-state genesis, record-to-warm-state loading and clean
acceptance remain open.

---

## 27. First middle-tag checkpoint stage — later 2026-11-27

`end_tag_middle0` implements 204 straight-line instructions after the repeated
tag circuit and matches complete checkpoint states on two runs. A same-process
three-checkpoint gate proves **tag_round → middle0** with full GP/XMM/frame/heap/
RW equality on both inputs. The generic `transpile_end_middle.py` now supports
record-bounded stages; the round frame is 0x700 to cover `RBP-0x6a8`.

This is the first semantic decomposition result inside the middle suffix, not a
complete tag or End. Subsequent stages, final-four provenance, initial-state
genesis and clean acceptance remain open.

---

## 28. Second middle-tag checkpoint stage — 2026-11-28

`end_tag_middle1` implements the next 288 masked/shift instructions and matches
complete checkpoint states on two runs. A same-process four-checkpoint gate now
proves **tag_round → middle0 → middle1** with full register and memory equality
on both inputs. The remaining middle stages, final-four provenance, state
genesis and clean acceptance are still open.

---

## 29. Final-four producer closed — 2026-11-28

`end_final4` implements **28 instructions × 20 iterations** and matches complete
checkpoint state on two runs. All 20 output bytes match, and bytes 16..19 equal
the native final word. The true producer is `0xb7e6b`; the earlier `0xb618d` and
`0xb75xx` stages are precursors and are not used for this result.

Full-gap same-process captures established the interval and corrected the
`dump-rec=N` → file-record-N+1 boundary. Remaining work is the rest of the middle
tag suffix, initial semantic-state genesis, full End assembly, own warm-state
loading and clean acceptance.

---

## 30. Complete tag chain closed — 2026-11-28

The remaining middle interval has **18,266 unique PCs in 18,266 records** and
no calls/jumps or repeated-period candidates. It is flat CFF, so it is
implemented as two large stages: `middle2` (4,516 instructions) and `middle3`
(13,750). The complete **tag_round → middle0 → middle1 → middle2 → middle3 →
tagfinal** chain matches **2/2 states and 16/16 final bytes**, closing
`0x149170`.

Generated 512-instruction Rust functions bound stack frames without changing
semantic boundaries; boxed test states avoid any special stack setting.
Remaining priorities are own warm-state construction, cold MixerState genesis
from SPIM/entropy, and initial End-state derivation from provisioning inputs.

---

## 31. Compact WarmState and PERUNST round-trip — 2026-11-28

`warm::WarmState` plus optional PERUNST tag 8 now passes **7/7 states** through
`seal → open → run_otp`, without full heap/RW dumps, a native state file or a
trace schedule. The shared static layout has 49,079 nonzero bytes in 3,674
non-executable ranges; per-state input is the entry register file, a 384-byte
direct-copy source and optional 32/3/23-byte fields.

This closes the compact constructor, not its full End genesis or clean
acceptance. Details and measurements are in
`research-runs/warm-state-compact-2026-11-28.md`.

---

## 32. Post-planter MixerState circuit closed — 2026-11-29

The 230,295-record suffix after the final planter tail decomposes into **130 +
759×159 + 581 + 415×256 + 2,662 instructions**. Both independent inputs execute
identical PCs and all repeated periods are verified across every iteration.
`mixer_genesis::transform_post_planter` matches complete semantic state at all
five stage boundaries on **2/2 inputs**; its resulting `MixerState` feeds the
existing ten-round mixer and reproduces **160/160 body-A bytes per input**.

The measured genesis heap is a 16-byte header plus the old 160-byte mixer heap.
The final checkpoint excludes the first mixer instruction, and all six states
per input come from one process. Production contains only arithmetic and
actual-read non-executable lookup pages, not an Apple image, capture reads or a
native subprocess.

This is the complete **post-planter transform over an explicit initial state**,
not yet cold SPIM/entropy-only state genesis. Next are construction of that
initial state, subsequent digest-state genesis, and a synthetic Apple `ec=0`
gate. Details are in `research-runs/mixer-genesis-circuit-2026-11-29.md`.

---

## 33. Planter linked to MixerState without a post-planter oracle — 2026-11-29

`mixer_genesis::transform_from_pre_planter` now executes **pre-planter state +
SPIM → planter → five genesis stages → MixerState → body-A** in pure Rust. The
linked gate passes **2/2 inputs and 160/160 body-A bytes per input**, while the
original five-stage full-checkpoint gate remains green on both native ptrace
and canonical-core chains. No native post-planter checkpoint is consumed on the
linked path.

Read-before-write census reduced the suffix input to **1,276 frame + 160 heap +
96 RW bytes** at identical offsets on both inputs. Full-state planter execution
preserves the additional 256-byte table at `planter+0x2980` and the measured
prologue marker derived from opcode immediate + canonical depot return. Sixty-
five external-call scratch bytes outside the suffix initial-read set remain
explicitly unreconstructed; the gate rejects every other frame difference.

This removes the post-planter oracle boundary, not the explicit pre-planter
state or digest-state boundary. Details are in
`research-runs/mixer-pre-planter-link-2026-11-29.md`.

---

## 34. Thirteen-input MixerState matrix and attribution — 2026-11-30

Ten native cases (six controlled-entropy inputs and four independent network
SPIM+identity pairs) plus three extreme arena replays all execute the same
**401,312-record PC stream**. Full and per-stage RVA SHA-256 values match with
no divergent instruction. Both Rust paths and the ten-round mixer pass on the
same inputs: complete post-planter state on 10/10, documented pre-planter
projection on 13/13, and **160/160 body-A bytes on 13/13**. This is a strong
hidden-branch gate for the measured classes, not a universal-input proof.

A normalized identity/epoch trio has zero required-frame/RW/register changes.
`identity[0] ^= 1` changes exactly **20 heap bytes `0x48..0x5b`**; `epoch+3600`
changes exactly **2 heap bytes `0x8e..0x8f`**. CPIM section diffs match the
known attribution matrix. These slots are now the focused cold-state boundary.

Next are the same PC matrix for End `middle2/middle3`, heap-slot generation and
Warm field write-provenance. Warm tag-8 source32 is `end_source32a` input, not
A→B→C output. Details are in
`research-runs/mixer-validation-matrix-2026-11-30.md`.

---

## 35. End middle2/middle3 hidden-branch matrix — 2026-12-01

Five independent native provisioning lineages and seven post-validation
semantic-state mutations now execute identical PCs through the tag interval.
Including the required replay baseline, **13/13 streams** have no divergent
instruction and matching full/per-stage hashes. Complete Rust middle2+middle3
checkpoint parity passes on all five native and all eight replay bundles.

The replay first proves all **51,362 native PCs**, then applies single-bit,
tag-zero/FF and full-page zero/FF/PRNG mutations. These are explicitly CFF
robustness inputs, not successful Apple provisioning. Raw PTM/TK and other
wrapper-rejected variants are excluded rather than misreported as branches.
This closes the measured two-input hidden-branch concern, not End state genesis.

Details are in `research-runs/end-validation-matrix-2026-12-01.md`. Next are
Warm field write-provenance and cold heap-slot generation.

---

## 36. Warm entry ABI canonicalized; source provenance narrowed — 2026-12-01

Independent zeroing of every entry GP/XMM on all seven states shows that only
**RCX, RDX, RSI, RDI, RSP and R8** are required: the four OTP output arguments,
DS_ID and stack context. All other GP values and all sixteen XMM registers can
be zeroed without changing OTP. `WarmState::to_case_bundle` now canonicalizes
them while PERUNST v1 preserves the original entry file losslessly; the full
**7/7 seal→open→run_otp** gate remains green. Entry GP/XMM is therefore loader
ABI, not an End secret.

Hardware provenance confirms that tag-8 source32 is consumed by
`end_source32a`, not produced by A→B→C. The 384-byte source is generated by
measured write sites beginning at `0xFA1DA` and copied by `0xFEA44/0xFEA6E`;
its address is allocator-dependent. The first observed writer reads CoreADI RVA
`0x167D3` and writes source offset 3. These are the next small circuit targets,
not a completed WarmState genesis. No Windows artifact was used as an oracle.

Details are in `research-runs/warm-entry-and-provenance-2026-12-01.md`.

---

## 37. Original 384-byte warm-source producer closed — 2026-12-04

The source generator decomposes into **23 × 9,511 + 582 instructions**, stopping
immediately after `0xFA817` and before `0xFA81B`. Two Android lineages execute
identical PCs through the final boundary. All 384 destination bytes are written
and none is read; six earlier missing watch events were unchanged-value stores,
not skipped control flow.

The explicit input is a GP file, a 3,072-byte frame, ten per-case RW words and
368 PTM bytes (`PTM[0x28..0x198]`). Actual-read non-executable lookup data uses
13 static pages. Generated Rust contains no Apple image, capture read, expected
output or native subprocess.

Canonical replay proves every native PC and native final semantic state before
exporting 25 same-process checkpoints per lineage. Rust matches all **2 × 25**
GP/frame/source checkpoints and also passes a zero-initialized source-workspace
run on both lineages. The result independently matches same-run `source384.bin`.

The original 384-byte buffer is not itself `WarmState.direct_copy`; the warm
consumer uses a shifted window beginning four bytes later. The initially
inferred post-copy transformation was based on cross-process stack geometries
and is withdrawn. Details are in `research-runs/warm-source-circuit-2026-12-04.md`
and the correction in §38.

---

## 38. Generated direct copy reaches Rust OTP — 2026-12-06

Same-process effective addresses prove `direct_copy = source[4..388]`, with no
arithmetic post-copy transformation. The copy has a 32-PC period, changes only
its final dispatch and performs no later destination writes. The producer is
extended through **24 × 9,511 + 479 instructions**, stopping after `0xFA6B9`
and before `0xFA6C1`. Thirteen stores into a 16-byte scratch tail are preserved;
only its first four bytes enter the direct window.

Both lineages match all **26 direct checkpoints**, native GP/frame/source/tail
state and the same-process `0xCEA39` direct buffer. Zero-initialized source+tail
runs reproduce both native direct values. The original **2 × 25** source gate
remains green, and development record-window tracing avoids a monolithic trace.

For `tb-end1`, replacing the captured field with `generate_warm_direct_copy`
now passes **PERUNST seal → open → run_otp** with native OTP equality and no
captured direct bytes or native `adi.pb`. Initial pre-loop state genesis,
source32/auxiliary provenance, complete End and clean/live acceptance remain
open. Details are in `research-runs/warm-direct-copy-2026-12-06.md`.

---

## 39. Start source-32 stages closed on two lineages — 2026-12-06

`rsegvyrt87` produces the 32-byte warm field during Start. Its measured circuit
decomposes into **185×31+1**, **3,153+402** and **51×31+1** GP instructions,
with exact final-store boundaries and identical aligned PCs on two lineages.
The source buffer links initial → two-pass → final on both. Full GP/frame/
low+high-heap/RW/source checkpoints pass, and the initial stage also passes with
a zero source workspace. Static lookup requirements are 1, 9 and 3 pages.

New `--dump-pc=PC:OCCURRENCE:ADDR:SIZE:TAG` instrumentation removes the former
scheduler-dependent record-index checkpoint error. An invalid record-shifted
corpus was rejected, not diagnosed as an arithmetic mismatch. Auxiliary 3/23
fields are not written during Start and remain a separate later boundary;
inter-stage GP/frame genesis and complete cold Start are not claimed.

Details are in `research-runs/warm-start-source32-2026-12-06.md`.

---

## 40. Generated cold heap feeds the complete mixer chain — 2026-12-06

The remaining Start components are now small exact-boundary Rust circuits:
source24 (`23×42+1`), two Start source32c passes (`2×488`), D4 (`7×30+15`)
and F8 (`11×29+1`). D4/F8 match full semantic checkpoints on two lineages;
F8 also matches all twelve per-round checkpoints on each. A record-indexed old
F8 expected state was rejected in favour of the actual twelfth-store state.

One unified same-process stream per lineage contains **2,721,866 exactly equal
aligned PCs** and ten checkpoints, including the second source32c pass and the
first mixer read. Stop-PC instrumentation now performs requested PC dumps before
leaving the single-step path. Raw semantic states remain private.

The 160-byte cold heap is fully accounted for: 32 source32 + 32 D4 + 60 source60
+ 12 F8 generated bytes, a fifteen-byte sentinel/epoch/zero block and nine fixed
structural bytes. The epoch is a supplied big-endian `u32`; the following sixteen
mixer-genesis trailer bytes are zero. No captured heap is a production input.

The integration gate zeroes the pre-planter heap and output workspaces, threads
A→B→C outputs explicitly, and then passes generated-heap equality, planter and
post/final projected-state checkpoints and **160/160 body-A bytes on both
lineages**. Pre-planter GP/frame/RW/depot and the D4 31-byte input still require
genesis, so fully synthetic Apple `ec=0` is not yet claimed.

Details are in `research-runs/cold-heap-chain-2026-12-06.md`.

---

## 41. Required pre-planter frame genesis closed — 2026-12-12

A combined pre-planter→first-mixer read-before-write census establishes the
actual initial boundary: **52 frame + 160 heap + 224 relocated RW bytes**, not
the older post-planter-only 1,276/96 set. Both lineages have identical
normalized offsets and producer RVAs. PC periodicity was measured first; no
monolithic Start lift was added.

All 52 frame bytes now have independent producers: sixteen from the existing
session KDF, four pointer/layout words, one opcode-derived allocation scalar and
one immediate. `preplanter::apply_frame_genesis` accepts entropy and an explicit
`PrePlanterLayout`, so allocator/relocation addresses are not treated as
universal secrets or used for native calls.

On **2/2 same-process lineages**, zeroing and regenerating the 52 bytes recovers
the exact native frame and final projected checkpoint. Zeroing the entire frame
and generating only those 52 bytes also preserves final non-frame state and
**160/160 body-A bytes**. The 160-byte heap remains generated as in §40.

Entry GP and the 224 relocated RW bytes remain explicit semantic inputs;
digest-word genesis and fully synthetic Apple `ec=0` are still open. Details
are in `research-runs/preplanter-frame-genesis-2026-12-12.md`.

---

## 42. Required relocated RW generated per layout — 2026-12-12

All **224 required RW bytes** are 28 `R_X86_64_RELATIVE` words. Their file bytes
are zero; every native runtime value on both unified lineages and the ten-case
matrix equals `CoreADI_load_base + addend`. `apply_rw_genesis` now reconstructs
them from structural addends and `PrePlanterLayout.core_adi_base`, without
embedding relocated values or reading an ELF/capture in production.

On **2/2 same-process lineages**, zeroing and regenerating those 224 bytes
recovers the complete native RW region and preserves final projected state and
body-A. Zeroing the entire frame and RW while generating only 52+224 required
bytes also preserves final registers/heap/depot and **160/160 body-A bytes**.

Entry GP and dynamic high-heap provenance remain open; RBX/R12 were explicitly
kept out of static lookup data. Details are in
`research-runs/preplanter-rw-relocations-2026-12-12.md`.

---

## 43. Complete digest stage consumes generated body-A depot — 2026-12-14

A new two-lineage stream proves the complete digest boundary: **149 straight-line
instructions**, all **32 byte stores**, final `0xFC162`, and zero static lookup
pages. An earlier `0xFC110` candidate was rejected because it omitted B9/BD/BE;
those stores close at `0xFC124/0xFC142/0xFC15F`.

`generate_body_and_digest` links the existing Rust mixer to the generated digest
core without a captured depot or store-time tape. On **2/2 same-process
lineages**, zeroing the stage depot and regenerating it from `MixerState`
preserves full final GP/frame/depot checkpoints and all **32/32 digest bytes**.

Digest-stage GP/frame still requires a bridge (762 differing frame positions
after the old `body_a` on both lineages). Nine 2,546-PC mixer periods repeat;
the tenth diverges after 306 instructions, so depot equality is not misreported
as complete GP replay. Details are in
`research-runs/digest-stage-circuit-2026-12-14.md`.

---

## 44. Digest-stage ABI canonicalized to eight words + RBP — 2026-12-14

Stage-local read-before-write shows that the full 149-instruction circuit needs
only `RCX/RDX/R8/R14`, RBP geometry and 32 frame bytes; no initial depot byte is
read. `RBP-0xC0` is the existing `a8` input, not a new secret, and the encoded
depot base is derived from the first store opcode.

`DigestStageState::from_digest_inputs` zeros every unrelated GP/frame byte.
`generate_body_and_digest_from_inputs` now requires only the eight channel words
and RBP. A hermetic gate matches the compact digest formula, and **2/2 native
lineages** match every required canonical field plus generated body-A and all
32 digest bytes. This retires the apparent 762-byte bridge; only upstream
provenance of the eight words remains. Details are in
`research-runs/digest-input-abi-2026-12-14.md`.

---

## 45. Pre-planter entry GP canonicalized to RBP — 2026-12-15

Independent zero mutations on both lineages show that every entry GP except RBP
can be zeroed without changing **160/160 body-A bytes**; RSP and the dynamic
high-heap/CFF values are not output-required. Static read-before-write was not
mistaken for output necessity.

`apply_canonical_genesis` now generates the 52 frame bytes and 28 relocated RW
words and then preserves only RBP. The default private gate verifies that ABI
on **2/2 same-process lineages**, including final heap/depot and body-A, without
claiming final native GP equality. An opt-in census reproduces all sixteen
individual mutations. Earlier cold-field inputs and the eight digest channel
words still require upstream provenance. Details are in
`research-runs/preplanter-gp-abi-2026-12-15.md`.

---

## 46. Linked cold-Start chain reproduces complete CPIM — 2026-12-15

A new twelve-checkpoint same-process corpus covers all cold stages through the
complete digest final boundary. Seven early wrapper/libc records differ before
source32a; the following **957,298 PCs are exactly equal** on both lineages, so
the measured circuits remain aligned without hiding that wrapper difference.

`generate_cpim_from_cold_state` now links generated cold fields, the 52-byte
frame, 28 relocated RW words, RBP-only entry ABI, planter/post-planter mixer,
body-A depot, the canonical eight-word digest ABI and session16. On **2/2
lineages** it reproduces **276/276 CPIM bytes**, with captured CPIM used only as
an expected oracle.

This is not yet fully synthetic Apple acceptance: earlier cold-field state,
the D4 31-byte allocator-state input, eight digest-word provenance and
auxiliary fields remain explicit. Details are in
`research-runs/cold-cpim-chain-2026-12-15.md`.

---

## 47. Warm and source60 independent inputs generated — 2026-12-19

Write provenance shows that cold `source32a` consumes the already measured warm
source32 field. With corrected repeated-PC occurrences (32/2/32),
`generate_warm_source32` links all three stages and passes full checkpoints on
**2/2 lineages** with a zero initial source workspace.

The 60-byte source60 input decomposes into four exact circuits:
A `15×41+1`, B `3×36+1`, and C/D `19×36+1`, producing offsets `0..16`,
`16..20`, `20..40` and `40..60`. A passes **16/16 round checkpoints per
lineage**; all four pass full GP/frame/RW/output checkpoints and linked handoff.
Global dump-PC occurrences were corrected to A16, B1/4, C5/24 and D25/44.
A reads initial output bytes `1..15`, whose preceding scattered-store producer
remains an explicit seed boundary; B/C/D need no initial output.

The cold CPIM gate now generates both independent inputs (`generated independent
inputs=4`) and still reproduces **276/276 CPIM bytes on 2/2 lineages**. Earlier
stage genesis, the A seed producer, D4 allocator input, digest-word provenance
and live Apple acceptance remain open. Details are in
`research-runs/source60-inputs-and-warm-link-2026-12-19.md`.

---

## 48. Source60 seed producer generated — 2026-12-19

The sixteen bytes read by source60-input stage A are produced by a measured
**3,366-instruction straight-line fall-through circuit** from `0xC8A6C` through
`0xCBE8B`, stopping before `0xCBE8E`. It has no call/jump, identical PCs on both
lineages, and writes each seed offset exactly once. Its state is GP +
`0x4500` frame + `0x2800` high heap + `0x5000` relocated RW + 60-byte output;
it uses eight static lookup pages and passes full checkpoints on **2/2
lineages**.

`generate_source60_input_from_seed` installs the generated seed into a zeroed
stage-A workspace and executes the linked A→B→C→D handoff. The complete cold
gate now reports `generated independent inputs=6` and **276/276 CPIM bytes on
2/2 lineages**. The previous buffer's first sixteen bytes remain the seed
circuit's explicit input boundary. Details are in
`research-runs/source60-seed-circuit-2026-12-19.md`.

---

## 49. Previous source60 buffer generated — 2026-12-19

The sixteen bytes consumed by the seed circuit are written by sixteen stores
at `0xBC3D7`. Their exact decomposition is an 82-instruction prefix from
`0xB8DD0` plus **fifteen identical 183-instruction blocks** (2,827 executed
instructions), stopping before `0xBC3DC`. The state is GP + `0x4500` frame +
one external qword + the 60-byte output workspace; it writes output `0..16`
exactly once and reads no output bytes.

`generate_source60_input_from_prevbuf` links prevbuf -> seed -> A/B/C/D. The
cold gate reports `generated independent inputs=8` and **276/276 CPIM bytes on
2/2 lineages**. The external qword's genesis and earlier stage genesis remain
open. Details are in `research-runs/source60-prevbuf-circuit-2026-12-19.md`.

---

## 50. Prevbuf external qword canonicalized — 2026-12-20

The single external qword read by prevbuf is last written by
`lea rdx,[rax+r8]` + store, where `r8` is a `movabs` immediate and `rax` is
the preceding `malloc(0xB0)` result at `OUTPUT_ADDRESS-0x1C` on both lineages.
Thus the word is the wrapping sum of that canonical allocation address and
`0x652e6f47650b2aa0`.

`apply_canonical_input` installs the canonical field address and word. The
prevbuf gate passes with that input generated (zero output workspace) on
**2/2 lineages**, and the cold gate still reports
`generated independent inputs=8` with **276/276 CPIM bytes**. Deriving the
canonical allocator layout itself remains open. Details are in
`research-runs/source60-prevbuf-input-genesis-2026-12-20.md`.

---

## 51. Prevbuf and seed GP ABIs canonicalized — 2026-12-20

Independent zero mutations (not static read-before-write) show prevbuf needs
only RBP + canonical R12 (`LIB+0x48c0`), and seed needs only RBP + canonical
R11 (`LIB+0x184060`) + explicit scalar R15; all other GP may be zero without
changing output or final frame on **2/2 lineages**. Both modules now expose
`canonicalize_entry_registers`, the gates apply them by default, and the
cold chain still reports `generated independent inputs=8` with
**276/276 CPIM bytes**. Source60-input A–D GP canonicalization is next;
details are in `research-runs/gp-canonicalization-2026-12-20.md`.

---

## 52. Source60 chain GP/memory entry canonicalization — 2026-12-20

A–D entry GP are canonicalized from measured preserved scalars plus
LIB/DATA/OUTPUT/RBP-derived pointers; their frame/RW boundaries collapse
to the RBW subsets (A 0+24 bytes, B 3+16, C/D 19+16), with the shared RW
qword at `0x4108` derived as `DATA+0x4080`. Prevbuf frame RBW (48 bytes)
narrows by XOR mutation to 32 required bytes, with the `0x3740` pointer
derived from RBP. Seed frame RBW (112 bytes) is preserved as the explicit
subset, with its eight HIGH pointers and the OUTPUT qword derived.
All canonical forms reproduce their outputs on **2/2 lineages**, and the
cold gate still reports `generated independent inputs=8` with
**276/276 CPIM bytes**. Details are in
`research-runs/source60-entry-canonicalization-2026-12-20.md`.

---

## 53. Warm source32 entry GP/memory canonicalization — 2026-12-20

Zero mutations give the three warm stages explicit GP ABIs (initial
RDX/RBP/R9/R12; two-pass eleven registers; final eleven registers), with
source/static pointers installed canonically. Memory RBW collapses the
boundaries to 59 frame bytes (initial, no low/high/RW), 280 frame bytes
plus preserved high/RW (two-pass), and 8 frame + 16 low + 1 RW bytes
(final), with layout pointers derived. All canonical forms reproduce
their outputs on **2/2 lineages** and the cold gate still reports
`generated independent inputs=8` with **276/276 CPIM bytes**. Details are
in `research-runs/warm-source32-entry-canonicalization-2026-12-20.md`.

---

## 54. Seed and warm two-pass high/RW narrowed to RBW — 2026-12-20

The seed entry memory now also canonicalizes high heap/RW: only the 612
RBW high bytes (133 ranges) and eight RW qwords are preserved, everything
else zeroed. Warm two-pass high heap is likewise narrowed to its 596 RBW
bytes (127 ranges). Both canonical forms reproduce their outputs on
**2/2 lineages**, and the cold gate still reports
`generated independent inputs=8` with **276/276 CPIM bytes**. The
preserved high/RW bytes remain explicit dynamic-state inputs; their
upstream genesis joins the allocator-layout boundary.

---

## 55. Cold source32/source60 GP ABIs canonicalized — 2026-12-20

Zero mutations on the cold corpus give explicit GP ABIs for source32a
(RDI derived from RBP, canonical R12/R15), source32b (five preserved
registers), source32c passes 1–2 (pass 2 additionally needs RCX; canonical
R11), and source60 (canonical R9/R14/R15). The cold gate applies all of
them by default and still reports `generated independent inputs=8` with
**276/276 CPIM bytes**. Details are in
`research-runs/cold-source32-source60-gp-canonicalization-2026-12-20.md`.

---

## 56. Cold D4/F8 GP ABIs canonicalized — 2026-12-20

D4 needs seven registers (RBP unused) with canonical R9; F8 needs nine
registers with canonical R10, R12 derived from RBP and R13 derived as the
cold-buffer base. Both canonical forms reproduce output+frame on
**2/2 lineages**, and the cold gate still reports
`generated independent inputs=8` with **276/276 CPIM bytes**. Details are
in `research-runs/cold-stages-gp-canonicalization-2026-12-20.md`.

---

## 57. Cold D4/F8 memory canonicalized — 2026-12-20

RBW shows D4 reads no initial frame/cold bytes (frame zeroed; the
31-byte external input remains the explicit allocator boundary) and F8
reads only 11 frame bytes at `0x51..0x5c`. Both memory canonicalizations
reproduce their cold outputs on **2/2 lineages** with the cold gate still
at **276/276 CPIM bytes**.

---

## 58. Start source24 GP ABI canonicalized — 2026-12-20

Zero mutations show source24 needs RBX/RCX/RDX/RSI/RBP/R9/R10/R11/R12/
R14/R15 (RAX, unlike source60, is not required), with canonical
R9=`LIB+0x48c0`, R14=`LIB+0x24a90`, R15=`LIB+0x44c20`.
`canonicalize_source24_registers` reproduces output+frame on
**2/2 lineages**.

---

## 59. Cold GP ABIs also pass the End source bundles — 2026-12-20

The source32a/source32b/source60 canonical GP functions derived from the
cold same-process corpus also reproduce the independent End/Start bundle
gates (`end_source32_corpus`, `end_source60_corpus`) on **2/2 states**
each, confirming the ABI is a property of the shared circuits rather
than one capture context.

---

## 60. End pre-tail/tail/tag GP ABIs canonicalized — 2026-12-20

Zero mutations over the End corpora give explicit GP ABIs for pretail
(RSI derived as TAIL), tail, tag_round (derived R12/R14), final4
(derived R11/R12/R13), middle0–3 (only RBP affects tag output in
middle0–2, with frame-affecting registers preserved; middle3 derives
RDI as TAIL+0x220) and tagfinal. All canonical forms reproduce their
outputs on **2/2 lineages**, and the full tag chain still passes with
native GP flow. Details are in
`research-runs/end-tag-gp-canonicalization-2026-12-20.md`.

---

## 61. End source32c GP ABI canonicalized — 2026-12-20

Zero mutations over the End source32c bundles show only RBP is required
for the output; `canonicalize_source32c_registers` preserves RBP and
zeroes the rest, reproducing the output on **2/2 states**.

---

## 62. Pretail/tag-round inert memory classes zeroed — 2026-12-20

Aggregate zero mutations show pretail output is independent of its
initial heap, relocated RW and tail bytes (frame+source remain), and
tag_round output is independent of its heap. `canonicalize_pretail_memory`
and `canonicalize_tag_round_memory` zero those classes; canonical runs
still match on **2/2 lineages**. Tail needs every memory class.

---

## 63. Pretail frame narrowed to its 179-byte RBW subset — 2026-12-20

Read-before-write over the exact pretail segment (984-byte trace
records) shows 179 frame bytes in 23 ranges are read before being
written, and the full 544-byte source is read. The frame qwords at
`0x180` (`TAIL_ADDRESS`), `0x3a0` (frame+0x170) and `0x3d0`
(`SOURCE_ADDRESS`) are derived; the remaining range bytes are preserved.
`canonicalize_pretail_memory` zeroes the rest of the frame alongside
heap/RW/tail; the gate still matches on **2/2 lineages**.

---

## 64. Tail frame/RW narrowed to RBW subsets — 2026-12-20

Read-before-write over the exact tail segment (7001 executed
instructions) gives 593 frame bytes in 24 ranges and four RW qwords.
`canonicalize_tail_memory` preserves those ranges (deriving nine layout
pointer qwords in the frame) and zeroes the rest of frame/RW. The heap
(lineage-dependent read ranges) and the tail buffer (unwritten bytes
pass through to the output) are preserved. The gate still matches on
**2/2 lineages**.

---

## 65. Tag-round frame/RW narrowed to RBW subsets — 2026-12-20

Read-before-write over the exact tag-round segment (64×321 instructions)
gives 196 frame bytes in 11 ranges, no heap reads, and one RW qword at
`0x2c68`. `canonicalize_tag_round_memory` preserves those ranges
(deriving the frame qword at `0x280` as `HIGH+0x1500`) and zeroes the
rest of frame/RW/heap; the gate still matches on **2/2 lineages**.

---

## 66. Middle/tagfinal inert memory classes zeroed — 2026-12-20

Aggregate zero mutations show middle0/middle1/middle2 tag outputs depend
only on the initial 16-byte tag (frame/heap/RW/XMM inert), middle3 also
needs frame/RW (heap/XMM inert), and tagfinal needs frame/RW (heap and
initial source/tail inert). The corresponding `canonicalize_*_memory`
functions zero the inert classes; canonical runs still match on
**2/2 lineages**.

---

## 67. Middle3/tagfinal frame/RW narrowed to RBW subsets — 2026-12-20

Read-before-write over the exact segments gives middle3 792 frame bytes
in 77 ranges plus two RW qwords, and tagfinal 36 frame bytes plus four
RW qwords. Both memory canonicalizations preserve those subsets
(deriving layout pointer qwords in the frame) and still match on
**2/2 lineages**.

---

## 68. Final4 memory canonicalized to exact RBW — 2026-12-20

Aggregate mutations show XMM and initial tail are inert for final4
output; frame and source are needed. Exact read-before-write (segment
located by mmap register search in the producer gap traces) gives
24 frame bytes — three LIB pointer qwords at `0x698/0x6b0/0x6c0`, all
derived — and all 20 source bytes. `canonicalize_final4_memory`
zeroes XMM/tail/frame-rest and derives the pointers; the gate still
matches on **2/2 lineages**.

---

## 69. Cold source32/source60 inert memory zeroed — 2026-12-20

Aggregate zero mutations in the cold gate show the heap is inert for
source32a/b/c and source60 outputs, and RW is additionally inert for
source32b. The corresponding `canonicalize_*_memory` functions zero
those classes in the cold chain; the full gate still reports
`generated independent inputs=8` with **276/276 CPIM bytes**.

---

## 70. Source32a frame/RW narrowed to exact RBW — 2026-12-20

Read-before-write over the exact source32a segment (End traces matched
to both corpora) gives only 16 frame bytes (qwords at `0x4c0` preserved
and `0x4428` derived as SOURCE) and 40 RW bytes (three preserved
qwords, one derived `DATA+0x4080` qword, two preserved dwords); heap is
unread and source bytes `1..32` are read. `canonicalize_source32a_memory`
now zeroes the rest; both the End bundle gate and the cold gate still
pass on **2/2 lineages**.

---

## 71. Source32b frame narrowed to exact RBW — 2026-12-20

Read-before-write over the exact source32b segment gives 44 frame bytes
in six ranges, no heap/RW reads, and source bytes `1..32`. The frame
qword at `0x380` is derived as the source/tail address; the remaining
range bytes are preserved scalars. `canonicalize_source32b_memory`
zeroes heap/RW and the frame rest; both End bundle and cold gates still
pass on **2/2 lineages**.

---

## 72. Source32c/source60 frame/RW narrowed to exact RBW — 2026-12-20

Read-before-write over the exact Start source32c passes gives 164 frame
bytes in 7 ranges and three RW qwords; over the source60 segment, 48
frame bytes and the shared RW dword/qword/dword. Heap is unread in
both. The memory canonicalizations preserve those subsets (deriving
HIGH/LIB/DATA pointer qwords in the frame) and the cold gate still
passes with **276/276 CPIM bytes**.

---

## 73. End source32c frame/RW narrowed to exact RBW — 2026-12-20

Read-before-write over the exact End source32c segment gives 172 frame
bytes in 14 ranges and four RW qwords; heap reads exist but are
preserved whole. `canonicalize_end_source32c_memory` preserves those
subsets (deriving eleven layout pointer qwords) and the End bundle gate
still passes on **2/2 states**. A follow-up heap census confirms the
End source32c heap is output-required (unlike the Start passes), so it
stays preserved.

---

## 76. Tag-chain library, exact tail heap reads, tag-round XMM — 2026-12-21

`end_tag_chain::transform_tag_chain` now exposes the linked
round -> middles -> tagfinal sequence as a library entry, validated on
the flat same-process bundles. Tail heap entry state is narrowed to the
6792 bytes actually read by the generated core (logged
instrumentation; trace-prefix RBW alone was incomplete because the
trace covers only the first iterations of the 34× loop). Tag-round XMM
is narrowed to registers {9,10,11,14,15}. Details are in
`research-runs/end-tag-chain-and-tail-heap-2026-12-21.md`.

---

## 75. End source32c heap narrowed to exact RBW — 2026-12-20

Read-before-write over both End source32c traces gives identical heap
ranges (1136 bytes in 225 ranges) on both lineages; the heap is required
but only those bytes are read before being written.
`canonicalize_end_source32c_memory` now preserves exactly those ranges
and zeroes the rest of the heap; the End bundle gate still passes.

---

## 74. Source60 memory ABI also passes the End bundle — 2026-12-20

`canonicalize_source60_memory` (frame/RW RBW subsets derived earlier
from the cold segment) also reproduces the independent End source60
bundle gate on **2/2 states**.

---

## 77. Warm headers minted in pure Rust; live probes — 2026-12-21

`otp::run_otp_headers` returns the 60-byte MID (read from the
allocator-returned buffer at `0x7ffff780e900`, located by post-run
search against the Android console oracle and confirmed on both
tb-end lineages) together with the 28-byte OTP. `warm::anisette_header_lines`
formats both tokens, and the `warm_headers` bin mints them from a lift
case or a sealed PERUNST record at any epoch (`--now` supported),
writing a 0600 file. Live probes from this host: lookup returns 200
with LU headers (404 without), startMachineProvisioning returns
`ec=0` with a 347-byte SPIM (LU-only; MD is not consulted there), and
GsAuth2 SRP-init probes answer 501 identically with no/garbage/real MD
headers, so they are inconclusive without credentials. Details are in
`research-runs/warm-headers-live-shot-2026-12-21.md`.

---

## 78. GsService2 live matrix executed; MID address dehardcoded — 2026-12-21

The four-variant GsService2 SRP-init matrix was sent with
apple-crates-exact request shape (plistlib body, SRP NG_2048 A2k,
cpd/HTTP MD headers, fresh Rust-generated pair): the tb-end1
provisioning client-info is edge-blocked (503 on all variants), while a
foreign Mac17,16 client-info reaches the application (200) — no-MD
still 503, garbage MD and Rust-generated MD both `ec=-22410` for a
nonexistent account, i.e. init does not expose cryptographic MD
verification without an existing account. Public Nov 2026 data points
(anisette-v3-server #61) show Android-ADI tokens rejected with `-80045`
even where ours reaches account-stage errors, consistent with Apple's
post-October-2026 provenance policy rather than a generation defect
(our MID matches the Android oracle byte-for-byte). `run_otp_headers`
now derives the MID buffer address from the allocator ABI site instead
of a hardcoded constant. Details are in
`research-runs/warm-headers-live-shot-2026-12-21.md`.

---

## 79. Fresh-epoch Android oracle parity for Rust warm headers — 2026-12-21

The offline Android oracle (`adi_freeze4` + `adi_native_offline`,
tb-end1 spim/ptm/tk, fixed A5 RNG) run at epoch 1794997800 completed
through ProvisioningEnd into the OTP phase. Rust `warm_headers`
generation at the same epoch matches the oracle byte-for-byte
(MID and OTP, verified against both console headers and
`cap/mid.bin`/`cap/otp.bin`), closing fresh-epoch parity beyond the
captured lift epochs.

---

## 80. GsService2 calibration on fresh Android state — 2026-12-21

A fresh Android-claim provisioning (new random identity, Pixel/Android
claim, gsd/gsa pinned via ADI_RESOLVE, `--trace-norec`) completed with
RINFO 84215040 and internally consistent MID/OTP. Edge fuzzing with an
empty plist (Connection: close, text/xml) maps the front door: every
Android spelling and the legacy Xcode string get HTML 503; Linux/AOSP
spellings get 403; no client-info gets 403; `AuthKitWin/7.3` and
`Mac OS X;` pass (200). On full `o=init` with complete cpd/HTTP fields
(LU, Client-Info in both, Legacy-Device-Id, RINFO): Android claim is
edge-blocked 503; Mac claim returns -22410 with both the valid MID/OTP
and a random 88-byte garbage pair; fully random anisette returns
-29004/hsc=433 (Anisette Reprovision Required); parser differential is
rejected as -80044. The public -20970 vs -80045 split was not
reproduced from this host. `gsd.apple.com` answers 403 to both known
A-records with the Android claim. Android Store/Music routing and the
native Windows/macOS ADI routes remain documented fallbacks.

---

## 81. Reference survey: Android Store route and pure-Rust lane — 2026-12-21

Surveyed the latest upstream implementations and discussions (all cloned
under `/tmp/opencode/refs` plus wrapper-v2 / amcore-hiro-go / Apparition):

- **amcore-hiro-go** (Go; AGPL) provides the complete pure-Go Android
  Apple Music Store path: `bag.xml?ix=6` -> `sign-sap-setup-cert` +
  `sign-sap-setup` (SAP v200, device type 66) -> `GsService2/lookup` ->
  `startMachineProvisioning` -> `amd-finish-provisioning` (Store state
  `0xFFFFFFFFFFFFFFFF`, 272-byte secondary) -> `authenticateAccount`
  (`auth.itunes.apple.com/auth/v1/native`) with `X-Apple-AMD-M` /
  `X-Apple-AMD`, SAP `X-Apple-ActionSignature`, and first-boot
  `AMD-Action::SP` challenge handling.
- **apple-auth** (C++20; MIT) independently implements the same Store ADI
  provisioning, SAP v200 session, and Android Music Store login, with
  `profile=0xFFFFFFFFFFFFFFFF`/272-byte Store, `0xFFFFFFFFFFFFFFFE`/384-byte
  Android GrandSlam and the matching ADI hash/OTP/key-decoding tables.
  Its decoded constant tables were dumped and cross-checked byte-for-byte
  against the live-verified tables in amcore-hiro-go.
- **wrapper-v2** (PR #24 / issue #23) confirms native Android Music login
  and the device fingerprint (`Music/5.0.2/Android/10/Pixel 8/7663314/...`
  with 16-hex Android ID) is the right client shape.
- **anisette-v3-server #61 / PR #62**, **fdkevin0/anisette-server-rs**,
  **passwords-app #130/#144**, **AltDaemonModern 1.2.2**, **SideSign PR #5**
  and **ios27-sideload-notes** all agree: since Oct 2026 GrandSlam
  `GsService2` matches the ADI platform against the claimed client-info;
  Android ADI is edge-blocked / `-80045` on `gsa`, while Windows/macOS ADI
  with matching claims pass. For Android the working route is the Store
  Music path, not `GsService2`.
- **Shuaige77791/impactor-anisette-fix** shows the 503 on missing/stale
  anisette headers; **IT-Kuny/Apple-Root-CA-for-Linux** documents the Apple
  private roots absent from Linux trust stores (Apple Root CA and G2/G3).

## 82. Live Android-only probe matrix with pure-Rust headers — 2026-12-21

With the pure-Rust Android Store/GrandSlam headers:

- `GsService2` `o=init` with complete cpd/HTTP fields:
  - Android client-info (`<Pixel 8> <Android;14;...> ... music/4.9.6` or
    `Music/5.0.2... (dt:66)`): HTML 503.
  - `gsas.apple.com`: 403.
  - iPhone claim (`<iPhone15,2> <iPhone OS;17.4;...> akd`): HTTP 200,
    `hsc=200`, `ec=-22410` (post-auth environment check, matching public
    reports).
  - `AuthKitWin/7.3` and `AuthKitWin/1` claims: HTTP 200, `ec=-22410`.
  - `<MacBookPro18,3> <Mac OS X;26.6;...>` claim: HTTP 200, `ec=-27588`.
- `auth.itunes.apple.com/auth/v1/native/fast`: HTTP 400.
- Legacy `buy.itunes.apple.com/.../MZFinance.woa/wa/authenticate`: HTTP 204.
- Store `authenticateAccount` (`auth/itunes ... /auth/v1/native`) with
  pure-Rust SAP signature + Android Store ADI: HTTP 200, `failure 5020`
  (wrong password dialog) — real account error, not an ADI rejection.
  First-boot without a Store profile (Apple issues `AMD-Action::SP` on a
  fresh identity through `authenticateAccount`) reaches the same account
  error. Control: corrupting one MID nibble returns `AMD-Action::RP`
  (device profile mismatch), proving Apple validates the Rust ADI.
- Pure-Rust provisioning live: Android Store profile (272-byte secondary,
  `profile=0xFFFFFFFFFFFFFFFF`), Android GrandSlam profile (384-byte
  secondary, `profile=0xFFFFFFFFFFFFFFFE`, `X-Apple-I-MD` envelope v5
  platform 4). Both stored under `0600`/`0700`.

## 83. Pure-Rust Android ADI + SAP v200 + Store login implementation — 2026-12-21

`perun-adi-core` now carries the dependency-free crypto (`store_crypto`:
AES-128, SHA-1, HMAC-SHA1, RSA-2048), the live-verified Android ADI/SAP
constant tables (`store_adi_tables`), Android Store/GrandSlam profiles and
OTP generation (`store_adi`), the provisioning sessions (`store_provision`,
including the 128-byte hardware seed/mixer adjustment circuits), and the
SAP v200 session (`sap_v200`). All vectors from amcore-hiro-go/apple-auth
are pinned as unit tests; live Android oracle parity is byte-identical at
the reference epochs.

`perun-cli` exposes `perun adi-android provision|headers|login` with
`--state DIR`, `--gsa`, `--now`/`--epoch`. The Store lane uses Apple Root
CA G2/G3 (assets) for the `gsd.apple.com` provisioning endpoints and the
pinned Apple Root CA chain for `gsa.apple.com`. No Apple binary, Bionic
linker, capture read, or native subprocess is used on this lane.

---

## 84. Android Store session is now usable: signed requests — 2026-12-22

The saved Android Store session (`session.json`, written by
`perun adi-android login`) was previously write-only: `load_session`
existed but no code path consumed it. The Android lane now exposes
`AndroidStoreClient::request`, which sends a signed Store request under
that session:

- the target is a bag endpoint key (for example `account-flags`,
  `https://buy.itunes.apple.com/commerce/account/flags`) or a full
  `https://` URL; `UrlBag` now retains the full parsed bag document for
  key resolution;
- headers carry the Android Store ADI pair (`X-Apple-AMD-M` /
  `X-Apple-AMD`) when a Store profile is present, `X-Dsid` / `X-Token`
  from the session, the session cookies, and a fresh SAP
  `X-Apple-ActionSignature` over the body; `Content-Type` is dropped for
  GET, mirroring the native client;
- redirects (307/308 for any method, 301/302/303 for GET) are followed
  up to three hops with a fresh AMD OTP and signature per hop; response
  cookies and `X-Set-Apple-Store-Front` are folded back into the saved
  session.

CLI: `perun adi-android request [--state DIR] <bag-key|url>
[--method GET|POST] [--body-file FILE]` prints `HTTP <status>` and the
response body, persists the updated session, and exits non-zero on
non-200. Unit tests cover bag-key resolution, HTTPS/method validation
before any I/O, and the hermetic error paths.

Live smoke (2026-12-22, fake session token, provisioned pure-Rust Store
profile): `adi-android request account-flags` returns `HTTP 401` from
Apple — the request traverses signing, AMD headers, cookies and the
bag-key resolution end-to-end; the 401 is the expected account verdict
for the fabricated token, not a transport or signing failure. A
successful (200) account response still requires a real login.

Remaining open (unchanged): Track C genesis items (D4 31-byte allocator
input provenance, digest-word provenance, auxiliary 3/23-byte fields,
allocator-layout derivation, complete End/WarmState assembly from
provisioning inputs), a synthetic fresh-SPIM `ec=0` acceptance with the
lifted Start/End chain, and the final clean-environment acceptance run
for that lifted chain. The Android Store/GrandSlam product lane (§82–83)
and this session-request path are live-verified; `GsService2` with an
Android claim remains edge-blocked (503) by Apple's platform policy.

---

## 85. Linked End chain assembled — 2026-12-22

`end_chain::transform_end_chain` now runs pre-tail -> tail -> tag-round ->
complete tag chain as one library entry over explicit semantic state.
The genuinely chained handoff is the pre-tail `tail` buffer (544-byte
output plus the 16 chaining bytes at `tail[0x220..0x230]`, byte-identical
to the tail entry buffer on both flat lineages). The register/frame/
heap/RW files at the tail and tag-round entries are measured boundary
inputs (`EndChainBoundary`): the glue regions between the lifted
circuits recompute them in the native flow (pre-tail exit vs tail entry
differ in 516 frame bytes, 8167 heap bytes and every GP register except
RBP on case1), so they are not claimed as derived. `TagChainOutput`
also carries the post-middle3 XMM file, which `TagFinalState` does not
capture. The `end_chain_corpus` gate reproduces every stage output
(pretail, tail, both tag-round buffers, tag-final tag, fixed header)
on **2/2 lineages**. Remaining for complete End/WarmState genesis: the
pretail entry state (including its 544-byte source), the inter-circuit
glue regions, the tag-final -> final4 region, and WarmState assembly.

---

## 86. Digest prologue lifted; cold CPIM needs no digest bundle — 2026-12-22

`digest_prologue` now executes the measured segment from the tenth
mixer-round entry (record 22914 of the unified digest traces) to the
digest-stage entry at `0xFBDDE`: 52,315 executed instructions, 1,388
unique PCs, no conditional branches or calls, decomposed by
`tools/transpile_digest_prologue.py` into exact periodic loops asserted
to reconstruct the full PC stream. Two structural findings matter:

- The native tenth mixer round diverges from the round pattern at
  record 23220 (after 306 pattern-identical instructions) and exits to
  the prologue at 23235; running ten identical Rust rounds produces the
  correct depot but the wrong exit state. The linked chain therefore
  runs nine rounds (`mixer::execute_rounds(9)`) and lets the prologue
  segment (which contains the divergent prefix and completes body A in
  the depot) derive the eight digest channel words. The 200-byte aux
  buffer is segment-local scratch, proven write-before-read by the
  transpiler census, so it starts zeroed.
- Shared static page `0x184000` is runtime-relocated: its ELF image
  bytes are zero where the loaded runtime holds pointer words
  (qword at +0x4c8: image `0x0`, runtime `0x800020cf7dc2`). The
  transpiler substitutes runtime-captured bytes for mixer-shared pages
  from `mixer_tables.rs`.

With the prologue wired into `start::generate_cpim_from_cold_state`,
the cold gate still diverged on exactly four mixer-entry frame slots
(284-byte prologue frame RBW; 280 bytes matched through genesis). All
four are produced by the unlifted external dispatcher region between
the post-planter circuits and the first mixer read (cold-trace writers
at RVAs `0xdd511`/`0xdd798`/`0xdd81a`/`0xdd83b`, a region that also
performs external calls), and all four values are input-independent
across the a5/seq digest lineages and the cold unified capture:
`[rbp-0x11a8]=RBP-0x44c0` (RSP+0x10), `[rbp-0x3f8]=0x7ffff78c2100`
(aux allocator address), `[rbp-0x68]=0x128fae56`,
`[rbp-0x2fc]=0x45e5a5a2`. `apply_mixer_entry_frame_slots` derives them
at that boundary; RSP itself is restored to `RBP-0x44d0` at genesis
(the canonical zeroing otherwise corrupts RSP-derived slots).

Result: `cold_heap_chain` reports **complete CPIM=2/2** through
generated fields -> genesis -> planter -> nine rounds -> prologue ->
digest stage, with no digest-bundle inputs, and the standalone
prologue gate reproduces the full native final GP/frame/depot/aux state
on 2/2 lineages. Remaining boundaries (unchanged in kind): D4 31-byte
input generator upstream of the cold heap fields, earlier cold-field
dynamic state beyond the measured genesis subsets, complete
End/WarmState genesis (pretail entry state, inter-circuit glue,
tag-final -> final4 region), fresh-SPIM synthetic `ec=0`, and the
final clean-environment acceptance.

---

## 87. 617-byte End assembly verified; D4 generator structure measured — 2026-12-22

`end_chain::assemble_provisioning_state` assembles the native
617-byte provisioning state as
`header[0..0x35] | tail_output[0x35..0x255] | tag[0x255..0x265] | final4[0x265..0x269]`.
The layout was verified byte-for-byte against post-End snapshots on
both flat lineages (case1 = tb-end1 snapshot, sha256 prefix
`16c6379c3864`): assembled == native snapshot 617/617 on **2/2**. The
final-four word remains the measured boundary input of the assembly
(its producer circuit is lifted; the tag-final -> final4 glue region
and pretail entry genesis — source buffer, heap reads, boundary
register/memory files — remain open, as does WarmState derivation from
provisioning inputs beyond the already-lifted warm-source circuit).

D4 input generator structure now measured in the cold unified trace:
the per-byte writer at RVA `0xa5cf6` (`mov %sil,(%r11,%rcx,1)` after
`esi=r14d; xor $0x3063cfe3; shr %cl; sub/and/add/xor` mixing) executes
in sessions of eight 4-byte groups. Each group is preceded by an
identical 27,666-instruction generation segment (456 unique PCs, no
conditional branches; period 27,805 records between writer hits,
verified PC-identical across all intervals of session 1), so one word
generation is a single straight-line periodic circuit like the mixer
round. Four call sites occur inside the period (RVAs `0x5920a`,
`0xa5e1c`, `0xa692e`, `0x182505`) plus push/pop, both needing emitter
support. The D4 session is the second one (writer hits from record
762282; the seven words feeding the 31-byte input start at record
790087 and end at the copy loop at records 957163..957354). Lifting
the generation period and mapping its session-entry state to the
cold-chain state produced by the already-lifted source32 stages
remains the next step; until then `ColdHeapFields` (including the D4
31-byte input) stay explicit genesis inputs.

Clean-environment acceptance for the current lifted state: full
workspace tests pass with an empty environment (no `PERUN_*` vars;
private gates skip cleanly), Clippy `-D warnings` is green, and the
private gates pass together — `cold_heap_chain` (complete CPIM 2/2 via
the prologue), `digest_prologue_corpus` (2/2 full final state),
`end_chain_corpus` (all stage outputs plus assembled 617-byte state,
2/2). A fresh-SPIM synthetic provisioning attempt (`ec=0`) is still
blocked by the two genesis boundaries above (D4 generator period and
End/WarmState entry genesis); no such attempt is claimed.

---

## 88. D4 input generator lifted; gap structure measured — 2026-12-23

`d4_input_gen` executes the measured generator segment (records
734616..957355 of tb-cold-unified-v3: eight identical
27,805-instruction periods — 27,666-instruction r14 word generation
plus the 139-instruction per-byte writer block at RVA `0xa5cf6` —
then copy setup and the copy loop into the allocator input buffer).
222,739 executed instructions, 588 unique PCs, no conditional
branches; the two in-image calls per period (RVAs `0xa5e1c`/`0xa692e`,
callee bodies `0x59100`/`0x182400` present in the stream) are modeled
as push/pop stack effects with callees inline, and the heap table at
`0x7ffff77fc000` (0x2000 bytes) plus the frame window anchored at
entry RBP carry the state. `tools/transpile_d4_input_gen.py` asserts
exact loop reconstruction and recovers the entry read-before-write
bytes (frame 64, heap 2552, input pre-bytes 4; identical counts on
both lineages) from first-load destination registers in the trace —
no checkpoint dump exists at the segment entry (first dump is
source32a at record 1839946).

Gate: generated 31 bytes == D4 bundle input, final GP == trace GP at
copy end, and composition generated-input -> lifted D4 circuit ==
native D4 output checkpoint, on **2/2 lineages**.

Gap structure measured for the remaining genesis: gap0 (trace entry
to session1 generation, records 0..405193) spans 36,060 unique PCs
including wrapper/libc code (250 conditional PCs, 192 call/ret PCs),
so it is not a straight-line liftable segment; the session-entry
state genesis from SPIM/entropy remains the deep boundary. GapA
(between generator sessions, records 627633..734616) is mostly
in-image (8,895 unique PCs, 4 conditional PCs, 16 call/ret PCs) and
is the next liftable segment. `ColdHeapFields` stay explicit until
gap0/gapA entry genesis lands; the generator circuit itself is now
closed over its explicit entry state.

---

## 89. GapA external-call semantics; End pretail provenance scoping — 2026-12-23

GapA (records 627633..734616, between generator sessions) has an
identical PC stream on both lineages, but its 16 dynamic calls are all
indirect and external: eight `call [rbp-0x168]` allocator calls (96
records each, Bionic-side body at `0x4fd630`-relative PCs) returning
arena pointers in `0x7ffff78c8100..0x7ffff78ca400` with a bumped
counter in RDX (4..11), and eight `call r14` register-buffer calls
(115 records each, r14 = `0x7ffff7b76600`) returning status codes
0xc..0x13 while shuffling RDX/RSI by +-1. The four conditional
branches in the segment each execute exactly once (records
82..112). Faithfully lifting gapA therefore requires modeling the
external allocator's exact slot reuse (returned pointers are not a
simple bump sequence: a400, 8b00, 8100, 9500, 9a00, 9000, 8600, 9f00)
and the register-buffer call semantics, not just straight-line
transpilation; gapA is deferred until those semantics are identified
from the call effects. Gap0 (records 0..405193) remains wrapper/libc
region (36,060 unique PCs, 250 conditional PCs) and is not
straight-line liftable.

End pretail provenance scoping: existing captures do not cover the
pretail entry genesis — `tb-end-matrix2-end1/end.trace.bin` starts at
the tag-round entry `0x149170`, and `pretail.trace.bin` captures start
at the pretail block itself (75,002 records). Deriving the pretail
entry state (544-byte source at `0x7ffff7833800`, heap, frame) from
ProvisioningEnd inputs requires a new full-End oracle capture from
the `uv5t6nhkui` entry with checkpoint dumps at the pretail boundary,
after which the segment can be censused like the other lifts. The
617-byte assembly (§87) and all downstream End circuits are already
closed over that boundary.

---

## 90. Inter-session gapA lifted with allocator stubs — 2026-12-23

`gap_a` executes the segment from the first generator session's
copy-setup entry (record 627652) to the second session's generation
start (734616): 106,964 instructions, 8,675 unique PCs, identical
stream on both lineages. The 16 one-time indirect calls are Bionic
`malloc` (slot `[rbp-0x168]` holds `&malloc` at libc offset 0x19630)
and `free` (r14 = libc offset 0x19600), identified via the case
`maps.txt` against the sysroot libc symbol table. Semantic stubs:
malloc returns the next pointer from the explicit allocator sequence
in the state (measured pointers in the arena
`0x7ffff78c8100..0x7ffff78ca400`; allocator genesis at segment entry
remains a boundary), free is a no-op (verified by post-call GP
read-before-write analysis: only RAX, which malloc defines, is ever
read after a call before being rewritten). The four one-time
conditional branches are a memcpy-style alignment dispatch whose
outcomes are layout-constant functions; the emitter follows the
measured path. The segment also carries a full SSE cascade
(paddd/psubd/pxor/pand/por/pmulld/movdqa/pshufd/pmulld/pmovzxdq/
pextrq/pextrd/pinsrd/movd/movq/pslld/psrld), emitted over a portable
`[u8;16]` lane model; no XMM register is read before written at
entry. Entry memory (frame 120B, arena 224B, table 144->2696B with
the following generator segment's pass-through RBW merged, heap64
16B, depot-src 4B, input-buf 8B) is recovered from first-load
destination registers in the trace.

Gate: final GP == trace GP at session-2 entry, and final frame/table
bytes at the D4 generator's entry RBW offsets match its recovered
entry bundle, on **2/2 lineages** — the gen->gapA->gen chain is now
closed over explicit entry states at both ends (gap0 exit state and
allocator sequence remain the boundary inputs).

Remaining for full cold genesis: gap0 (trace entry -> first generator
session, wrapper/libc region, not straight-line liftable as one
segment), the post-copy region between session2 and the source32a
checkpoint (records 957355..1839946, includes the third generator
session), and End/WarmState entry genesis (§89 capture gap).

---

## 91. Post-copy segment A lifted — 2026-12-23

`seg_a` executes records 957355..1133417 (176,062 instructions,
2,761 unique PCs, PC stream identical on both lineages): the first
chunk after the second generator session's copy loop. No external
calls (three in-image calls modeled as push/pop of the return
address), four one-time conditional branches on the measured path,
no SSE. `div` (32-bit) needed emitter support (EDX:EAX quotient/
remainder via u128). Memory classes are frame (dominant), the
generator table, and small heap64/input windows; entry RBW recovered
from first-load registers (frame 81B, table 60B, heap64 17B,
input_buf 8B) merged with pass-through bytes of the following
segment. Gate: final GP == trace GP at the following segment entry
on **2/2 lineages**.

Chain status from trace entry: gap0 (unlifted wrapper) -> gen
session1 -> gapA -> gen session2 -> segment A -> segment B
(0x170001 region) -> segment C (0x16c03f again) -> segment D
(0xb/0xc regions) -> gen session3 (10 periods before source32a) ->
source32a checkpoint. Remaining lifts are segments B, C, D in that
order, then the interleaved gen/source32/D4/F8 region.

---

## 92. Segment B lifted (sub-frame segment) — 2026-12-23

`seg_b` executes records 1133417..1199998 (66,581 instructions, 983
unique PCs, identical stream on both lineages). The segment executes
inside a callee frame entered during segment A (entry RBP is the
callee frame pointer, RSP-derived stack range is a 0x414-byte window
`[RSP-0x60, RSP+0x3b4]`); the core frame window is therefore anchored
at entry RSP (`RSP-0x800`, length 0x1000) rather than RBP. One
in-image call (push/pop modeled), four one-time conditional branches
(shared dispatcher code with segment A), 31 unique `div` sites
(32-bit, u128 quotient/remainder). Two census extensions were needed
and are now part of the seg_b transpiler: read-modify-write entry
bytes are recovered by inverting the transform chain from the first
subsequent plain load, and `cmp`/`test` entry bytes are recovered by
look-ahead to the first flag consumer's observed outcome (only
exact-equality outcomes resolve). A saved-RBP slot pushed before the
segment and popped at its callee epilogue is recovered from the pop
destination register. Gate: final GP == trace GP at segment C entry
on **2/2 lineages**.

Chain status: gap0 (unlifted) -> gen s1 -> gapA -> gen s2 -> segA ->
segB -> segC (0x16c03f region, records 1199998..1428514) -> segD
(0xb/0xc regions) -> gen s3 (10 periods) -> source32a checkpoint.

---

## 93. Segment C lifted — 2026-12-23

`seg_c` executes records 1199998..1428633 (228,635 instructions,
2,519 unique PCs, identical stream on both lineages): the
0x16c03f-region chunk with no conditional branches and no calls.
The segment passes through three RBP values (sub-frame, second
callee frame, main frame); the frame window is anchored at entry
RSP with length 0x5500 covering the absolute stack range. Entry
RBW recovery (frame 457B, table 296B) required two extensions over
earlier transpilers, now in `transpile_seg_c.py`: cmp/test
first-read bytes whose flag outcomes do not pin the value (here a
dword compared against 1 with a not-equal outcome) are deferred and
resolved by a backward scan to the last plain store before segment
entry (forward-transformed through intervening RMW ops); RMW-chain
inversion and cmp look-ahead carry over from seg_b. Gate: final GP
== trace GP at segment D entry on **2/2 lineages**.

Chain status: gap0 (unlifted) -> gen s1 -> gapA -> gen s2 -> segA ->
segB -> segC -> segD (0xb/0xc regions, records
1428633..1559528) -> gen s3 (10 periods) -> source32a checkpoint,
with further gen groups interleaved through the source32/D4/F8
region up to record 2177636.

---

## 94. Segment D lifted — 2026-12-23

`seg_d` executes records 1428633..1559665 (131,032 instructions,
9,691 unique in-image PCs plus external span PCs excluded as stubs;
identical stream on both lineages): the 0xb/0xc-region chunk between
segment C and the third generator session. It contains eight Bionic
`malloc` calls and eight `free` calls (same slot/function-pointer
identities as gapA; malloc modeled by the explicit pointer sequence,
free as no-op), one in-image generator-callee call, and two
256-iteration conditional loops (`je` sites at 0xc7937/0xc8462, each
executed 256 times) emitted on the measured path via exact-period
decomposition (255 identical iterations + traced exit). `movdqu`
needed emitter support alongside `movdqa`. Entry RBW recovered:
frame 198B, arena 84B, table 2792B (with following-session
pass-through merge), heap64 16B, input_buf 8B. Gate: final GP ==
trace GP at the third session entry on **2/2 lineages**.

Chain status: gap0 (unlifted) -> gen s1 -> gapA -> gen s2 -> segA ->
segB -> segC -> segD -> gen s3 (10 periods to the source32a
checkpoint) -> interleaved gen groups through source32/D4/F8 to
record 2177636 -> pre-planter checkpoint. Remaining genesis gaps:
gap0 entry state, the interleaved post-s3 region segment boundaries,
allocator sequences at gapA/segD entries, and End entry capture.

---

## 95. Third generator session lifted — 2026-12-23

`gen_s3` executes records 1559528..1839946 (280,418 instructions,
1,161 unique in-image PCs, identical stream on both lineages): ten
identical 27,805-record generation periods (the same circuit family
as the D4 generator sessions, with the in-image callee calls at
0xa5e1c/0xa692e modeled as push/pop), then a transition tail with one
Bionic `malloc` call returning the cold buffer pointer
`0x7ffff78a22a0` (explicit allocator sequence of length 1), an
in-image call into the source32a region, and the entry to the
source32a checkpoint. One conditional branch executes once in the
tail. New emitter support: full 32/64-bit `mul`. Entry RBW recovery
uses the full seg_c suite (RMW chains, cmp/test look-ahead, deferred
cmp backward resolution, push/pop slot recovery).

Gate: final GP == trace GP at the source32a entry and the cold
buffer tail == source32a checkpoint bundle `tail`, on **2/2
lineages**. Checkpoint bundle GP/frame are dump-shifted (-0x30 RBP,
few records late) relative to the trace, so frame scratch bytes
below the main frame in the dump window are not compared.

Chain status: gap0 (unlifted) -> gen s1 -> gapA -> gen s2 -> segA ->
segB -> segC -> segD -> gen s3 -> source32a checkpoint -> [interleaved
region: source32a/b/c, D4, source60 circuits (lifted, bundle-gated)
with further generator groups at records 1981931..2177636] -> F8 ->
pre-planter checkpoint. Remaining: gap0 entry genesis, the
interleaved-region segment boundaries between the checkpoint
circuits, allocator sequences, and End entry capture.

---

## 96. Interleaved region mapped (source32a checkpoint -> pre-planter) — 2026-12-23

Record map between the source32a checkpoint (1839946) and the
pre-planter checkpoint (2320554), PC stream identical between
lineages where checked:

- 1839946..1948678 (0x14 region): source32a entry (0x1402fe, lifted
  `end_source32a`), source32b entry (0x140c66 at 1842191, lifted
  `end_source32b`), source32c entry (0x148936 at 1944719, lifted
  `start_source32c` passes). Between b-entry and c-entry there are
  ~8 chunks of ~12k records starting at 0x143bde, 0x1447b4,
  0x144a88, 0x144ec8, 0x145387, 0x14559b, 0x1457a8, 0x1459df — only
  the first matches a lifted core's entry site; the rest are
  unlifted passes/glue whose effects fall outside the projected
  subsets the existing gates assert.
- 1949629..1953514 (0xc region): source32c tail, D4 entry (1950122,
  lifted `cold_d4`), source60 entry (1950547, lifted
  `end_source60`).
- 1954402..2177384: eight generator periods (0xa5e21 runs of 27,415
  records) interleaved in order with the source60 tail, F8 entry
  (2065632, lifted `cold_f8` at 0xcff1a) between periods 4 and 5.
- 2177854..2320554 (0xd region, ~142k records): unlifted dispatcher
  chunk ending at the pre-planter checkpoint (0xdd511 at 2320554);
  its tail writes the mixer-entry frame slots derived in SS86.

Remaining lifts in flow order: the ~8 unlifted 0x14 chunks between
source32b and source32c entries, the small transitions between
checkpoint circuits (c-mid->D4, D4->source60), the fourth generator
session periods (same circuit as gen s1/s2/s3 allowlist, entry
states after source60/F8), and the 0xd dispatcher chunk. Gap0
(wrapper/libc region before session1) and End entry capture remain
the deepest boundaries.

---

## 97. Chunk1 after source32b lifted — 2026-12-23

`chunk1` executes records 1851961..1863441 (11,480 instructions, 674
unique PCs, identical stream on both lineages): the first unlifted
pass after the source32b circuit, ending with a Bionic `malloc` call
(slot `[rbp-0x88]`, 0x404 bytes) whose arena pointer feeds the next
chunk. Because the segment ends exactly at the malloc return point,
the stub also reproduces the observed caller-saved clobbers
(`rdx`/`rdi` at the return record; only indices 3/5 diverged without
them). No conditional branches; entry RBW is small (frame 52B, table
8B). Gate: final GP == trace GP at the following chunk entry on
**2/2 lineages**.

Chain status: ... -> gen s3 -> source32a (lifted) -> source32b
(lifted) -> chunk1 -> chunk2 (0x1447b4, records 1863441..1878237)
-> chunk3 (0x144a88) -> chunk4 (0x144ec8) -> chunk5 (0x145387) ->
chunk6 (0x14559b) -> chunk7 (0x1457a8) -> chunk8 (0x1459df) ->
source32c entry checkpoint. Each remaining chunk follows the same
lift pattern (small, mostly straight-line, occasional malloc/free
stubs at chunk tails).

---

## 98. Chunk2 lifted — 2026-12-23

`chunk2` executes records 1863441..1878237 (14,796 instructions, 165
unique in-image PCs): the same pass shape as chunk1 (table->arena
transform ending with malloc), malloc modeled with its observed
rdx/rdi clobbers. Gate: final GP == trace GP at chunk3 entry on
**2/2 lineages**. Remaining chunks 3-8 follow at records 1878237,
1884286, 1891731, 1905984, 1918702, 1931682 (anchors 0x144a88,
0x144ec8, 0x145387, 0x14559b, 0x1457a8, 0x1459df) to the source32c
checkpoint at 1944719.

---

## 99. Chunks 3-7 after source32b lifted — 2026-12-23

`chunk_n::chunk3..chunk7` lift the five repeated table->arena passes
after source32b (records 1878237..1931682; 6,049/7,445/14,253/12,718/
12,980 instructions, each ending with a Bionic malloc call modeled
with its observed pointer plus rdx/rdi clobbers). All five are small
SSE-table transforms; the census gained one extension, now in the
chunk transpilers: an SSE load whose XMM value never reaches a GP
extraction is resolved by the same backward last-writer scan used for
deferred cmp bytes (here the byte at `[rbp-0x1c8]` feeds a SIMD
cascade). Gates pass on **2/2 lineages** for all five chunks. Chunk 8
(records 1931682..1944719, entry 0x1459df, 3092 unique PCs, no calls,
`arena`+`cold` reads, `arena` writes) is the last chunk before the
source32c checkpoint.

---

## 100. Chunk8 lifted; all post-source32b passes before source32c closed — 2026-12-23

`chunk_n::chunk8` executes records 1931682..1944719 (13,037
instructions, 3,092 unique PCs, no calls, no conditional branches):
the last pass before the source32c checkpoint entry at 0x148936. It
reads/writes the cold buffer (entry RBW includes all 32 bytes of the
cold tail: frame 176B, arena 1104B, table 40B, cold 32B) and needs
no malloc stub (`MALLOC_CALLS = 0`). Gate: final GP == trace GP and
cold tail == source32c checkpoint bundle tail, on **2/2 lineages**.

With chunks 1-8 lifted, the entire path from the source32a checkpoint
(1839946) to the source32c checkpoint (1944719) is now covered by
lifted circuits: source32a -> source32b -> chunk1 -> chunk2 ->
chunk3..7 -> chunk8 -> source32c. What remains in the cold-genesis
track: gap0 (wrapper/libc entry region before gen s1), the allocator
sequences at gapA/segD/chunks entries, the transitions between the
lifted checkpoint circuits in the source32c->pre-planter region
(c-mid->D4, D4->source60, gen s4 interleaved with source60/F8), and
the 0xd dispatcher chunk before pre-planter; plus the End entry
capture for pretail genesis. No fully synthetic fresh-SPIM `ec=0` is
claimed yet.

---

## 101. Post-source32c transition lifted — 2026-12-23

`postc` executes records 1948667..1950122 (1,455 instructions, 369
unique in-image PCs): from the end of the second source32c pass to
the D4 entry at 0xcd4cf. It contains eight Bionic `free` calls (each
a 115-record libc span) verified dead by post-call read-before-write
analysis (no caller-saved register is read before being rewritten),
followed by the in-image dispatcher path into D4. The frame window is
anchored at entry RBP with the string-read buffer above it
(`RBP-0x800`, length 0x4d00; stack range RBP-0x218..RBP+0x44b4);
input_buf window extended to 0x60 (reads at +0x5b). Entry RBW:
frame 152B, table 16B, heap64 16B, depot 5B, input_buf 44B. Gate:
final GP == trace GP at D4 entry and written frame bytes == D4
checkpoint frame (window-shift corrected), on **2/2 lineages**.

Flow now covered by lifted circuits through the source32c checkpoint:
... -> source32a -> source32b -> chunks 1-8 -> source32c passes 1-2
-> postc -> D4. Next in flow: D4 -> source60 transition, the
generator session 4 interleaved with source60/F8, the F8 -> pre
transition, and the 0xd dispatcher chunk before pre-planter.

---

## 102. D4 -> source60 transition lifted — 2026-12-23

`postd4` executes records 1950122..1950547 (425 instructions, 218
unique in-image PCs): flat straight-line code from the D4 entry to
the source60 entry, no calls, no conditional branches; writes the
32-byte cold source60 region (cold+0x48..0x84). Entry RBW: frame 88B,
table 8B, heap64 16B, depot_src 76B (window 0x7ffff780f240..0x2c4),
input_buf 39B. Gate: final GP == trace GP at source60 entry and cold
source60 region == checkpoint bundle tail (cold+0x48, 0x3c bytes), on
**2/2 lineages**.

Flow covered by lifted circuits now runs: ... -> source32c passes ->
postc -> D4 -> postd4 -> source60 -> [generator session 4 periods
interleaved with source60 tail and F8 at record 2065632] -> F8 ->
F8->pre transition -> 0xd dispatcher -> pre-planter. Remaining
unlifted chunks in this region: the source60->F8 transitions and the
generator session 4 periods (the generator circuit is already lifted
in gen_s3; reuse for session 4 needs entry-state mapping), and the
0xd dispatcher chunk before the pre-planter checkpoint.

---

## 103. Source60 -> generator4 transition lifted; clock boundary modeled — 2026-12-23

`preg4` executes records 1953047..1954330 (1,283 instructions, 532
unique in-image PCs): from the end of the source60 circuit (last
`0xcddf5` store at 1953025 + epilogue) to just before the in-image
callee call at 0xa5e1c that enters the first generator-4 period. Two
boundaries are modeled:

- The sole Bionic `clock_gettime` call (slot `[rbp-0xb68]`, `rdi`
  points to a caller timespec at `rbp-0x44a0`, `rsi=0`) is modeled by
  `stub_clock_gettime`: writes the explicit frozen `clock_sec`
  (tv_sec = 1794997800, the freeze epoch; tv_nsec = 0) into the caller
  buffer and returns 0 in RAX. Verified by post-call RBW analysis: only
  RAX is read before being rewritten; the rcx/r11 clobbers are dead.
  The kernel later reads the tv_sec from the timespec and mixes it into
  a frame slot (`[rbp-0x1358]`), confirming the frozen-time boundary is
  real and explicit (no time value is baked into the core).
- The in-image callee call at 0xa5e1c is left outside this segment
  (segment ends at 1954330, right before it); the next segment starts
  at that call (span modeled push/pop as in the generator segments).

Entry RBW: frame 88B, table 732B, depot_src 12B, input_buf 8B; frame
window is RBP-anchored (`RBP-0x4500`, length 0x4500+0x50; stack range
`rbp-0x44a0..rbp`). No conditional branches. Gate: final GP == trace
GP at segment end on **2/2 lineages**.

Flow covered by lifted circuits through preg4: ... -> postd4 ->
source60 (bundle-gated circuit) -> preg4 -> generator-4 period entry.
Remaining in this region: the generator-4 periods interleaved with
the F8 entry (the generator circuit is already lifted; needs
entry-state chaining), source60->F8 transitions, the F8->pre
transition, and the 0xd dispatcher chunk before pre-planter.

---

## 104. Fourth generator region lifted (8 periods + F8 insertion) — 2026-12-23

`gen4` executes records 1954330..2177854 (223,524 instructions, 1,135
unique in-image PCs, identical stream on both lineages): from the
in-image callee entry (0x59100) right after the source60 tail through
eight generator-4 periods to the 0xd pre-planter dispatcher entry.
Structure: periods 1-3, 5-7 are identical 27,805-record periods (same
circuit as gen_s3); period 4 diverges at period offset 27687 into the
in-image F8 entry (0xcff1a, 12 F8 iterations, one Bionic malloc call
at 0xd0681 returning the 20-byte buffer at 0x7ffff78a43c0, plus
in-image 0xd0/0x57e sub-calls), and period 8 diverges at the same
offset into the 0xd pre-planter dispatcher path. No conditional
branches execute; in-image callee calls (0xa5e1c, 0xa692e) are
emitted as push/pop with callee bodies inline; malloc is modeled by
the explicit pointer sequence (length 1). Entry RBW: frame 168B,
table 2548B (with following region pass-through merge), depot_src 4B,
input_buf 28B. Gate: final GP == trace GP at the 0xd entry on **2/2
lineages**.

Flow covered by lifted circuits now reaches the pre-planter
dispatcher: ... -> preg4 -> gen4 -> 0xd dispatcher. Remaining in the
cold track: the ~142k-record 0xd dispatcher chunk before the
pre-planter checkpoint (0xdd511), gap0 (wrapper/libc before gen s1),
the allocator sequences as explicit inputs, and the End entry capture
for pretail genesis.

---

## 105. 0xd pre-planter dispatcher lifted — 2026-12-23

`seg9` executes records 2177854..2320554 (142,700 instructions,
10,028 unique in-image PCs, identical stream on both lineages): the
0xd dispatcher from the pre-planter region entry (0xd0068) to the
pre-planter checkpoint at 0xdd511. Eight Bionic `malloc` calls
(explicit allocator sequence, length 8) and eight `free` calls
(no-ops with dead caller-saved clobbers), no conditional branches.
The F8 insertion buffer window (`0x7ffff78a43c0`, 0x20 bytes) is part
of the state (written at segment start, later read). Entry RBW: frame
80B, table 256B, input_buf 28B. Gate: final GP == trace GP at the
pre-planter entry on **2/2 lineages**.

Cold-flow coverage by lifted circuits now runs: gen s1 -> gapA ->
gen s2 -> segA..D -> gen s3 -> source32a -> source32b -> chunks 1-8
-> source32c passes -> postc -> D4 -> postd4 -> source60 -> preg4 ->
gen4 -> seg9 -> pre-planter checkpoint. The remaining unlifted cold
boundaries are gap0 (wrapper/libc before generator session 1, which
includes the two M1 registration calls — not straight-line liftable),
the allocator sequences as explicit entry inputs, and the End entry
capture for pretail genesis.

---

## 106. Gap0 phase 1 lifted (libCoreADI block after the wrapper) — 2026-12-23

`gap0p1` executes records 83209..230969 (147,760 instructions, 10,385
unique in-image PCs, identical stream on both lineages): the
libCoreADI part of gap0 immediately after the shared libc prologue
call, containing eight Bionic `malloc` calls (explicit allocator
sequence, length 8) and one `free` call (`call rcx` into libc offset
0x28f90, pthread_rwlock_unlock; the final free at record 230853 is the
boundary of this segment). Four one-time conditional branches (the
same memcpy-style dispatch as gapA). Two emitter additions: `pcmpeqd`
and `blendvps` (implicit xmm0 mask in the two-operand legacy form) for
the SSE table transform. The free stub reproduces the observed
caller-saved clobbers (`rax/rcx/rdx/rsi/rdi` at the span return
record), and the frame window extends above RBP (length
0x44b0+0x800+0x5000) because the segment reads harness buffers there.
Entry RBW: frame 112B, arena 32B, table 280B. Gate: final GP == trace
GP at the segment end on **2/2 lineages**.

Gap0 structure measured: records 0..83209 are the libstoreservicescore
wrapper + shared libc prologue (call at 0xa1347 into libc 0x28f90, 31
records); 83209..230969 is gap0p1; 230969..239186 is the phase-2
wrapper block (18 conditional branches, 22 calls across 4268 unique
PCs); 239186..405193 is gap0 phase 3 (138k instructions, no
conditional branches, six malloc calls and eight free calls, harness
state at 0x55555555d800 plus the SPIM arena at 0x7ffff7814600). The
two remaining gap0 chunks are phase 2 (branchy wrapper) and phase 3.

---

## 107. Gap0 phase 3 lifted — 2026-12-26

`gap0p3` executes records 239186..405193 (166,007 instructions,
12,077 unique in-image PCs, identical stream on both lineages): the
libCoreADI block between the phase-2 wrapper and the first generator
session entry (0xa5bef). No conditional branches execute; nine Bionic
`malloc` calls (explicit allocator sequence, length 9) and eight
`free` calls (observed caller-saved clobbers reproduced from the
trace, same stub approach as gap0p1). The SPIM arena
(`0x7ffff7814600`, 0xf0 bytes) and harness state
(`0x55555555d800`, 0x160 bytes) are modeled windows; the depot/source
window is widened to 0xb0. Emitter additions for this segment:
`pshufb`, `pmovzxbq`, `pandn`, `psrad` (SSE helper set), `inc`/`dec`
flag producers (ZF/SF/OF with CF preserved) and `cmovbe`/`cmovg`/
`cmovl`/`cmove` predicates. Entry RBW: frame 124B, arena 440B, table
496B, harness 344B. Gate: final GP == trace GP at the generator-session
entry on **2/2 lineages**.

Flow coverage after this milestone: ... -> gap0p1 (83209..230969) ->
phase-2 wrapper (230969..239186) -> gap0p3 -> gen s1 -> gapA -> gen s2
-> segA..D -> gen s3 -> source32a/b -> chunks 1-8 -> source32c ->
postc -> D4 -> postd4 -> source60 -> preg4 -> gen4 -> seg9 ->
pre-planter. The only remaining unlifted cold segment is the phase-2
wrapper (8.2k instructions, 18 conditional branches, 22 calls), plus
the libstoreservicescore wrapper prologue (records 0..83209) and the
allocator sequences / End entry capture boundaries.

---

## 108. Gap0 phase 2 lifted — 2026-12-27

`gap0p2` executes records 230969..239186 (8,217 instructions, 3,969
unique in-image PCs, identical stream on both lineages): the branchy
wrapper block between gap0p1 and gap0p3. It contains 29 external libc
spans (Bionic `free` ×7, `malloc` ×2, pthread rwlock lock/unlock,
`lstat64`, `__errno`, plus the in-image callee at 0xa8d17, which is
emitted as push/pop with its body inline) and 18 conditional branches
forming exact counted loops. External spans are modeled as explicit
call-boundary effects: per-span post-register files (`span_regs`) plus
modeled-window writes (`span_writes`) captured from the trace, without
lifting libc. Two extra modeled windows carry the external compare
data: `checkbuf` (`0x7ffff78a06a0`, 0x20 bytes) and `tls_errno`
(`0x7ffff7ffd210`, 0x10 bytes). The two `rdtsc` reads are modeled with
the frozen TSC pair (`0xD5FAFC5001000` step `0x1000`).

Emitter additions: `rdtsc`, `mul`, `inc`/`dec` flags, `cmovbe`/
`cmovg`/`cmovl` predicates and the SSE forms `pmovzxbw`, `pmovzxbd`,
`packusdw`, `packuswb`, `pmullw`, `punpcklqdq`. The pack helpers were
fixed to the architectural signed-input unsigned-saturation semantics
(`packusdw`: signed dwords clamped to `0..0xffff`; `packuswb`: signed
words clamped to `0..0xff`, low 8 bytes from dst words then 8 from src
words). Entry RBW: frame 176B, arena 440B, table 828B, heap64 16B,
harness 344B, checkbuf 16B, tls_errno 4B. Gate: final GP == trace GP
at the phase-3 entry on **2/2 lineages**.

Flow coverage after this milestone: libstoreservicescore wrapper
(0..83209) -> gap0p1 -> gap0p2 -> gap0p3 -> gen s1 -> gapA -> gen s2
-> segA..D -> gen s3 -> source32a/b -> chunks 1-8 -> source32c ->
postc -> D4 -> postd4 -> source60 -> preg4 -> gen4 -> seg9 ->
pre-planter. Every libCoreADI block from gap0p1 through the
pre-planter checkpoint is now lifted. Remaining cold boundaries: the
libstoreservicescore wrapper prologue (records 0..83209), allocator
sequences as explicit inputs, and the End entry capture for pretail
genesis.

---

## 109. Warm lane audited and packaged as standalone `perun-warm` — 2026-12-27

Audit result: the warm execution path is complete over the compact state and
has **no code dependency on planter genesis, `mixer_genesis`, `preplanter`,
cold Start/End cores, Apple images, Bionic or capture files**. Every moved
module (`otp`, `warm`, `warmvm`, `state`, `identity`, `sha256`, `warm_source`,
`warm_source32`) now lives in a separate zero-dependency crate
`crates/perun-warm`; `perun-adi-core` depends one-way on `perun-warm` for
state/identity/sha256 and the cold-chain `warm_source32` generator, and
`perun-cli` depends on it for the Android Store identity hash.

Two real host/staging defects found during the audit were fixed:

- `otp::lstat` previously called host `symlink_metadata` on a fixed capture
  path `/home/admin/rig/cases/tM/adi-data/adi.pb`, printed inside
  `warm_static` as a 40-byte lookup range. That made the warm path depend on
  a host filesystem path and leaked an environment path into production data.
  The static range is removed from the generated `warm_static` (and rejected
  by `tools/transpile_warm_static.py`), and the lstat ABI is now host-free:
  it writes the frozen Bionic `statx` regular-file layout without opening any
  path, deriving the one timestamp the measured control flow compares from
  the paired warm-state word at `0x7ffff7877d48`. No host path, clock, or
  filesystem metadata remains in the warm path; header generation was
  verified inside a mount namespace with `/home/admin/rig` hidden.
- The legacy auxiliary-field addresses in `WarmState::to_case_bundle` were
  off by `0x1000` (`0x7ffff7878d48/7d7f` instead of `0x7ffff7877d48/7d7f`),
  so the 3/23-byte optional fields were never actually overlaid. With the
  host-free lstat the compact gate also passes with those legacy fields
  omitted on all 7 states (only the 32-byte source32 field remains required
  for the tb-end2-class state); the tag-8 wire format is preserved.

Packaging adds the packaged lifted IR at `crates/perun-warm/data/warm_program.bin`
(1,657,904 bytes, sha256 `cc6d699d9dfb4a4a…`, 65,755 instructions) and
`Program::embedded()`, so `warm_headers`/`warmvm` run with no external lift
directory by default. `--lift`/`--program` remain optional overrides. The
crate also carries its own CLIs (`warm_headers`, `warmvm`, `adi_state`) and
all warm gates: `state_cli`, `embedded_program`, `otp_corpus`,
`warm_register_census`, `warm_readset`, `start_otp_parity`, `warm_state`
(7/7 compact states, generated direct-copy PERUNST gate), plus the
`warm_source`/`warm_source32` checkpoint gates. Release binaries build with
no dependency on `perun-adi-core`; an isolated run with `/home/admin/rig`
bind-mounted empty reproduced the tb-end1 and tM MID/OTP byte-for-byte.
Workspace tests and Clippy are green, including the moved cold-chain gate
(`cold_heap_chain`, generated independent inputs=8). Warm remains independent
of planter genesis; the upstream cold genesis that produces the 384-byte
direct-copy and 32-byte source inputs for arbitrary fresh states is still an
explicit boundary and is not claimed closed.

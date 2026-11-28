# RESEARCH.md — Perun: Native Binary-Projection Runtime for Apple Client Attestation (FairPlay SAP and ADI)

**Project:** [lazyeel/perun](https://github.com/lazyeel/perun) · **Document class:** Interoperability research specification & reverse-engineering report · **Status:** Working end-to-end implementation (SAP protocol closed 2026-08-31; **Anisette v3 generated locally 2026-09-27 — § 5.8a**; ADI dispatcher end-to-end to its provisioning gate 2026-09-03, Windows lane frozen 2026-09-26 — § 5.8; live StoreKit client lane E2E 2026-09-07; store-command parity and resumable downloads 2026-09-13/14; mmap-bounded IPA replication) · **License:** [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)

---

## 1. Scope, Purpose, and Interoperability Basis

This document is a technical specification and research report for **Perun**, a native user-space runtime that projects and executes Apple's binary images directly on a Linux host — no CPU emulation — covering two target families:

- the 2013-vintage x86_64 **Mach-O** commerce images (CoreFP, CommerceCore, CommerceKit) that run the StoreKit client-attestation handshake (FairPlay **SAP**) end-to-end against Apple's live storefront endpoints;
- the Windows **PE32+** image `CoreADI64.dll` (iTunes for Windows, x86_64), whose ADI v3 attestation dispatcher runs end-to-end up to its provisioning gate (§ 5.8, open);
- the **x86_64** engine from Apple Music (`libstoreservicescore.so` + `libCoreADI.so`, taken from Apple's universal 4.9.6 APK), which generates Anisette v3 headers natively on this host — no Wine, no QEMU, no remote re-signing server (§ 5.8a, closed 2026-09-27). An arm64 copy of the same engine also runs, under `qemu-aarch64-static`, as a fallback.

It documents the binary maps, calling interfaces, memory invariants, network protocols, and measured performance of both lanes, and the verification commands that reproduce every claim with the shipped binary and stock tools.

The purpose of this work is **interoperability**: enabling an independently created program (a native Linux runtime) to interoperate with the public storefront protocol by identifying and analyzing those interface elements of a lawfully obtained, publicly distributed program that are necessary for interoperation. This is the classical reverse-engineering-for-compatibility activity contemplated by 17 U.S.C. § 1201(f) (reverse engineering for interoperability) and Directive 2009/24/EC Art. 5(3)/6 (observation, study, testing, and decompilation indispensable for interoperability of an independently created program), and it stays inside those boundaries:

- **No content decryption.** The documented protocol is a client-attestation session handshake; it neither decrypts nor circumvents any content-protection measure. The signature attests the *client*, not any media file.
- **No protection-defeat.** No anti-tampering, anti-debugging, or integrity self-check exists anywhere on the documented path (verified — the poison experiment of § 4.2 plants `int3` at 156 sites and no integrity check fires). Where the guest's environment assumptions conflict with the host's (segment registers, timestamp instructions, libc ABI), Perun adjusts the *environment* (binary projection, static timing normalization), never any protection logic.
- **No redistribution.** The proprietary images are never committed or shipped; users obtain them locally from Apple's public update servers (§ 2).
- **Minimum interface surface.** The runtime answers the guest's imports with deterministic degenerate responses (null handles, empty structures) rather than reimplementing any protected expression.

Terminology throughout follows this framing: *binary projection* / *compatibility layer* (not "emulator crack"), *static timing normalization for deterministic execution* (not "anti-check patch"), *client-attestation protocol implementation* (not "DRM bypass"), *native execution environment* (not "protection circumvention"). All Apple marks and names are used strictly descriptively and remain the property of Apple Inc.

---

## 2. Ground-Truth Binary Map

Target corpus: the commerce pair from Apple's public OS X 10.9 Mavericks update package `OSXUpd10.9.pkg` (package `041-98128-A_SYPWICN3KH`, `swcdn.apple.com`; also mirrored in howett.net's software update catalogs). The same obfuscated export family has shipped in every macOS release since 2013.

| Image | Load base (vmaddr) | Size (B) | SHA-256 | Role |
|---|---|---|---|---|
| `CoreFP` | `0x7FF8_0400_0000` | 29 014 912 | `f19141336be4198d0f8991bb00017c915efc7aeaece36c345f7faa1237ea6074` | FairPlay cryptographic engine (obfuscated exports, key material) |
| `CommerceCore` | `0x7FF8_0800_0000` | 207 744 | `c5401e57402230f3c876409d295319ddf1e61287bc882683c5d61277be7bc1f2` | Storefront configuration helpers (`_get_mac_address`) |
| `CommerceKit` | `0x7FF8_0C00_0000` | 3 271 840 | `b84ff12c21987856c0a17b78f1ad82b73195a6dec5f3b208a17d245555a2c8a2` | SAP session orchestration; public entry points (this doc's § 3) |
| `CoreFP.icxs` | served via shim `open()`/`read()` | 5 288 352 | `473e78af86979f5bd4f6269561caf770b3d16c098d918846eeac8cdd2fe6566a` | Key-container blob CoreFP reads via `./../CoreFP.icxs` |

`storeagent` is **not mapped** (measured 2026-09-02): its symbol table defines only `__mh_execute_header` and `radr://5614542`, and a cross-reference of every bind and lazy-bind entry across the other three images resolves zero imports against it — the protocol runs end-to-end without its mapping (verified against live endpoints with reference-identical context, exchanges, and signature). The reference runtimes map it for layout parity only.

Asset acquisition is zero-config: on first use the built-in fetcher (§ 6.4) downloads the four images by range-reading ~32 MB of the public 1.28 GB update package and verifies each SHA-256 against the table above. Nothing proprietary ships with Perun; users without the fetcher may extract the same files from the public package by hand (the pinned digests are the acceptance criteria).

### 2.1 The `_fp_dh_*` symbol family and the state anchor `0x2bbe90`

CommerceKit's symbol table contains **734 exported symbols named `_fp_dh_<hex32>`** (n_type `0xf` = N_SECT|N_EXT), distributed: 623 in `__TEXT,__const`, 78 in `__TEXT,__text`, 15 in `__TEXT,__cstring`, 7 in `__DATA,__const`, 5 in `__DATA,__data`, 6 in `__DATA,__common`. Two of them sit exactly at the addresses of interest:

- `0x2bbe90` → **`_fp_dh_ac0942c4ee826d185e125f123fffe9b1`** (`__DATA,__common`, zero-initialized at load; 12 code cross-references `lea reg,[rip+…]`).
- `0x2bba90` → **`_fp_dh_2735339b87dfe0d4277c8821598c4081`** (`__DATA,__data`, initialized content `2f 00 00 00 … c0 ba 2b 00 … ba bc b1 30 …`; 14 code cross-references). The initial content is `2f 00 00 00 …` (= 47); the next qwords hold pointers into the same table region (`c0 ba 2b 00 …`, `ba bc b1 30 …`). This is the obfuscated dispatcher's selector-table head; the `200` passed to `SAPExchange` is a caller-side protocol version, distinct from this image-internal constant.

These are the internal state anchor (context/session pointer chain) and the dispatch-selector table of the obfuscated control flow, respectively. The names are Apple's obfuscation, not my labels.

**Stamper.** At `CommerceKit+0x94191`: `mov dword ptr [rax+0x2d8], ecx` — the exchange round-2 completion stamp; the reference run writes `0x12db3c9a` there at session-key finalization. Byte-verified: opcode bytes `89 88 d8 02 00 00` at file offset `0x94191` in `__TEXT,__text` (vaddr == file offset for this image's `__TEXT`).

### 2.2 The PE32+ target: `CoreADI64.dll`

The Windows-side target is Apple's `CoreADI64.dll` from iTunes for Windows (x86_64, statically linked MSVC CRT). Ground truth, all reproduced with `perun info` / `perun call --verbose` and `objdump -x` on the shipped binary:

- PE32+ x86_64 image, **7 sections** (`.text .rdata .data .pdata .gfids .rsrc .reloc`), preferred load base `0x7c800000` (entry at `0x131b00`).
- **Exactly two exports**: `vdfut768ig` (the ADI operation entry) and `cvu8io98wun` (the init entry: writes `[rcx+0] = 0x2000000001`, `[rcx+8] = 0`, returns `0x0`; `rdx` ignored — § 5.8).
- Import surface: **KERNEL32 93 / ADVAPI32 7 / SHLWAPI 2 / SHELL32 1** — 103 imports total, statically linked CRT, zero CRT DLLs, and **zero network-related imports** (the fpinit provisioning handshake lives in the caller, iTunes, not in this DLL).
- Before the dispatcher runs, the statically linked CRT startup probes `LoadLibraryExW("api-ms-win-core-synch-l1-2-0")` and `("api-ms-win-core-fibers-l1-1-1")` (two calls each); the shim answers both with the main-module token during the static-init phase.
- The iTunes 12.13.11 build (1,720,672 bytes) reproduces the same ground truth: identical gate behavior, identical 37/1/46 immediate counts, and the same 4-DLL/103-import/2-export surface.

The DLL is not committed or distributed; users obtain it locally from Apple's public iTunes distribution (extraction steps in the README).

---


## 3. Entry-Point Specification (CommerceKit, System V AMD64 ABI)

All five entry points are exported symbols; Perun resolves them from the image's classic symbol table (the 10.9 images do not carry these entries in the export trie) and calls them on a dedicated guest stack (§ 4.1). Argument order and out-parameter conventions verified against the reference interposer behavior.

| Export | Role | File offset (`__TEXT`) | Signature (inferred) |
|---|---|---|---|
| `_cp2g1b9ro` | **SAPInit** | `0xa40b0` | `int32 f(u64 *ctx_out, const FairPlayHWInfo *hw)` |
| `_Mib5yocT` | **SAPExchange** | `0x88cd0` | `int32 f(u32 ver, const FairPlayHWInfo *hw, u64 ctx, const void *in, u64 in_len, u64 *out_ptr, u64 *out_len, i32 *state)` |
| `_Fc3vhtJDvr` | **SAPSign** | `0x123af0` | `int32 f(u64 ctx, const void *in, u64 in_len, u64 *out_ptr, u64 *out_len)` |
| `_IPaI1oem5iL` | **SAPTeardown** | `0xba0e0` | `int32 f(u64 ctx)` |
| `_jEHf8Xzsv8K` | **DisposeStorage** | `0xa1250` | `int32 f(u64 out_ptr_bridge)` |

Entry bytes verified in-image (identical across all reference-correct runs):

```
_cp2g1b9ro  @ 0xa40b0 : 55 48 89 e5 41 57 41 56 41 55 41 54 53 48 81 ec 98 02 …
_Mib5yocT   @ 0x88cd0 : 55 48 89 e5 41 57 41 56 41 55 41 54 53 48 81 ec 98 18 …
_Fc3vhtJDvr @ 0x123af0: 55 48 89 e5 41 57 41 56 41 55 41 54 53 48 81 ec 38 1d …
_jEHf8Xzsv8K@ 0xa1250 : 55 48 89 e5 53 48 83 ec 28 48 89 fb c7 45 f4 d9 5b ff ff …
_IPaI1oem5iL@ 0xba0e0 : 55 48 89 e5 41 57 41 56 41 54 53 48 81 ec 90 02 …
```

`FairPlayHWInfo` — the 24-byte hardware-fingerprint block passed to init and exchange: `u32le length (=6) ‖ MAC[6] ‖ zero padding to 24 bytes`.

The **CoreFP** engine is reached through `dlsym`-table lookups of six obfuscated exports (`_WIn9UJ86JKdV4dM`, `_X46O5IeS`, `_YlCJ3lg`, `_dku592fbFAj`, `_fdjkDSAFjklaf2s`, `_lxpgvVMLd0S7uRl`); the shim `dlsym` answers from the loaded CoreFP image, exactly as the reference runtime does. `CommerceCore` contributes `_get_mac_address`. None of these names are invented here; all exist natively in the 10.9 binaries and are byte-searchable.

---

## 3.1 SAPInit — context creation

- **Input:** `hw` = the 24-byte `FairPlayHWInfo` block (§ 3).
- **Behavior:** allocates and initializes the session context in the guest heap (first allocation at `0x7FF7_B000_0250` in the reference layout — an address Perun reproduces exactly); formats internal state anchors (including the `0x2bbe90` chain head) and seeds the obfuscated dispatcher.
- **Return:** `0`; `*ctx_out` = context handle (observed `0x7ff7b0000250`).
- **Measured:** 0.598–0.623 ms (mean **0.613 ms**, N=3 release runs, reported by the shipped binary; § 6.2).

## 3.2 SAPExchange — two-round key establishment

Perun drives exchange as the reference does: two calls with the same context.

- **Round 1** input: the DER root certificate downloaded from `https://s.mzstatic.com/sap/setup.crt` (2 385 bytes total: 6-byte envelope `01 02 00 00 04 16` + 2 379 bytes DER beginning `30 82 04 12`; live-verified 2026-09-01, HTTP 200 via the Configurator UA). Output: **354-byte client request `req1`**; guest state slot transitions to **1**.
- **Round 2** input: the 1 428-byte server reply extracted from the plist response. Output: empty/disposable buffer; state slot transitions to **0** and the stamper at `+0x94191` writes the finalization value (reference: `0x12db3c9a`). Session keys are now established in the context.

Per-call return code: `0` on success; non-zero aborts.

## 3.3 SAPSign — action signature

- **Input:** arbitrary payload bytes (Perun's smoke test: a 27-byte ASCII string; production use: the serialized login/purchase POST body).
- **Output:** a **501-byte** binary signature block (first 4 bytes `02 ce 1a 46`, stable header across sessions; remainder session-ephemeral). Serialized as Base64 and sent as the `X-Apple-ActionSignature` HTTP header on storefront requests.
- **Measured:** 1.00–1.20 ms (mean **1.09 ms**, N=3 release runs; § 6.2).

## 3.4 Teardown / disposal

`SAPTeardown(ctx)` destroys the session; `DisposeStorage(oPtrBridgeAddr)` frees guest-heap output buffers. DisposeStorage's argument convention is a Perun discovery: the guest expects the **bridge-page address** (the out-pointer cell), not the returned heap pointer — passing the heap pointer leaves a detectable state residue (`state+0x2e8` low byte `0x90` vs. reference `0x02`). The reference interposer's convention is reproduced exactly.

---

## 4. System Invariants

### 4.1 Virtual-memory topology

```
0x0000_0000_0000_1000   (page-zero guard)
0x0000_0000_1000_0000   ZERO_DATA_PAGE        (RO, zero-filled; inert data imports)
0x0000_0001_0000_0000   RETURN_PAGE           (RWX thunk `FF D0 F4 00…`; magic 0x1_0000_0002)
0x0000_3000_0000_0000   SCRATCH               (1 MiB RW)
0x0000_4000_0000_0000   SHIM_TABLE             (import resolution slots)
0x0000_6000_0000_0000   BRIDGE pages          (4 KiB per pointer argument, monotone)
0x0000_7FF7_B000_0000   guest heap bottom     (64 MiB arena, 16-byte align, C semantics)
0x0000_7FF7_B400_0000   guest heap top
0x0000_7FF7_BF80_0000   guest stack bottom    (8 MiB)
0x0000_7FF7_C000_0000   guest stack top  = GUEST_ENTRY_RSP (rsp0 = top − 8)
0x0000_7FF8_0400_0000   CoreFP
0x0000_7FF8_0800_0000   CommerceCore
0x0000_7FF8_0C00_0000   CommerceKit
0x0000_7FF8_1000_0000   (storeagent's reference base — not mapped, see § 2)
```

Key invariants:

1. **Guest stack.** The reference emulator maps 8 MiB ending exactly at `0x7FF7_C000_0000` and enters the guest with RSP at that top edge. The obfuscated code folds entry-frame bytes into its scratch-pointer arithmetic (a 16-byte entry shift moves every later frame), so the entry frame must match the reference byte-for-byte: `[rsp0−8] = 0x1_0000_0002` (the `call`-pushed return address into the return thunk at `0x1_0000_0000`, whose bytes are `FF D0 F4` — `call rax; hlt`). Guest `ret` lands on the `hlt`, which faults as SIGSEGV with RIP inside the thunk; Perun's SIGSEGV handler recognizes the exact RIP (0x1_0000_0000 or +2) and bounces to the trampoline landing pad, restoring the host frame. **Return page = `0x1_0000_0000`, return magic = `0x1_0000_0002`.** (Do not confuse with `ZERO_DATA_PAGE = 0x1000_0000`, a separate read-only zero page for inert data imports — pinned fixed, not ASLR-random, because data slot values end up in key material.)
2. **Guest heap.** Fixed 64 MiB arena `[0x7FF7_B000_0000, 0x7FF7_B400_0000)`, custom allocator reproducing C `malloc` semantics: 16-byte alignment (`ALIGN = 16`), a 16-byte (aligned `size_t`) size prefix per block, `free`/`malloc_size` walk the prefix, user blocks **not** zeroed on allocation (fresh mmap pages are zero; the reference never zeroes — an early shim that zeroed on alloc corrupted the parity, and a later one that zeroed via `calloc` diverged from the reference heap walk). Host `malloc` is unusable here: CoreFP calls `malloc_size` on pointers it did not allocate, and `DisposeStorage` frees pointers from the arena.
3. **Bridge pages.** One 4 KiB page per pointer argument, allocated monotonically from `0x6000_0000_0000` in the reference's exact order (init: `ctx`, `hw`; exchange: `hw`, `iBuf`, `oPtr`, `oLen`, `rc`; sign: `iBuf`, `oPtr`, `oLen`). The guest writes results through these cells; the runtime reads them back after return. Sign/dispose pass the bridge address of the out-pointer cell (§ 3.4).
4. **Stack-cursor discipline.** Guest frames interleave with shim frames; the obfuscated dispatcher reads "uninitialized" stack slots, so **every shim on the hot path must be compiled with the same frame geometry as the reference** (`opt-level=2` for the shim crate in dev profiles; no allocation, no logging in production shims). The guest zeroes the frame pointer on entry; the trampoline stashes the host RBP in a data slot and restores it at the landing pad.

### 4.2 Segment registers — the Darwin/Linux TLS conflict, resolved by measurement

x86_64 Darwin uses **GS** for user TLS; x86_64 Linux glibc uses **FS** for its TCB. A Mach-O guest running natively under Linux therefore carries latent `mov reg, fs:[rbp−disp]` sites that, if executed, would read the host glibc TCB (errno, stack-guard, pthread state…), and `gs:` sites that would read whatever the host left at GS_BASE — in both cases corrupting either the guest's expectations or the host's process state. On the PE side (Phase 1 of this project) the conflict is real and solved by installing a per-thread FakeTEB behind `GS_BASE` via `arch_prctl(ARCH_SET_GS)` while leaving `FS` untouched for glibc.

For the Mach-O SAP path, the question "must FS/GS accesses be neutralized?" was **answered empirically, and the answer is no** — a fact with two independent proofs:

1. **Static census (capstone, restart-mode linear disassembly of `__TEXT,__text`).** CommerceKit contains 69 byte-level `0x64`-prefixed decode sites, of which **29 are semantic FS memory ops** (`mov r, fs:[rbp±disp]` loads/stores of 32/64-bit width; the remaining 40 are mid-instruction byte artifacts of obfuscated data). CoreFP: 558/45 semantic; storeagent: 12/2; CommerceCore: 0/0. GS twins: 41/31 (CK), 534/49 (CoreFP). The semantic sites live in functions off the SAP path (storefront configuration, UI-adjacent code) — they are the general-purpose TLS accesses of a framework binary, not part of the attestation flow.
2. **Poison experiment (the decisive test).** Perun rebuilds each image copy with `int3` (0xCC) planted at **every semantic FS site — 76 sites across CommerceKit/CoreFP/storeagent** — plus, separately, every semantic GS site (80). Control for method validity: planting `int3` at `0x95fd7` (a site known-executed in the 95f-wave of the key schedule) traps immediately (`SIGTRAP at rip=0x7ff80c095fd8`), proving the poisoning is actually reached. Result: **all-poisoned runs complete the full protocol** — init → exchange×2 → 354-byte req1 → 1428-byte reply processing → sign → **501-byte signature** — with byte-identical context address (0x7ff7b0000250) and byte-identical 95f-wave FNV state (0x6094ba41ca7bf5a8). Therefore **zero FS/GS-prefixed instructions execute on the SAP path**, and no FS/GS neutralization (static or dynamic) is required. The runtime simply leaves the host's FS and GS bases alone; the guest never touches them.

*Note on the "FS paradox" of earlier status reports:* the hypothesis that "obfuscated `mov %fs:-0x…` instructions destroy host memory" was a plausible reading of phase-1 crash patterns, but the poison experiment falsifies it for the SAP path — no such instruction executes. The actual host-corruption crashes of the earlier sessions were traced to the `___bzero` ABI bug (§ 5.3) and to debug-frame stack pollution (§ 4.1), not to segment prefixes. The paradox is resolved: there is nothing to neutralize on this path.

### 4.3 RDTSC — static timing normalization

The 2013 images read wall-clock time via `rdtsc` idioms. Under native execution these are harmless (the host TSC is a fixed counter), but for **deterministic, reproducible signing** — and to mirror the reference emulator, which forces RAX=RDX=0 for `rdtsc` — Perun statically rewrites the three observed idioms in the `__TEXT,__text` working copy, **strictly limited to `__TEXT,__text`** (the same byte patterns occur ~6 269 times in CoreFP's raw segments — mostly inside `__const` crypto material — and rewriting there corrupts the engine's constants):

| Idiom | Original bytes | Replacement | Semantics |
|---|---|---|---|
| A (9 B) | `0F 31 48 C1 E2 20 48 09 C2` (`rdtsc; shl rdx,32; or rdx,rax`) | `31 C0 31 D2 90×5` | `xor eax,eax; xor edx,edx; nops` |
| B (12 B) | `0F 31 48 89 D1 48 C1 E1 20 48 09 C1` | `31 C0 31 D2 90×8` | same |
| C (10 B) | `0F 31 48 C1 E0 04 48 83 E0 70` | `31 C0 31 D2 90×6` | same |

Site counts (measured): CommerceKit A=246, B=4, C=1 (251 sites); CoreFP A=6256, B=13, C=0 (6 269 sites); storeagent A=566, B=3, C=0; CommerceCore 0. **Shipped: CommerceKit's full 251, CoreFP none** — an execution census (archived as the tag `archive/rdtsc-census`) plus a capstone call graph from the five SAP entry points established that CoreFP reaches none of its 6 269 on any path that has been driven, so patching them cost 10.5 MiB of resident `__TEXT` for nothing. See HANDOVER §3.2b. No runtime hooking; the rewrite happens once at load, in memory, on the working copy — the on-disk images are never modified. Timing normalization is an environment-compatibility measure (deterministic execution), not a protection-defeat: no anti-tampering or integrity check exists on this path (verified — see § 5.2).

### 4.4 `___bzero` — a two-argument ABI pitfall

`___bzero(void *s, size_t n)` is **two-argument** (SysV: rdi, rsi). Binding it to host `memset` (`memset(rdi, rsi→c, rdx→n)` misreads) — the original bug — turned `___bzero(p, 6)` into "write one byte 0x06 at p with garbage length": a single `0x06` byte appeared in a state block where the reference had six zeros, and the divergence cascaded through the key schedule into a walker-`bzero` beyond the heap mapping → SIGSEGV in sign. The fix is a dedicated `shim_bzero(s, n)` that byte-for-byte mirrors the reference interposer's loop. This is the classic dual-argument-vs-three-argument libc ABI trap of cross-OS binary projection, and it is documented here as a hazard for anyone implementing the same layer.

### 4.5 POSIX/libc surface (the import matrix)

The guest imports resolve to three tiers, mirroring what the reference interposer proved sufficient in 2024 (§ 8):

1. **Host-libc passthrough** (same SysV ABI both sides): `memcpy`, `memmove`, `memset`, `memcmp`, `strlen`, `strcmp`, `strncmp`.
2. **Reference-semantics shims** (deterministic degenerate responses): `gettimeofday → {1717000000, 0}` (fixed timestamp for reproducible key material), `arc4random → 0`, `sysctl → −1` (`sysctlbyname → *oldlenp=0, ret 0`), `getenv → NULL`, `statfs → 0` + zeroed 432-byte buffer, `lstat/fcntl → −1`, CF family (`CFStringCreateWithCString → ~0` only for `IOPlatformSerialNumber` / `IOPlatformUUID` / `board-id`, else NULL; `CFDictionaryGetValue → ~0`; `CFDataGetBytePtr/GetLength → NULL/0`; `CFStringGetCString → true` without touching the buffer; etc.), IOKit (`IORegistryEntryFromPath → 0`, `IOServiceGetMatchingService → ~0`, `IOIteratorNext → (--o) % 2` …), DiskArbitration (`DASessionCreate/DADiskCreate* → ~0`), `objc_msgSend → ~0` for `objectForKey:`, `dlopen → ~0` only for the CoreFP path, `dlsym →` the CoreFP export table, `pthread_once` (Rust, O2-compiled, exact C frame shape), `pthread_self → 0`, rwlock family → 0, real `OSAtomicCompareAndSwap32Barrier`, `___stack_chk_guard` = fixed data, `___error → &errno` slot.
3. **Custom heap** (§ 4.1) and **ICXS service**: CoreFP reads its key container via `open("./../CoreFP.icxs")` + `read()`; the shim serves both calls from an in-memory copy (fd 3) and fails everything else. Any import not in the table lands on a trap micro-stub that reports the missing symbol instead of crashing (fail-closed design).

### 4.6 Register-zeroing entry (Unicorn parity)

The reference emulator enters guests with all registers zero. The obfuscated dispatcher reads uninitialized registers; leftover host values change its flattened control flow. Perun's trampoline therefore zeroes RBX/RBP/R10–R15 and loads RAX with the target (mirroring the reference's `callq *%rax` thunk) before `jmp` into the guest — then restores the host frame at the landing pad. Dispatch parity was verified decision-by-decision: 2 353/2 353 obfuscated-CFG dispatch choices match the oracle across init/x1/sign (2127+218+8), and the FNV wave seeds match byte-for-byte (0x6094ba41ca7bf5a8 at x1; 0x12db3c9a stamper at x2).

### 4.7 Win32/PE32+ runtime invariants (the ADI lane)

The PE32+ lane runs the same native-execution doctrine with Win64 semantics:

- **FakeTEB behind `GS_BASE`.** A per-thread fake TEB/PEB pair is installed via `arch_prctl(ARCH_SET_GS)`; `FS` is left untouched because glibc owns it. FLS slots are backed by the TEB inline TLS slots.
- **Real stack bounds.** Stack limits are derived from pthread so MSVC `__chkstk` probes the real stack rather than a fiction.
- **113 Win32 APIs** implemented as shims — plain Rust functions compiled as `extern "win64"`, so a resolved import is a direct `call` with no per-call trampoline. `DllMain(DLL_PROCESS_ATTACH)` returns TRUE on `CoreADI64.dll` with zero unresolved-import traps.
- **Trap micro-stubs are absolute `jmp [rip+0]`** with an embedded 64-bit target, never `jmp rel32`: the RWX stub page and the guest image can be terabytes apart under ASLR, and rel32 only reaches ±2 GB. An unresolved import lands on such a stub, which reports the missing symbol with its arguments instead of crashing (fail-closed design).
- Base relocations are applied when the load address slides (DIR64 and HIGHLOW types; ordinal imports trap, forwarded exports are unsupported); headers and sections map with `mmap(MAP_FIXED_NOREPLACE)` at the preferred base, falling back to any address, with per-section `mprotect` after binding.
- No Wine, no QEMU, no instruction emulation anywhere; overhead exists only at each Win32 boundary crossing.

---

## 5. StoreKit / FairPlay SAP Protocol Specification

### 5.1 Overview

```
 Client (Perun host)                     Apple endpoints
 ─────────────────────────────────────────────────────────────────────
 1  SAPInit(hw)                          —
      ctx ← guest heap
 2  GET  s.mzstatic.com/sap/setup.crt
     ← 2 385 B envelope (6 B hdr + 2 379 B DER payload)
 3  SAPExchange(v=200, hw, ctx, cert)    → state=1
      req1 (354 B) ← guest heap
 4  POST play.itunes.apple.com/WebObjects/MZPlay.woa/wa/signSapSetup
      Content-Type: application/x-plist
      UA: Configurator/2.15 (Macintosh; OS X 14.2; 16C68)
      body: plist{sign-sap-setup-buffer: base64(req1)}
      ← plist reply (envelope: 1 428 B)
 5  SAPExchange(v=200, hw, ctx, reply)   → state=0
      session keys finalized in ctx
 6  SAPSign(ctx, payload)
      ← 501 B action signature
 7  (usage) Base64(sig) → header `X-Apple-ActionSignature`
      on storefront login/purchase POSTs
```

The flow above is the bare `perun sap` path: fixed legacy endpoints compiled into the binary. The production store lane (§ 5.9) runs the same guest contract through per-session URLs from the live URL bag instead. Same 24-byte hardware block, same `200` version, same 1-then-0 state assertions — only the transport differs: the certificate arrives as a plist envelope (`sign-sap-setup-cert`), and the setup round POSTs to the bag's `sign-sap-setup` URL.

### 5.2 What the protocol is and is not

The handshake is a **client-attestation session establishment**: the server validates that the request came from something possessing the 2013 engine's key material (embedded in the images and the `.icxs` container), and both sides derive session keys. It is the software attestation family that Apple's commerce endpoints began enforcing on third-party clients in July–August 2026 (the "empty 403 / 204" gate on `MZFinance`/`MZPlay` requests lacking the signature). It is **not** content DRM: the signature attests the client, not any particular media file, and the protocol neither decrypts nor circumvents any content-protection measure. No anti-tampering, anti-debugging, or integrity self-check was encountered anywhere on the documented path (the poison-control experiment of § 4.2 doubles as the proof: the engine executes with 0xCC planted at 156 TLS-segment sites without any integrity check firing).

### 5.3 Wire details

- **Certificate fetch.** `GET https://s.mzstatic.com/sap/setup.crt` — raw response, no plist envelope: 2 385 bytes = 6-byte binary header `01 02 00 00 04 16` followed by a 2 379-byte DER payload (`30 82 04 12 …` = certificate sequence of 1 042 content bytes, plus trailing concatenated objects to the full 2 379 bytes). The entire 2 385-byte response is fed to round 1 unchanged. Live-verified 2026-09-01 (HTTP 200, exact size match).
- **Setup exchange.** `POST https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/signSapSetup`, `Content-Type: application/x-plist`, UA `Configurator/2.15 (Macintosh; OS X 14.2; 16C68)`. Body: `<plist><dict><key>sign-sap-setup-buffer</key><data>base64(req1)</data></dict></plist>`. Reply: same-key plist containing the 1 428-byte exchange buffer.
- **State machine.** Exchange transitions the guest state slot 0→1 (round 1) and 1→0 (round 2); Perun asserts both states and aborts on mismatch. The `version` argument to SAPExchange is `200` on both rounds (caller-side protocol version; distinct from the image-internal `0x2f` selector at `0x2bba90`).
- **Signature block.** 501 bytes; header `02 ce 1a 46` … (session-ephemeral body). No published validation algorithm is reimplemented here; the block is produced by the guest engine itself and used opaque, as the reference tools do.

### 5.4 Placement in the modern Apple stack (terminology audit, 2026-09)

To pre-empt terminology drift, the current distinctions — verified against the live ecosystem state as of September 2026 — are:

- **ADI (Apple Device Identity)** — the provisioning library family (`libCoreADI.so` on Android, `CoreADI64.dll` on Windows, `AppleADITool` on macOS) that yields one-time-pads for **GrandSlam/GSA** authentication ("anisette" headers: `X-Apple-I-MD`, `X-Apple-I-MD-M`, `X-Apple-I-MD-RINFO`). Apple-signature-checking **commerce** endpoints do not consume anisette; the **GSA/SRP login layer** still does. Perun's Phase-1 ADI research on `CoreADI64.dll` (§ 5.8; reopened 2026-09-28 — of the three gates, `unknownAdiCallFlags` and the `0x19db98` NULL check are passed, `invalidParams2` is not) remains the reference analysis for that layer.
- **Anisette** — the data **derived from** ADI provisioning (OTP + machine UID), not a protocol itself. Post-2026-08 commerce reality: anisette is dead for commerce, alive for GSA.
- **FairPlay** — Apple's content-and-runtime protection family. **FairPlay SAP** (Secure Authentication Protocol) is the session/signature protocol run by CoreFP/CommerceKit — the subject of this document. Content FairPlay (the per-title encryption of downloaded packages) is a different mechanism, untouched by this work.
- **StoreKit** — the client framework family for storefront transactions. Third-party tools integrate at its wire level (storefront APIs); the signature under discussion is named for its role in that integration (`X-Apple-ActionSignature`), and the 10.9 engine predates the modern StoreKit 2 / App Attest (`AppAttest`/DCI) family — those are server-validated device attestation systems, not what runs here.
- **SAP vs. PAT** — August-2026 community RE (thegaiko et al.) described a P-384 **PAT** flow bound to the Secure Enclave in the modern client stack; the commerce gate, however, accepts signatures from the 2013 software SAP family, which is what both the reference tools and Perun drive. Confusing the two led the community to wrongly conclude the gate was unpassable without hardware.
- **MZFinance / MZPlay** — Apple's storefront web objects; the commerce endpoints requiring the action signature. `fpinit.itunes.apple.com/v1/fpdi/*` belongs to the ADI/FPDI provisioning family, a different layer.

### 5.5 Provenance and naming hygiene

The obfuscated export names, entry offsets, and protocol endpoints documented here are **facts about Apple's published binaries and observable network behavior**, byte-verifiable by anyone with the public update package; they are not copied from any third-party project. Where Perun's implementation reproduces reference tool behavior (shim return values, bridge-page order, the dispose convention), the prior art is credited in § 9.

---

### 5.6 What the signature actually gates on the storefront path (live-verified 2026-09-07)

The StoreKit client lane built on this runtime (Phase 3) exercises the full storefront path against live Apple endpoints. Which requests require the action signature and which do not — established empirically, not from upstream documentation:

- **MZFinance `authenticate` (login) — signature-gated.** The login body is the payload SAPSign signs; it rides as `X-Apple-ActionSignature` (base64 of the 501-byte block). Without it the request dies in the empty-403/204 gate; with it, the endpoint answers protocol-level (BadLogin on bad credentials, a 2FA challenge on good ones, `passwordToken` on completion). The signature is *only* required on the login body: the retry round with the 2FA code appended to the password is signed fresh per attempt.
- **`buyProduct` / `volumeStoreDownloadProduct` — cookie+token, not signed.** Once MZFinance authentication has run, purchase and download requests ride on the established session (`mz_at_ssl`/`mz_at0_fr` cookies, `X-Token` header) with no per-request action signature. The attestation is a *session-establishment* gate, not a per-call toll.
- **The DAAP purchase-history endpoint — signature-gated.** The `pd.itunes.apple.com` history request (per-account) requires the signature on its body, same as login. This is the second signed call site found behind the commerce gate.
- **The rest of the storefront surface — open.** Bag fetch (`init.itunes.apple.com/bag.xml`), iTunes Search/lookup (public APIs), and the signed-asset download host (`iosapps.itunes.apple.com`) all answer anonymous or session-authenticated requests without the signature.

In sum: the August-2026 gate is a login-shape gate on the two identity/ownership endpoints (authenticate, DAAP history), not a blanket requirement across the storefront API surface.

### 5.7 A 5005 post-script: account state, not protocol state

Live testing surfaced one more operational fact worth recording for anyone reproducing this path. A freshly created Apple ID that has never completed first-login terms acceptance can pass 2FA (correct code, server-accepted) and still be refused a `passwordToken` with `failureType 5005` — the endpoint's answer for "2FA invalid **or** account not yet provisioned for storefront use." The account-state cause dominates: completing ToS acceptance once (any Apple web property, e.g. music.apple.com) immediately turns the same credentials+code flow into a working login. The failure code maps to two distinct conditions; do not debug the protocol when the account is simply unprovisioned.

### 5.8b Resuming after a context reset (2026-09-28)

Written for a session that starts with no memory of this work. The barrier map above is the state; this is how to confirm it still holds and what to do next. `HANDOVER.md` §10a carries the same and more, but it is gitignored and does not ship — **this section is the part that travels with the repository**, along with `FINDINGS.md`, which lives outside it.

**Verify before trusting.** Both of these were re-run from a cold build immediately before the reset and both reproduce. A fresh session should run them before acting on anything in §5.8:

    D="$ITUNES_TREE"        # the extracted iTunes tree holding CoreADI64.dll
    ./target/release/perun call $D/CoreADI64.dll vdfut768ig 0xcfe0b46a ctx 0 0 \
        --poke=scratch+0x3=0x2 --poke=ctx+0x0=scratch --poke=ctx+0x8=0x10 \
        --poke=ctx+0xc=0x0 --poke=0x19db98=scratch
    # -> 0xffff5036 (-45002), the barrier

    PERUN_SEAL_DATA=1 ./target/release/perun call $D/CoreADI64.dll vdfut768ig 0xcfe0b46a ctx 0 0 \
        --poke=scratch+0x3=0x2 --poke=ctx+0x0=scratch --poke=ctx+0x8=0x10 \
        --poke=ctx+0xc=0x0 --poke=0x19db98=scratch
    # -> 42 accesses over 36 addresses: 0x19d088, 0x19db98, 0x19dba0..0x19dd90
    #    (one memcpy at 0x70d51), 0x19dda0, 0x19dda8, 0x19e9c8. The re-seal needs
    #    the walk armed; without it a page is reported once and then stays open.

    PERUN_SEAL_DATA=1 PERUN_STOP_CODE=0xffff5036 PERUN_STEPS=400000 \
        ./target/release/perun call $D/CoreADI64.dll vdfut768ig 0xcfe0b46a ctx 0 0 \
        --poke=scratch+0x3=0x2 --poke=ctx+0x0=scratch --poke=ctx+0x8=0x10 \
        --poke=ctx+0xc=0x0 --poke=0x19db98=scratch
    # -> the walk stops at instruction 57, rip 0x5b0ae, edi=0xffff5036
    #    PERUN_STOP_CODE selects which ADI code the walk halts on; it defaults
    #    to -45018, and pinning that default is what made the -45002 publisher
    #    unfindable.

    # The real dispatcher, from a watchpoint on the gate global. Needs ptrace,
    # so run under sudo; see the note on that below. Since the root guard the
    # CLI refuses an euid-0 run unless PERUN_ALLOW_ROOT is set, and `sudo env
    # PERUN_ALLOW_ROOT=1` is how the ptrace runbook carries it.
    sudo env PERUN_ALLOW_ROOT=1 gdb -q -batch -x /tmp/gw.gdb --args ./target/release/perun call \
        $D/CoreADI64.dll vdfut768ig 0xcfe0b46a ctx 0 0 --poke=scratch+0x3=0x2 \
        --poke=ctx+0x0=scratch --poke=ctx+0x8=0x10 --poke=ctx+0xc=0x0 \
        --poke=0x19db98=scratch
    # -> 0x5b517  lock cmpxchg %rcx,(%rbx)  installing a host heap pointer

**Inputs, all present on disk and none of them shipped.** The working Android dumper and its naked stubs sit beside the eight-call capture it produced, in the Android working directory used for this phase. The x86_64 `libstoreservicescore.so` and `libCoreADI.so` are in `crates/perun-cli/examples/adi-android/libs/`, with the Bionic `linker64` under `sysroot/bin/` and the system image it was extracted from alongside. The three Windows binaries — `CoreADI64.dll`, `CoreFP.dll`, `iTunes.exe` — are in the extracted iTunes tree this project has been running against. The day-by-day log, including the reproduction commands, is `FINDINGS.md`.

**The open question, restated after the 2026-09-29 re-measurement.** It is no longer "what fills the object at `0xd6560`", because that question was attached to the wrong address: the block at `0xd6560` decodes obfuscated state on the stack, publishes no error, and has no rejection branch, and `0xd6560` is not where `-45002` is formed. What is established is narrower and better posed:

- `-45002` is a precondition of `vdfut768ig` itself. Two different opcodes, seven frame shapes and a preceding `cvu8io98wun` all produce it identically, and the value is already in `edi` by the 57th instruction with `rdx` walking the caller's frame.
- The library allocates the gate object itself, at `0x5b517`, with `lock cmpxchg` from null into a host heap block. It is not a host-supplied object and no host is expected to supply one.
- So the question is **what the freshly allocated object must contain for the prologue to accept the call**, and the whole caller-supplied input space is now measured inert: opcode, frame, payload, `r8`/`r9`, call order, the state slot and the version export.

**Next steps, in order of value.** (1) **The initialiser is now known, so the question moves one level up: what are `r12`, `r15` and `rax` at `0x5b321`, and where do they come from?** The five stores at `0x5b321`–`0x5b32f` are unconditional, which means the object's three pointers are whatever the CFF computed before them, and those are the only values in the whole investigation that have not been traced to a source. Watching the registers at that block, or reading them in the same run that watches the block, turns "the object holds host pointers" into "the object holds *these* pointers, computed *there*". (2) The 256-byte block at `0x19dba0` is copied in one instruction from a **563-entry table of 8-byte records at `.rdata 0x17eca0`** — a static template in the image, not something derived from the call; whether that copy is a decode step decides whether the object is data or code. (3) The six obfuscated `CoreFP.dll` exports return `-42023` and `-42408` uniformly behind an argument guard; that guard is the nearest thing to a real caller this runtime has, and it has never been reversed. (4) The reference caller in `iTunes.exe` is **not** reachable by string search: the 2026-10-23 forensic PE audit (`tools/audit_pe.py`) proved the binary is a **100% native MSVC x86_64 image** -- `DataDirectory[14]` (the CLR header) is zero, the Rich Header carries 125 MSVC toolchain products (x86/x64/ARM64 linkers), and the `RT_CODE` section is a ~2 KB block of runtime CPUID feature probes (`mov rax,leaf; cpuid; test; sete; ret`), not a .NET artifact. The zero xref count is the guest's own anti-static-analysis: `CoreFP.dll` resolves `GetProcAddress` through an encrypted name/handle table (the resolver at RVA 0x195695a loads module names from a runtime table, calls `LoadLibraryA`/`GetProcAddress`, and stores the pointers ror/xor-obfuscated), so no rip-relative reference to the plain strings exists by construction. The remaining route is the dynamic trace, not any metadata.

**Two shim blind spots, both now closed, both of which had been read as knowledge.** `PERUN_TRACE` did not cover the memory shims, so the earlier statements that `HeapAlloc`/`HeapSize` were "tolerated" rested on an instrument that could not see them. With `HeapSize` and `HeapAlloc` traced: **`HeapSize` is never called on this path at all** — zero times, and the return code is unchanged, so the constant 16 it used to return was load-bearing for nothing this project ever measured. `HeapAlloc` is called dozens of times, which is what sized the gate object. And `HeapSize` used to be described as returning 16 as a tolerated prototype; it now returns the real usable size, and a NULL pointer returns `(SIZE_T)-1` with `ERROR_INVALID_PARAMETER` as the real API does.


**Before trusting any single run.** Five instrument defects each produced a confident false result before being caught, and three theories in a row were refuted by a sweep that took seconds. Every claim in §5.8 has a control; a site that does not trap is evidence of nothing until a control that must trap does trap in the same run, and `--patch` values need their `0x` prefix or the run exits 2 and a live site reads as dead. The four named in the 2026-09-28 log were a window printing the oldest ring entries, a re-arm setting `RIP` to the faulting address, a trigger sampling registers before the instruction ran, and `--patch` needing its `0x` prefix. The fifth is the one that cost the most and it is the reason two claims in this section are being withdrawn now: **`PERUN_SEAL_DATA` reported one access per page rather than per address**, so for as long as it stood it could not distinguish "the body reads two globals" from "the body opens two pages" — and three globals on the same 4 KiB page, plus a 32-qword `memcpy`, were invisible for that reason. Any sealing instrument that un-protects a page must re-seal it after the retried instruction retires, or its output is a page census wearing the costume of an address log.

**Ptrace is available, and the runbook now uses it.** The custom trap-flag walker was written when `ptrace` was refused by the sandbox; that is no longer true, and hardware watchpoints are a strictly better instrument for the questions that remain. Three details are worth keeping because each cost a round. The agent's own shell has an empty `CapEff`, so `ptrace` fails for it and only `sudo` works — there is no seccomp filter involved, it is a capability. A breakpoint must be a **hardware** breakpoint: `break` writes `0xcc` into the page and perun rewrites the image sections during its own load, which silently erases the trap byte, so the site reads as never executed. And since perun maps the guest image itself, the dynamic loader never tells gdb where it is, so the breakpoint is armed from an `mprotect` hook once the target page is actually readable — the first `mprotect` is perun's own setup, long before the image exists.

### 5.8 ADI provisioning gate — the barrier map (2026-09-28, corrected 2026-09-29)

**Read this first: the front recorded below as `-45002` for several days was an artefact of this project's own probe, and every conclusion drawn from it is withdrawn.**

The probe used `--poke=0x19db98=scratch`, which writes a host pointer into a slot inside the library's own state. With that poke the call returns `0xffff5036` (`-45002`); **remove it and the same call returns `0xffff5024` (`-45020`)**. Removing every `--poke` gives `0xffff5016` (`-45034`). So the ordering is:

| probe | return | meaning |
|---|---|---|
| nothing poked | `0xffff5016` | `-45034` `unknownAdiCallFlags` |
| header and frame poked, **no** `0x19db98` | `0xffff5024` | `-45020` `invalidInputDataParamBody` — **the real front** |
| plus `--poke=0x19db98=scratch` | `0xffff5036` | `-45002` `invalidParams2` — **manufactured** |

Everything this file said about `-45002` — the "front" at `0x5b0a9`, the `test edi,edi` at `0x66bb8`, the 80 457-instruction walk, the gate object, the `lock cmpxchg` singleton, the three blocks and everything read out of them — describes the library's unwinding after it was handed a bogus internal pointer. It is not evidence about the barrier, and it must not be cited as such.

**The real front is `-45020`.** It is reached only with a correct version header: a real 16-byte payload whose first four bytes are `00 00 00 02` gives `-45020`, while the same call with that 16-byte buffer zeroed gives `-45018` instead, because `00 00 00 00` fails the version check first. The twelve bytes after the header make no difference: the real payload and a header-only frame both return `-45020`.

**Where `-45020` is published, on the clean path.** The walk stops at 222 374 instructions, and the publishing store is unconditional, exactly like the artefact it resembles:

    0x8ff00  lea  rsi,[rip-0x29]      # 0x8fede, the per-site base
    0x8ff07  add  rsi,rax             # target = base + rax, rax signed
    0x8ff0a  mov  edi,0xffff5024      # the code, materialised
    0x8ff0f  jmp  rsi

There is no `cmp`, `test` or `jcc` on the segment that decides it. The nearest conditional that follows is `0x8ff25 cmp QWORD PTR [rsp+0x80],0x0` — a **stack slot**, not the caller's packet and not the 96-byte frame — so the payload and the frame are not what selects the path; the routing was decided earlier in the flattened body. That is where the next search belongs, and the ring is now trustworthy enough to start it.

**The caller-supplied parameter body is not yet shown to matter.** Seven frame shapes, `r8`/`r9` over eight combinations, the pointer slot, the payload after byte 3, and the call order were all measured inert — on the `-45002` path, which this section has just established is not the barrier, so those results need re-running against `-45020` before they are believed.

**Not withdrawn, and still measured.** The seal instrument defect and its repair; the re-seal giving 42 accesses over 36 addresses; the frame sweep on the manufactured path; `0x19e9c8` being the heap handle; `0x19dda0` being read on **both** the clean and the poked path; `HeapSize` being called zero times; `cvu8io98wun` being called zero times across a complete Android run; and the cluster corrections in the CoreFP section below, which do not depend on the poke.

**The three real payloads, captured from the working Android engine** (`crates/perun-cli/examples/adi-android/`, files in `/opt/data/apk/x86/`):

| file | call | opcode | size | first four bytes |
|---|---|---|---|---|
| `payload_init_1.bin` | 1 | `0xb0eda7af` | 16 | `00 00 00 02` |
| `payload_init_2.bin` | 5 | `0xb0eda7af` | 16 | `00 00 00 02` |
| `payload_prov.bin` | 6 | `0xcfe0b46a` | 48 | `00 00 00 02` |

Calls 1 and 5 are byte-identical, and the bytes after the header differ between runs, so the tail is not a constant to guess at. **Every Windows-side hypothesis about the body rested on a synthetic frame with a synthetic header until now.**

**Nobody imports CoreADI statically.** A sweep of all 220 PE files under the extracted iTunes tree finds no import-table entry for `CoreADI` or `CoreADI64`, and the string `CoreADI.dll` occurs only inside the two copies of the library itself. The module is therefore loaded dynamically, with its name assembled or obfuscated at run time — which is why every name-based search for the caller has come back empty. The 2026-10-23 forensic audit settled the binaries' nature: native MSVC C++ throughout (`DataDirectory[14] == 0` in `iTunes.exe`, `CoreFP.dll`, `CoreADI64.dll`, `AOSKit.dll`, `iCloud.exe`), no CLR metadata anywhere, and the dynamic `LoadLibraryA`/`GetProcAddress` resolution inside `CoreFP.dll` (the encrypted-table resolver at RVA 0x195695a) is the remaining route to the call site.



The gate is a chain of checks, not one. On the clean path, without the `0x19db98` poke, three are passed and the fourth is the front.

| # | Code | Name | Status | Rule |
|---|---|---|---|---|
| 1 | `-45034` | `unknownAdiCallFlags` | **PASSED** | localized at RVA `0x66c2d`: `input_len >= cursor + 4` and `flags >= 8` |
| 2 | `-45018` | `invalidInputDataParamHeader` | **PASSED** | 4-byte big-endian packet header `00 00 00 01` or `00 00 00 02` — bytes 0..2 zero, byte 3 in {1, 2} |
| 3 | `-45019` | `unknownAdiFunction` | **PASSED** | the operation opcode is passed in `RCX`; five recognised magics below |
| — | **current front** | `-45020` `invalidInputDataParamBody` | **OPEN** | published at RVA `0x8ff0a` on the clean path, unconditionally; what routes there is not yet known |

`0x19db98` is **not** a gate. It was read as one because writing a host pointer into it moved the answer from `-45034` to `-45002`, and the conclusion drawn — that it is a NULL check the library needs — described the damage rather than the requirement. Nothing in the chain depends on it.

**Recognised opcodes (five of nine tested).** `0x632b8d6e`, `0x85fe63b0`, `0x3e58e7f9`, `0xcfe0b46a`, `0xb0eda7af`. **Not recognised (→ `-45019`):** `0xb23c691e`, `0xc774d292`, `0x4069d332`, `0x4069d333`, `0`. The match is exact and by equality: `0x632b8d6e − 1` and `+ 1` both fail.

**Opcode enumeration by scanning immediates cannot work (2026-10-04).** An
exhaustive scan of `.text` for every `mov r32, imm32` (`B8..BF`) carrying an
ADI status constant finds 104 sites, listed by `tools/cff_explorer.py`. **None
of the five recognised opcodes occurs anywhere in `.text` as a 4-byte
immediate**, so the dispatcher never compares them literally -- it compares a
derived value and reaches the magics through the CFF table. This is why the
194 `cmp edx, imm32` candidates are worthless: called, every one of them
returns `-45019 unknownAdiFunction`. Recognised opcodes are only discoverable by
behavioural sweep, and the magics are single points of equality (`+-1` both
fail), not ranges.

**The success opcode is `0xcfe0b46a`.** The ordered Android phase dump puts the `SUCCESS` banner after call 6, which carries `0xcfe0b46a` and a 48-byte payload; calls 7 and 8 are `0x3e58e7f9` and run *after* the success. Most of this phase was spent on the wrong opcode, and that is why the convention question took as long as it did.

**The packet is four bytes.** Nothing past byte 3 is read: a big-endian body length in bytes 4..7, the `OtpPayload` struct, a 48-byte payload, 28 bytes of padding and a real 347-byte SPIM all produce the identical result, as does setting any single byte from `+0x04` to `+0x2c`. `frame[+0x00]` is a **pointer to the packet** and `frame[+0x08]` is its length; the earlier reading of those as an output buffer and a capacity is retired.

**`r8`/`r9` are read but inert** — eight combinations over `{0, 1, scratch, ctx}` each give identical results.

**What the body actually reads — the earlier claim of two globals was an instrument defect, and is withdrawn.** `PERUN_SEAL_DATA=1` seals the image's `.data` pages and reports each access as it faults. As first written it un-protected a page on its first fault and left it open, so it reported **one access per 4 KiB page, not one per address**; because `0x19dba0`, `0x19dda0` and `0x19db98` all sit on the page at `0x19d000`, a log of "two globals" was a log of "two pages". Re-sealing after each fault — the walker is already armed, so the retried instruction raises a trap that closes the page again — and printing the faulting `RIP` as well as the address gives **42 accesses over 36 distinct addresses**:

| address | count | faulting site |
|---|---|---|
| `0x19d088` | 1 | `0x5bcaf` |
| `0x19db98` | 1 | — (the slot `--poke=0x19db98=` writes, **and it is read**) |
| `0x19dba0` … `0x19dd90` | 32 | `0x70d51`, a single `memcpy`/`memmove` of 0x100 bytes |
| `0x19dda0` | 3 | `0x5b20f`, `0x5b517`, `0x5b720` |
| `0x19dda8` | 2 | `0x5bd0b`, `0x66035` |
| `0x19e9c8` | 2 | `0x1353ae` |

So the body does consult far more than two globals, the NULL slot the project has been poking is itself read back, and the 256-byte block at `0x19dba0` is written in one bulk copy rather than field by field.

**What writes `0x19dda0`, and what it is not.** A hardware write watchpoint on that address fires in the dispatcher at RVA `0x5b51c`, and the surrounding code is aligned and readable:

    0x5b510  mov    0x710(%rsp), %rbx     ; the global's address comes off the stack
    0x5b517  lock cmpxchg %rcx, (%rbx)    ; install if still null: 0 -> 0x56202830
    0x5b51c  sete   %dl
    0x5b51f  imul   $0x5ce7ce98, %edx, %eax
    0x5b525  lea    0x5ce7da08(%rsi,%rdx,1), %ecx

**The library allocates the gate object itself, during the call, and installs it with an atomic compare-and-swap from null.** The stored value is a host heap address, so this is the library's own allocation rather than anything a host supplied. Two consequences. The earlier statement in `FINDINGS.md` that `0x19dda0` holds a host-provided pointer that perun never supplies is **withdrawn** — the library supplies it from its own heap, 104 instructions into the call. And the address is not a literal anywhere in the binary: it is computed into a stack slot, which is why a rip-relative search for the global finds nothing and why the static scanners in the log read as "no writer". The remaining problem is therefore not a missing object but the contents of a freshly allocated one.

**The object is `HeapAlloc(flags=0, size=0x28)`, and the library initialises it itself.** With `HeapAlloc` in the trace, the address the `cmpxchg` publishes matches one line of the allocation log exactly, in the same process — the correlation is by address, not by inference:

    [perun] HeapAlloc(flags=0x0, size=0x28) = 0x555556201f70
    singleton 0x7c99dda0 -> 0x555556201f70

`flags=0x0` is not `HEAP_ZERO_MEMORY`, so the block arrives with whatever the allocator had in it — a recycled chunk, not a clean one. That matters only for how the readings below were obtained, and it is why the block has to be watched at the allocation rather than after: the address is fixed by gdb's ASLR being off, which makes a second run reproducible, and the writing is caught by a hardware watchpoint filtered to guest addresses.

**All five fields are written by five consecutive instructions at `0x5b321`–`0x5b32f`**, with the object in `r13`:

    0x5b321  pxor   %xmm0,%xmm0
    0x5b321  movdqu %xmm0,0x00(%r13)    ; +0x00 and +0x08 in one 16-byte store
    0x5b327  mov    %r12,0x10(%r13)     ; first host pointer
    0x5b32b  mov    %r15,0x18(%r13)     ; second
    0x5b32f  mov    %rax,0x20(%r13)     ; third

Straight-line, no dispatch, nothing conditional. **An earlier note in this section said the two zero qwords were what a fresh glibc arena returned and not something the library wrote. That is withdrawn: the `pxor`/`movdqu` pair zeroes them deliberately, and the emptiness an emptiness test would read here is the library's own act rather than an artefact of the host allocator.** That correction matters, because the other reading would have made the host's allocator part of the explanation of a guest's decision.

A 40-byte block is five qwords, `+0x00`…`+0x20`: **there is no qword at `+0x28`**, and any reading that names one is reading past the allocation. Two later writes touch the object, at `0x5b951` and `0x8cb1e`; the `+0x10`/`+0x18`/`+0x20` pointers visible at publication are the ones from the initialiser, and the second pointer is revised once after it.


**The caller cluster, corrected (2026-09-29).** The range the log gives as `CoreFP.dll` RVA `0x1b5da30`–`0x1b67b3d` **is not code**: `.text` ends at `0x196aa10` and that range is inside `.rdata`. The logged address is a VA with the base not subtracted; RVA `0x155da30` is code, and it holds a dense run of exactly eight `call rsi` at `0x155e592, 0x155e5b5, 0x155e5dd, 0x155e600, 0x155e628, 0x155e653, 0x155e676, 0x155e69e`.

**The two claims the log makes about it are both inverted.** `rcx` is *not* varying — `mov rcx,r12` precedes every one of the eight, and `r12` is `lea r12,[rsp+0xd8]` at `0x155e539`, a stack address. What varies is the first qword of the struct that `rcx` points at, and those eight values are **pointers to eight different sources, not opcodes**:

| # | call | written to `[rsp+0xd8]` by | source |
|---|---|---|---|
| 1 | `0x155e592` | `mov [rsp+0xd8],r8` | `r8` |
| 2 | `0x155e5b5` | `mov [rsp+0xd8],r15` | `r15` = the **incoming rdx** (`mov r15,rdx`, `0x155e529`) |
| 3 | `0x155e5dd` | `mov rax,[rsp+0x28]` | parent slot `+0x28` |
| 4 | `0x155e600` | `mov [rsp+0xd8],r14` | `r14` = the **incoming rdi** (`mov r14,rdi`, `0x155e54e`) |
| 5 | `0x155e628` | `mov rax,[rsp+0x68]` | parent slot `+0x68` |
| 6 | `0x155e653` | `mov rcx,[rsp+0xf0]` | parent slot `+0xf0` |
| 7 | `0x155e676` | `mov [rsp+0xd8],r13` | `r13` |
| 8 | `0x155e69e` | `mov rax,[rsp+0x30]` | parent slot `+0x30` |

**The parent frame is 20 bytes at `rsp+0xd8`, with three fields**: `+0x00` the pointer above, `+0x08` a dword computed as `[rbp-0x42ae2992] - edi`, `+0x0c` a dword `ebx = r13d - edi + 7`. The four parent slots the calls read are filled immediately before, at `0x155e4db`–`0x155e509`, and all four come from just two registers — `mov [rsp+0x28],rbp`, `mov [rsp+0x30],rbp`, `mov [rsp+0xf0],r14`, and `mov [rsp+0x68],rax` where `rax` was just read back from `[rsp+0x68]`. `r14` itself was loaded from `[rsp+0xf0]` much earlier at `0x155e380`, so these are the flattened dispatcher's own state being shuffled, not a caller's arguments: iTunes never writes this frame.

**And the eight opcodes are not recoverable from here.** The call target itself is computed, not stored — `rsi = 0xffffffffd1fb9bc9 + [0x1fe4270 + r13*8]` — and the table at `0x1fe4270` holds high-entropy values rather than code addresses in the file, so it is not a function-pointer table as it stands on disk.

 **What the object's three pointers hold, and how big they are (2026-09-29).** Read at the initialiser, sizes from `malloc_usable_size`:

| field | size | contents |
|---|---|---|
| `+0x10` | **88 bytes** | `0x8000000000000002`, three zero qwords, then a UTF-16 string reading `8=0x10 --poke=ctx+0x0=scratch --a…=0x19db9` |
| `+0x18` | **104 bytes** | `0x8000000000000001`, zeros, the caller's `scratch` (`0x7ffff7fb6000`), the lengths `0x8`/`0x10`/`0xc`, and at `+0x70` the ASCII **`vdfut768ig`** |
| `+0x20` | **120 bytes** | header, `0x0000010000000000`, zeros, then `0000000 00:00`, a run of spaces, `\n[vdso]\n`, `lock]\n`, `n/libgcc_s.so.1` |

**This is the host's live command line, and that is worth stating carefully because two wrong readings sat on top of it.** The `+0x10` text is unmistakably ours — `8=0x10 --poke=ctx+0x0=scratch --a…=0x19db9` — and `[vdso]` with `libgcc_s.so.1` in `+0x20` is perun's own process map. A native Windows PE cannot know about Linux `/proc` or about this harness's flags out of nowhere, so the only question is how it gets them, and two mechanisms were considered and one survives.

The first candidate was a stale allocator chunk: `HeapAlloc` takes `malloc`, glibc hands back a recycled block, and the host's freed CLI buffers show through. **Tested with a rebuild that forces `HeapAlloc` to `calloc` — every block zeroed at allocation, nothing stale to inherit — and the text stays, byte for byte.** So that mechanism is out, and the `vdfut768ig` in `+0x18` even becomes correctly spelled where a recycled chunk had produced `vdut768ig`.

The second candidate is that the block is filled once, at start-up, from a snapshot. **Also out.** Changing one argument on the command line, `--poke=ctx+0x8=0x10` to `0x20`, changes the corresponding characters at the corresponding offset inside `+0x10` — `0x002d00200030003 1` to `...0 3 2` — so the text is read *during* the call and tracks the current argv rather than a copy of it.

**So the library does read the host's own process state on this path**, which is host-context collection after all — the reading originally written here was right in substance. What is *not* established is the mechanism: the guest reaches no file, registry or process API through the shim table here, so the read does not go through anything this project intercepts, and whether it is a raw syscall or a walk of its own address space is not known. Recorded that way rather than as a result either way. The `+0x20` map text is the same class of thing and has not been tested for liveness the same way.

None of the three is a direct `HeapAlloc` return: 28 allocations are logged in a run and none lands on these addresses, which fits the earlier finding that the static CRT reaches the allocator without going through the IAT. They are arena blocks of its own.

**An intermediate note in this file over-corrected**: it withdrew the host-context reading on the strength of the `calloc` test, which only refuted the stale-chunk mechanism. Withdrawn no further; the calloc result stands on its own and is what the text above records.

**The first 57 instructions, and why that reframes everything (2026-09-29).** `PERUN_STEPS=60` prints the whole opening, because the ring window covers a walk that short. It is a straight line with **no conditional branch anywhere in it**:

| steps | RVA | what |
|---|---|---|
| 0–9 | `0x5afc0`–`0x5afd1` | prologue, `mov eax,0x16a8` |
| 10–23 | `0x131760`–`0x1317af` | stack-probe thunk |
| 24–30 | `0x5afd6`–`0x5b001` | `movaps` saves |
| 31–55 | `0x5b00b`–`0x5b0a9` | dense block, then `lea ebp,[rax+4]`, `lea rbx,[0x15fc90]`, `movsxd rbp,[rbx+rbp*4]`, `lea rbx,[0x5b07c]`, `add rbx,rbp` |
| 56 | `0x5b0ae` | `jmp rbx` — and `edi` has just become `0xffff5036` |
| 57 | `0x5b11f` | next block, still `edi = 0xffff5036` |

**So `-45002` is not selected by a test — it falls into place.** There is no `cmp`/`test`/`jcc` on the segment that decides it, which is stronger than "the decision is early": there is no decision there at all. The remaining 80 400 instructions are the flattened body's unwinding, and the `test edi,edi` at `0x66bb8` near the end is only asking whether a result was staged, not which one.

**The incoming `rax` is not the selector either.** The dispatch index is `eax+4`, so the obvious lever is the register `rax` on entry — and sweeping it over `0, 1, 2, 3, 4, 5, 8, 0x10, 0x40, 0xa3, 0xfffffffe` under a hardware breakpoint at `0x5afc0` returns `0xffff5036` for every one of them. `rax` is overwritten before the index is formed, so this measurement says nothing about the gate and is recorded as a negative result rather than a lead.

**What is left is narrow and stated as such:** the first block is reached by an index computed in the prologue's own arithmetic, and the thing that decides which block that is has not been located. The walk to the epilogue and the ring around it are now trustworthy, so the search can start from instruction 0 with 57 steps of context rather than from a guessed address.

**The exit, and the branch that chose it (2026-09-29).** The epilogue is the only frame restore in the image: `add rsp,0x16a8` at `0x5b10b`, unique in the whole of `.text`, reached after 80 457 instructions — the `.pdata` end at `0xb5c98` is not the path taken. The last 128 instructions before it are visible once the ring folds correctly, and they read:

    0x66bb8  test   edi,edi                 ; <- the decision
    0x66bba  sete   al
    0x66bbd  lea    ecx,[rax+0xa8b]         ; index 0xa8b if edi!=0, 0xa8c if edi==0
    0x66bc3  lea    rdx,[rip+0xf90c6]       # 0x15fc90, the CFF block table
    0x66bca  movsxd rcx,[rdx+rcx*4]
    0x66bce  lea    rdx,[rip-0x1f]          # per-site base 0x66bb6
    0x66bd5  add    rdx,rcx
    0x66bd8  jmp    rdx

    0x5b0a9  mov    edi,0xffff5036         ; unconditional, on the other path
    0x5b0ae  jmp    rbx
    0x5b0b0  mov    eax,edi                 ; the path actually taken
    0x5b0b3..0x5b109  movaps xmm6..xmm15
    0x5b10b  add    rsp,0x16a8
    0x5b112..0x5b11e  pop×7 ; ret

**So the answer to "which branch returned the error instead of zero" is `test edi,edi` at `0x66bb8`, and the operand is the register `edi` — not a memory operand and not the input frame.** What that makes `edi` is more useful than the name: **the pending result code.** The walker's ring has `edi = 0xffff5036` already at the test, and the dispatch then reads index `0xa8b`, fetches `table[0xa8b] = 0xffffffffffff44fb` (a negative, sign-extended offset), adds the site base `0x66bb6`, and jumps to `0x5b0b1` — straight into the frame teardown, *skipping* the `mov edi,0xffff5036` at `0x5b0a9`, because the code was already in hand.

The flattened dispatcher therefore branches on **whether a result has been staged**, not on which result it is; the materialising store at `0x5b0a9` is the path taken when nothing is staged yet, and `mov eax,edi` at `0x5b0b0` is what turns the staged register into the return value. This also settles why hunting for a `cmp`/`jne` at the exit finds nothing: the exit is unconditional, and the decision is one CFF-table index earlier.

**The ring had to be fixed before any of this was visible, and the fix is one line of arithmetic.** The slot index is a bitmask and the reader folded with a modulo, and at 160 000 the two disagree — `160000-1` is `0x270FF`, bits 8..11 clear — so every index with any of those bits set landed on a small slot while the slots being read stayed empty. It reported 128 zero entries after 80 457 instructions, and shortening the walk changed nothing, which is what a systematic fold mismatch looks like and not what a too-small window looks like. The ring is a power of two now. Two wrong diagnoses were made before that, both from reasoning and neither tested; the arithmetic was the thing that settled it.

 Four hardware write watchpoints on the first four qwords, armed at `0x5b51c`, are live to the end of the call and none fires. The scheme is build-then-publish, and the fields are final when the `cmpxchg` retires — so the object does not need filling, it needs *assembling correctly* before publication.

**`0x19e9c8` is the heap handle, not a CFF table.** gdb's decoder — not objdump's linear sweep, which is not instruction-aligned in this body and whose operand annotations have already produced one wrong conclusion this phase — reads it directly:

    0x1353ae: mov  0x69613(%rip),%rcx    # 0x7c99e9c8   -> rcx = hHeap
    0x1353b5: mov  %rbx,%r8                       -> dwBytes
    0x1353b8: xor  %edx,%edx                       -> dwFlags = 0
    0x1353ba: call *0xce68(%rip)                   # HeapAlloc

The observed `rbx = 0x228` matches the logged `HeapAlloc(flags=0x0, size=0x228)` exactly. The imports are reached by direct `call [rip+disp]` rather than through a thunk chain — `HeapAlloc` at `0x1353ba` and `0x1354e9`, `HeapFree` at `0x135352`, `HeapReAlloc` at `0x13f32d` — and `HeapSize` has a thunk at `0x13f2c7` that is never reached, which agrees with the shim-side count of zero calls. Note that this route covers only a fraction of the allocations: dozens are made and the gate object is not among the ones these sites serve, so the static CRT allocates largely without going through the IAT and **static IAT analysis does not find the site for a given allocation**. Tracing does.


**`-45002` is raised before the opcode is dispatched, and is not about the frame.** Three measurements, each against the same baseline:

- the init opcode `0xb0eda7af` and the provisioning opcode `0xcfe0b46a` both return `0xffff5036`, so the code is a precondition of the export rather than a per-operation check;
- seven frame shapes — cursor 0 and 4, seven pointer slots filled, the Android caller's 16-byte payload at `+0x50`, length `0x58`, length 0, length 4 — all return `0xffff5036`;
- `cvu8io98wun` returns 0 and changes nothing that follows.

`cvu8io98wun` is settled from the other build as well, and the two agree. A GOT hook on its slot (`0x255818`), installed and confirmed, captured **no call at all** across a complete successful Android provisioning run: eight `vdfut768ig` calls, the `SUCCESS` banner and both `X-Apple-I-MD` headers, with zero `cvu8io98wun` entries in the log. So the "missing initialisation step" account of this gate is **refuted from both directions** — the function is not called by `libstoreservicescore.so` at all, and on Windows calling it first changes nothing.

At the 57th instruction, where the value first appears, `rdx` points at the caller's frame plus one, so the code is formed while the body is walking what it was handed.

**The `0xd6560` block is not the front, and there is no vector there.** `%r11` is the incoming `rcx` — the disassembly is `mov r11, rcx` as the sixth instruction — and at RVA `0xd6583` it holds a **stack address** (`rsp + 0x370` in the guest), not a heap block and not the poked scratch. There is no vtable at `[r11+0x00]`. The two fields that the older note read as `_Myfirst`/`_Mylast` are **byte-for-byte equal and non-zero** (`0x3b334ef6f339c6bb`), and `[r11+0x20]` is a copy of the derived key `rax = (rax ^ r11) * 0x49255e13`, with the low dword of `[r11+0x00]` differing from `rax` by exactly one. So the block decodes an obfuscated value and writes `[r11+0x28]`; it publishes no error code, has no rejection branch, and ends in a bare `ret`. The emptiness test that anchored seven independent accounts of this code is an interpretation of two equal obfuscated values, not a measured predicate.

**The caller.** In `libstoreservicescore.so` — which is not flattened — the region `0x1dbbf3`–`0x1dbd2d` stamps the version-2 header (`00 00 00 02`), advances the cursor at `0xc(%r9)` by 4, and calls through the GOT slot at `0x255820`:

    1dbbf3: mov  (%r9),%rdx
    1dbbf6: movw $0x0,(%rdx)
    1dbbfb: movb $0x0,0x2(%rdx)
    1dbbff: mov  %r8b,0x3(%rdx)
    1dbc03: addl $0x4,0xc(%r9)
    ...
    1dbd23: mov  %r15d,%edi
    1dbd26: mov  -0x220(%rbp),%rsi
    1dbd2d: call *0x79aed(%rip)      # 0x255820

The strings `vdfut768ig` and `cvu8io98wun` are present in both `iTunes.exe` (38 MB) and `CoreFP.dll` (33 MB), and **neither string can be used to find the caller.** A rip-relative `lea` scan of every code section returns zero, there is no 8-byte absolute pointer to the string, and it is not part of a name table. For `iTunes.exe` the reason is now known and **corrected** by the 2026-10-23 forensic audit: the binary is **native MSVC x86_64 C++** (`DataDirectory[14] == 0`, no CLR header; the Rich Header lists the MSVC linkers, and the imports are `MSVCP140`/`VCRUNTIME140`/UCRT -- the native CRT, not CoreCLR). Its `RT_CODE` section is a ~2 KB runtime CPU-dispatch block of `cpuid` feature probes (`mov rax,leaf; cpuid; test; sete; ret`), **not** a .NET Native/ReadyToRun artifact. The zero xref count is the guest's anti-static-analysis construction, not managed metadata: the same encrypted-table dynamic resolution found in `CoreFP.dll` (RVA 0x195695a) hides the call sites from every static scan. `CoreFP.dll` imports only KERNEL32 and ADVAPI32 despite being 36 MB, and both modules have garbage export-name tables — the same obfuscation as CoreADI64.

**The recognised opcode list is a sample, not the set.** A byte scan of the whole image finds **none of the five recognised values as a raw dword anywhere** in `CoreADI64.dll`, so the comparison is computed rather than stored; the five were recovered by sweeping, and nothing bounds the set from above. The asymmetry is real and unexplained: the four *rejected* values do appear, and `0x4069d333` appears 17 times, at least some of them as genuine `cmp ecx, imm32`. So the dispatcher explicitly knows the values it refuses and computes the ones it accepts. Any name assigned to an opcode from a sweep — "init", "provisioning" — is an inference, and `0xb0eda7af` being called "init" rests on the Android ordering rather than on anything in the Windows binary.

**The Android and Windows opcode sets differ, which the sweep above can now be read against.** In the recorded Android session `0xb23c691e` and `0xc774d292` both return 0 — they are valid there — while the same two return `-45019` on the Windows build. So "not recognised" in the table above means "not recognised *by this build*", and the Android list cannot be used to guess the Windows one. The full recorded session is six calls on one address space: `0xb0eda7af`, `0xb23c691e`, `0xc774d292`, `0xc774d292`, `0xb0eda7af`, `0xcfe0b46a`; the first and fifth share an opcode and differ only in payload, so the sequence is not a simple ordered list of operations.

**`CoreFP.dll` loads and runs here, and has not yet been pushed.** It needed `GetModuleFileNameW` and `IsValidCodePage` to get through `DllMain`, and now loads at `0x7c800000` with `DllMain` TRUE and all 113 shims resolved. Its six obfuscated exports return `-42023` and `-42408` uniformly — a shared argument guard — and none of them reaches `GetProcAddress` for either export name, so the name-based route into the caller is closed from both directions. That guard is the nearest thing to a real caller this runtime has and it has never been reversed.

**Three doors, closed by measurement rather than by argument.** The guest makes no filesystem call, no dynamic load and no hardware query on this path, so: an `adi.pb` from the Android run cannot be decrypted here and every theory that depends on its key predicts a failure at a point the call never reaches; and a hardware-identifier vector cannot be built because the collection never happens. The `ADIErrorCode` enum names every code, and the check at `0x66bfc` is flag arithmetic rather than the size test it was read as for most of the phase.

**Two methods, both paid for.** A sweep is a measurement and a single run is a hypothesis — three consecutive theories were refuted by a sweep that took seconds and would have killed each at formulation. And on the instrument side, a site that does not trap is evidence of nothing until a control site that must trap does trap in the same run: four instrument defects each produced a confident false result first (a window printing the oldest ring entries, a re-arm setting `RIP` to the faulting address, a trigger sampling registers before the instruction ran, and `--patch` needing its `0x` prefix).

### 5.8c The transform exists and is state-dependent; it is not the barrier (2026-09-30)

**Corrected later the same day: the closed form below was measured under one
configuration and does not hold in general. Read the correction before the
result.**

The flattened body at RVA `0x6783f` runs a byte loop over the caller's packet.
The loop is real: 16 iterations, cursor `r9 = 0x0 .. 0xf`, source `[rsp+0x40]`,
destination reloaded at `0x67888c` from `[rsp+0x48]`, store at `0x67891`. The
body is MBA-obfuscated — `add dl,0x3e` and `xor dl,0x3e` annihilate, and `r11` and
`esi` are computed on `0x67886b`–`0x678883` and never read.

Under an armed walk, where `rax` at `0x6785c` measured `0xe827d80b`, the output
was exactly

```
out[i] = ( in[i] + 0x63 + 0xe7*i ) mod 256
```

verified on three runs of 16 bytes each: an all-zero input, the payload the
Android engine hands the init call, and an input derived from the formula. By the
disassembly the only inputs to the stored byte are `rax` and the source byte, and
`0xe7` is the immediate of the `imul` at `0x6782c` — so for a **fixed** `rax` the
formula is right.

**The same input with the walk disarmed gives a different answer.** Input
`9d b6 cf e9` at buffer bytes 4..7, four consecutive runs at different ASLR
bases:

| configuration | bytes 4..7 after the call |
|---|---|
| walk armed | `00 00 00 01` |
| walk disarmed | `cc 3a 2e dd` (identical in all four runs) |

and in the disarmed configuration the output is **not** affine in the input
byte: `in=0x01 → 0x74` implies a constant term of `0x73`, while `in=0x9d → 0xcc`
implies `0x2f`. Since `rax` and the source byte are the only inputs the
disassembly admits, the source byte at cursor 0 in that configuration is not the
byte that was supplied, and that is unresolved.

So the closed form is a property of one guest state, not of the code, and the
constant `0x63` is not established as a constant. The output is nonetheless
deterministic within a configuration.

**What holds regardless: feeding the transform does not move the barrier.** With
the walk disarmed, three inputs — `9d b6 cf e9`, `01 1a 33 4c`, and zeros at
bytes 4..7 — all return `0xffff5024`. The marker is not what is being rejected,
which is consistent with two further measurements: `00 00 00 01` appears in
**every** Android call including the one returning `-45001`, so it is not a
success flag; and the publisher of `-45020` is at RVA `0x905c2`, not `0x8ff0a`
(see 5.8d -- `0x8ff0a` was an address that publishes no error code, and the
claim that it "never executes" was drawn from traces that stop at step 109,205
and never covered the step where any publisher runs).

**The 12 bytes `c9 34 19 2e 14 f2 ae 3f 98 49 66 ca` are `payload_init_1.bin[4:16]`** —
the packet tail past the 4-byte header, captured by the dumper in this tree. The
block is absent from `libstoreservicescore.so` as bytes; the earlier reading of it
as "origin unknown" was wrong because the search looked in `.rodata` for
something that lives in our own Android dump. `kq56gsgHG6` computes a *different*
12 bytes on its own stack, from the address of its own local, with `0x2442a4` =
`0x848` as the salt that cancels the address mixing — the consumer at `0x1d09f0`
subtracts the same 32 bits, so the jump target is `0x1d0a3b` for every stack
address. It is not `ADILoadLibraryWithPath`, and it is not this project's caller.

**Where `-45020` comes from is still open.** The publisher never executes, so the
value is set where the walk does not attribute it, and the transform's
state-dependence says the seeded state is the live variable rather than the
packet. `CoreFP.dll` is the only remaining candidate for a real caller.

Full report, with the two disassemblies, the four repeated runs and the
reproduction commands: `REPORT-0x6783f-kq56gsgHG6.md` in the analyst's tree.


**WITHDRAWN 2026-10-01 — the block at `0x8f064` was never there.** The only real
`mov edi, 0` in the CFF region is at RVA **`0x140f44`**; the bytes at `0x8f064`
are `9f c0 31 c9 81 ff 8b 1f`, i.e. mid-instruction. The earlier figure came from a
linear sweep that matched an unaligned offset, and it was reported as the round's
headline result on the strength of a byte pattern nobody checked against the file.
The address is corrected everywhere; the finding stands only as "the CFF contains a
`mov edi,0` at 0x140f44", which is not yet shown to be on this path.


**And it is not on our path either.** Counting executed RVAs over the whole
recorded walk: `0x905c2` appears **once**, the epilogue `0x5b0b1` once, and both
`0x8f064` and the real `mov edi, 0` at `0x140f44` appear **zero** times. So there
is no known success site on this path at all — not at the address that was
claimed, and not at the real one. Any statement that a success block has been
"located" is wrong; what exists is that the CFF region we execute publishes error
codes and we have not found where it would publish zero.

**Both candidates are data, not code.** Disassembling `0x140f44` yields
`add byte ptr [rax], al` repeated -- a run of zero bytes in a data region -- so the
`bf 00 00 00 00` there is a byte-pattern coincidence, not a publisher. And
`0x8f050..0x8f078` decodes to overlapping MBA garbage. Neither address is code,
neither has a `jmp` to answer for, and neither is reached on this path.

**Across the whole walk, exactly one code is published.** The walk executes
11 593 distinct RVAs, and of the blocks that publish a return value only one is
reached: `0x905c2`, once. Nothing else in the error set is entered. So the graph
does not "choose an error over a success" on this path -- it reaches one
publisher and stops, and whether another block is reachable at all is not shown by
this run.

**`aslgmuibau` is a dispatch stub, not the spim packer.** At RVA `0x1d1a70`, 77
bytes, and the same shape as `kq56gsgHG6`: a value derived from the address of its
own stack local, mixed with a table load at `rip+0x72832`, 12 bytes stored, then a
call to `0x1ddeb0`. Whatever packs the SPIM is below that call, so the plan that
read the contract out of `aslgmuibau` has to follow `0x1ddeb0` instead.

**How the header and the cursor are packed** (RVA `0x1dbbf3` in
`libstoreservicescore.so`):

```
1dbbf3  mov   rdx, qword ptr [r9]      ; r9 = the output cursor block
1dbbf6  mov   word  ptr [rdx], 0         ; bytes 0..1 = 0
1dbbfb  mov   byte  ptr [rdx + 2], 0     ; byte 2 = 0
1dbbff  mov   byte  ptr [rdx + 3], r8b   ; byte 3 = version, 1 or 2
1dbc03  add   dword ptr [r9 + 0xc], 4    ; advance the cursor by 4
```

So the header is exactly `00 00 00 <version>`, which is the four-byte header
measured on our own runs, and the cursor block carries an **output pointer at
`+0x00`** and a **byte offset at `+0x0c`**. Where the SPIM body and its length
enter this block is not yet located; `aslgmuibau` and `0x1ddeb0` are both CFF
trampolines and neither packs anything.

**Still open in step 1: the SPIM body and its length.** Searching `.text` for the
exact little-endian dword `0x15b` (347) gives six hits -- `0xdc411`, `0x126462`,
`0x13255a`, `0x1403c8`, `0x1487b6`, `0x1c0869` -- and **none of them is near
`0x1dbbf3`**, where the header is packed. So the block that writes the header and
the block that carries the body are different, and the cursor is passed on
through another register rather than `r9`. The four points in that window that
touch `r9` are the header write and the offset bump; nothing else does.

**The search for 347 was itself invalid.** Disassembling the six sites the byte
search returned shows every one of them is a false positive: at `0x1c0867` and
`0x1403c6` the bytes `5b 01 00 00` are the *displacement* of a `jne`/`je`, not a
length constant. So the SPIM length is **not a literal in the code** -- it is
computed, or passed in, and cannot be found by scanning for 347. This is the
fourth time this round a byte pattern was promoted to a finding without
disassembling around it; the rule that finally holds is: read the instruction, not
the bytes.

**Linear disassembly of this region is not usable.** Sweeping
`0x1db800..0x1dd000` decodes nothing at all -- not even the two instructions at
`0x1dbbf3` that decode correctly when the sweep starts at `0x1dbbd0`. The flattened
body has no instruction alignment a linear sweep can find, so the only two
`r9` writes previously reported survived on a lucky start offset and nothing else
in the region can be read this way.

**So step 1 has to be answered dynamically, not statically.** The Android engine
already runs natively in this tree and answers `ec: 0`; a breakpoint or a dump at
its call into `vdfut768ig` yields the SPIM pointer, its length and the output
buffer **from the real caller**, which is precisely what step 2 needs and what no
amount of decoding of this region can supply.

**To run the engine again, `ANDROID_NDK` must point at `/opt/data/ndk`.**
`run-native.sh` looks under `$HOME/ndk/android-ndk-*`, `CC` resolves empty, and the
script exits before it builds or runs anything -- silently, with no output. The NDK
is at `/opt/data/ndk/android-ndk-r27c`. This is the lane where the real caller
executes, so it is where step 1 has to be answered.

**The engine runs again, and hangs on the network.** Two things blocked it and
both are now pinned. `run-native.sh` globs `$ANDROID_NDK/android-ndk-*/...`, so
`ANDROID_NDK` must be the **parent** -- `/opt/data/ndk`, not
`/opt/data/ndk/android-ndk-r27c`; with the wrong value `CC` is empty and the script
exits before building, printing nothing at all. With
`ANDROID_NDK=/opt/data/ndk SYS_IMG=/opt/data/x86sys/system.img` the engine
**builds, repoints `PT_INTERP` at the Bionic loader and starts** -- and then emits
no output and does not exit. It reaches provisioning, which is a network round
trip to Apple; in this sandbox that call does not return. So the lane for step 1
is restored, and its remaining obstacle is reachability, not tooling.

**Where the engine stops, and why it is not yet diagnosed.** After
`PT_INTERP -> /tmp/pa.so` the process starts and emits nothing, sitting in
`futex_do_wait` with a single thread. Two diagnostics were tried and neither
closed it: `strace` without privilege is refused (`ptrace` is unavailable to the
agent, as it is throughout this runtime), and under `sudo` the trace fails at
`execve` with `EACCES` on the repointed binary. So the block is located to
"running, silent" and no further; the next probe has to be something other than
`strace` -- reading `/proc/<pid>/stack` and `/proc/<pid>/syscall`, or running
the engine under `gdb`, which this runtime does support with `sudo`.

**The block is before the network, not in it.** Listing `/proc/<pid>/fd` for the
live engine: four descriptors -- `/dev/null`, the log twice, and **`/proc/stat`**,
which it opened and read. There is **no socket open at all**. It never reached
provisioning and never dialled GSA, so the silence has nothing to do with
reachability. `entropy_avail` is 256 and `/dev/urandom` reads, so it is not
entropy starvation either. It opens `/proc/stat`, then blocks on a futex in a
single thread: a **lock**, not a syscall wait, inside the Apple crypto seeding
path. That is the last barrier in front of step 1, and it is now specific
enough to name a frame at with `sudo gdb` and a hardware breakpoint.

**Corrected twice more. The block is a futex wait inside Bionic's libc.**
Attaching `sudo gdb` to the live process and unwinding it gives frame 0 in
`syscall` and frame 1 in `__futex_wait_ex` (`pthread_mutex.cpp`), both in
`libc.so`. It is **not** the loader: the load was wrong twice, first to crypto
seeding and then to the Bionic loader. What survives verification is narrow and
worth stating as such: one thread, `wchan=futex_do_wait`, no socket, no
entropy starvation, blocked inside the C library rather than inside anything
Apple wrote. The frames above it are unrecoverable here -- Bionic carries no
debug symbols and two return addresses are outside every mapping -- so **which
lock is being waited on, and by whom, is not yet established.**

Note the method note this round earned twice: `wchan` and a file-descriptor
list narrow a hang but do not identify it. The unwind is what identified it, and
only after attaching. `strace` was refused here for a reason that had nothing
to do with `ptrace` -- the failure was `execve`, not the tracer -- and that was
another conclusion reached before checking.
**Corrected: it is stuck in the loader, before any Apple code runs.** The
previous entry blamed the crypto seeding path. `/proc/<pid>/maps` settles it:
mapped are `adi_native`, `linker64`, `libc.so`, `libm.so`, `libz.so`,
`libnetd_client.so`, `libc++_shared.so` and `libcurl.so` -- and **nothing else**.
`libCoreADI.so`, `libCoreFP.so` and `libstoreservicescore.so` are never loaded,
so the engine never reaches a single line of the code under study, never loads
the ADI library at all, and the futex is the Bionic loader resolving or
initialising its dependency list. `libnetd_client.so` being present is the tell:
it is a late Bionic dependency, and the process is inside loader setup rather
than inside anything Apple wrote.

So the lane is not "running and silent" -- it never ran. The observable
`wrap_vdfut` will not fire on this lane until the loader finishes, and the
loader is where the work has to start.

**Attaching works; launching under the debugger does not.** Two mechanisms, one
usable. `sudo gdb -p <pid>` reaches the running engine and the unwind names the
block. Launching the same binary *under* gdb does not: without privilege gdb needs
ptrace for the child and the runtime denies it, and under `sudo` the exec of the
repointed binary fails `EACCES` although the file is 0755, `linker64` is 0777,
`/tmp/pa.so` resolves and sudo works. The same `EACCES` under `strace` is what
finally showed the earlier refusal had nothing to do with the tracer.

So breaking on `__futex_wait_ex` *before* the wait is unavailable, and the lock
holder must be read out of the already-blocked process instead. The futex
address is the syscall's `rdi`: `0x75683cdabd18`, inside libc.so's data.
**The futex has no owner and no queued waiter.** Read out of the blocked
process, since catching the wait would need a launch under gdb:

    futex word   = 0xd1274002
    owner  (+4)  = 0
    neighbours   = all zero
    rsi = 0x80   r8 = 0x30   threads = 1

Nothing holds the lock and nobody is queued behind it. One thread, parked on
a wake that was never sent -- not a contended mutex and not a lock held by a
peer, because there is no peer. It is a one-shot synchronisation whose
signaller never ran, which fits a library waiting on a callback or a second
participant that this build never reaches. Above the wait the frames are
unrecoverable (no Bionic symbols) and two values on the stack, `r9 =
0x3770ac57` among them, are not mapped code.

That is the limit of interrogating the process from outside. Answering it
properly needs the process started under a debugger, which this runtime
refuses for the two measured reasons above. That boundary is now named
rather than assumed.
**Root cannot exec these binaries at all -- that is the launch boundary.**
Measured four ways, the first that isolates it from my own errors:
`sudo -n ./adi_native` fails, and so does a byte-identical copy at `/tmp` with
mode 0755, while `hermes` runs the original without complaint. `sudo -n id` is
uid=0 and the Bionic `linker64` in the same tree execs fine under root, so it
is not the filesystem, not the interpreter and not sudo: a sandbox policy stops
root from exec'ing these binaries. Attaching to a running engine works
precisely because that needs no new exec.

`LD_PRELOAD` is not an alternative either: `libc.so` carries 67 Bionic markers
and `linker64` 8, and `LD_PRELOAD` is read only by glibc. `/etc/ld.so.preload`
does not exist.
**The wait is `pthread_mutex_lock`, on a mutex that was never initialised.**
`libc.so` carries 2 666 FUNC symbols, so this was decided statically, with no
exec and no privilege. Only two direct calls to `__futex_wait_ex` (`0x282e0`)
exist in the whole image:

    call at 0x28563  ->  pthread_mutex_lock     + 0x103
    call at 0x289a8  ->  pthread_mutex_timedlock + 0x1b8

So it is not a condition variable and not a barrier -- it is a mutex lock. And
the mutex does not look initialised:

    futex word   0xd1274002   (neither unlocked=0 nor a Bionic owner value)
    owner  (+4)  0
    queued       none
    threads      1

A mutex with no owner, nothing queued, and a `__lock` word that is not a valid
lock value is a struct nobody initialised. The thread sleeps on a lock that
cannot be signalled -- consistent with the Apple stack waiting on an
initialisation callback or a second participant this build never reaches, and
with the fact that it never loads `libCoreADI.so` at all. This is as far as
the process can be interrogated; naming the caller of `pthread_mutex_lock` is
the next step and needs no new privilege.
**The wait is unsatisfiable by construction.** Read from the blocked process --
the same registers the kernel had:

    rdi = uaddr   0x70d29f3bdd18
    rsi = op      0x80            128 = FUTEX_WAIT_PRIVATE
    rdx = val     0xd93f4002
    *uaddr        0xd93f4002      <- already equal to val
    *(uaddr+4)    0               owner
    *(uaddr+8)    0               queued

`FUTEX_WAIT` blocks until the word differs from `val`. It already equals `val`,
so no wake can satisfy it and the wait cannot end. That is the whole block: not
contention, not a lost signal, not entropy, not the loader.

The low 16 bits are `0x4002` in every process measured -- `0xd1274002` in one,
`0xd93f4002` in the next -- while the upper half varies per run. So the upper
half carries per-run state and the low half is a constant this build writes
into a mutex nobody initialised: a non-zero `__lock` with `__owner == 0`, which
is not what a correct `pthread_mutex_init` produces.

The remaining question is which of the 265 callers of the `pthread_mutex_lock`
stub at `0x154e0` is on this path, and it is not answerable by choosing one.
### 5.8d The buffer has two writers, and the marker is overwritten (2026-09-30)

**The packet buffer is written twice, by two unrelated code regions, and only
the second one's output survives.** This is the correction that matters: the
marker `00 00 00 01` that the transform produces is not what ends up in the
buffer, and reading the buffer after the call attributes the second writer's
bytes to the first.

| | writer | count | steps | result |
|---|---|---|---|---|
| layer 1 | RVA `0x67891` `mov byte ptr [rax + r9], dl` | 16 | 109 212+ | `00 00 00 01` — the marker |
| layer 2 | RVA `0x6fa2c`…`0x6ffe3`, `mov byte ptr [r12 + reg], al/cl` | 16 | 217 409–217 687 | `cc 3a 2e dd 9f b0 4b 28 d8 d2 a5 65 19 c3 b7 ed` |

All 16 sites of layer 2 were matched against the buffer as it stood after the
call: **16 of 16, no mismatches.** The three sites addressing `[r12+rax]` were
recovered from `CL`, and the other thirteen from `AL`. So the formula of 5.8c was
not wrong about the transform — it was applied to a buffer the transform no
longer owns.

**Neither layer compares anything.** Both are unconditional stores. There is no
marker check in either.

**`-45020` is published at RVA `0x905c2`**, not `0x8ff0a`:

```asm
0905b8  lea    rsi, [rip - 0x29]
0905bf  add    rsi, rax
0905c2  mov    edi, 0xffff5024     ; the publisher
0905c7  jmp    rsi
```

A sweep of `.text` finds **113** `mov edi/eax, 0xffff50xx` sites, densely packed
in `0x8eb00…0x90800` with `-45002`, `-45034` and `-45020` interleaved. There is
no single publisher: the flattened dispatcher picks which one runs. The index
is chosen at

```asm
090584  movsxd rax, dword ptr [rcx + rax*4]
090588  lea    rcx, [rip - 0x32]
09058f  add    rcx, rax
090592  jmp    rcx
```

Entry into `0x905c2` is at step **222 911**, by fall-through from `0x905bf`.
Three instructions earlier sits `cmp r9d, 0x4069d333` — and `0x4069d333` is one of
the **rejected** opcodes in this file's own sweep. A rejected opcode used as a
branch condition near the publisher is the first such sighting in this project.

**The window between layer 2 and the publisher is 5,236 instructions** (not the
5,225 first estimated, and `0x905c2` is not its end -- execution continues into
`0x5b0b1`…`0x5b0bb`, where the code is picked up into `rax` and travels on).
Within it: 992 references below the packet, 374 other host references, **34 reads
of the packet buffer itself**, and one read of the context.

**The context base is `0x5a8dfe4b5840`** (read 28 times at `+0x00`). Fields read
inside the window, once each: `+0x05`, `+0x0c`, `+0x18`, `+0x19`, `+0x2c`,
`+0x2d`, `+0x39`, `+0x40`, `+0x4d`, `+0x54`.

**`ctx[+0x18]` — the provisioning path — is read exactly once, inside the
decision window.** `ctx[+0x48]`, the UUID slot, is not read at all there. This
is the first place where a caller-supplied field and the transformed buffer are
both read in the same stretch that ends in the publisher, and it is where to look
next.

### 5.8e How the publisher is chosen: a byte of the packet, at an intermediate (2026-10-01)

**There is a single instruction that decides which of the 113 publisher blocks
runs, and it reads one byte of the caller's buffer.** RVA `0xb15c8` executes
three times in the recorded walk (steps 96 034, 108 763, 222 764); the third is
the decision, 147 steps before `0x905c2`.

```asm
0b15c3  add    eax, 0xe9357510      ; eax becomes the offset
0b15c8  movzx  eax, byte ptr [rcx + rax]
0b15cc  mov    ecx, eax
0b15ce  xor    ecx, 0x773bf45f
0b15d4  and    eax, 0x5f
0b15d7  lea    eax, [rcx + rax*2 - 0x773bf45f]
0b15de  or     eax, edi
0b15e0  or     eax, ebp              ; ebp = rbp + rbx*2 + 0x1600211
0b15e2  mov    ecx, eax
0b15e4  xor    ecx, 0x527df37e
0b15ea  and    eax, 0x527df37e
0b15ef  lea    r9d, [rcx + rax*2 - 0x1214204c]
```

At the decision, `rcx = 0x718c79a9e000` -- the caller's scratch base -- and
`eax = 0x7`, so the byte read is `scratch[7]`, which is buffer byte `+3`. The
loaded value was `0x55`.

**Two things follow, and the second is the one that matters.**

First, the index is not a raw byte: it is mixed with `edi` and with `ebp`, and
`ebp` is derived from the guest frame pointer (`rbp + rbx*2 + 0x1600211`). So the
dispatch is a function of the buffer byte **and** of frame state.

Second, and this corrects the previous reading: **the dispatcher reads the
finished buffer.** The byte at `scratch[7]` is `0xdd` when `0xb15c8` runs, there
are **zero** writes to it in the last 8,000 steps, and `0xdd` is exactly the
byte layer 2 left there. An earlier reading of `0x55` at this point came from a
mis-indexed trace column and is **withdrawn**.

So the chain is: layer 1 writes the marker `00 00 00 01` at buffer bytes 0..3,
layer 2 overwrites all sixteen, and the dispatcher reads the overwritten byte.
The packet does reach the decision -- but only through layer 2's output. That is
why feeding different bytes 4..7 does not move `-45020`: the input reaches the
dispatcher transformed twice, and layer 2 is what arrives.

**`ebp` carries layer 2's bytes into the index as well.** At the decision
`rbp = 0xcc3a0000`, built from buffer bytes 0 and 1 (`0xcc`, `0x3a`), which are
layer 2's output too. `0xb15e0` does `or eax, ebp`, so the dispatch index depends
on layer 2 through two independent channels: the byte at `+3`, and `rbp`.

Also in flight at the decision: `r9 = 0x4069d332`, one of the **rejected**
opcodes from this file's own sweep, folded in a third time by `0xb15ef`.

**Why no input can move it: layer 2 is keyed from the stack, not the packet.**
Three runs, same binary, differing only in the 16 supplied bytes:

```
A  9d b6 cf e9 14 f2 ae 3f 98 49 66 ca  ->  0e ac 0f 9c 93 c1 88 41 82 ea 15 35 21 35 bc cc
B  01 02 03 04 05 06 07 08 09 0a 0b 0c  ->  c2 ef 0f 20 9d e5 f4 48 37 42 8b 02 c9 f9 5c 49
C  00 00 00 00 00 00 00 00 00 00 00 00  ->  b0 5c 02 55 f6 37 46 c9 88 49 9e 03 e8 a9 33 9b
```

All three return `0xffff5024`, but the sixteen bytes differ, so the packet
**does** reach the output. The decisive observation is the other direction:
**repeating the same input in a different invocation gives different output
again.** Four consecutive runs within one shell were identical, and a fifth in a
different shell was not. Layer 2 is therefore a keyed transform whose key comes
from whatever lies below the guest frame -- the stack residue of the host --
and the packet only perturbs it.

That is the whole reason 9 months of packet-shaped attempts failed. The knob is
not in the argument block.

**A deterministic oracle exists, and this is what makes the barrier reachable.**
Isolating the guest stack alone is not enough -- three runs gave 221 863, 221 367
and 221 367 instructions. Adding `setarch -R` (ASLR off) makes the walk
bit-reproducible: two consecutive runs both stop at **221 615**, and layer 2
writes byte-for-byte identical output:

```
PERUN_PE_STACK=1 setarch $(uname -m) -R perun call ... 
  layer 2 -> c1 1c 64 57 95 fd 65 59 17 c2 7f 21 e2 48 14 cd   (both runs)
```

So the variable was the host heap address of the buffer, not the stack alone:
the buffer is heap-allocated and ASLR moved it, and the key mixed that address
in. With both pinned, the run is reproducible.

**That converts the problem from measurement into search.** Everything measured
so far varied under us -- the dispatch byte, the publisher, the output -- and
every conclusion drawn from one run had to be re-taken. Now the same command
gives the same bytes, so the sixteen bytes of seeded guest stack can be varied
deliberately and the effect on the publisher observed without guessing whether a
difference came from the input or from the run. The gate to look for is the one
already measured: the dispatcher at `0xb15c8` reads buffer byte `+3` and folds
`ebp` and `r9`, and the publisher it lands on is visible as the block entered a
few hundred steps later.

**The key word is located, and it steers the path but not the result.** Layer 2
enters with `mov rbp, qword ptr [rsp + 0x70]`, then `lea edi,[rbp-0x517]` and
`mov r14, q14 [r11 + rdi*8]`. On the isolated stack that word is at
`0x7ff7cfffe960` (guest top `0x7ff7d0000000`, frame `0x1710`), i.e.
`PERUN_PE_STACK_SEED_AT=0x16a0`, and **no instruction in the walk ever writes
it** -- it is whatever the stack held. Seeding it does change the path taken:

```
seed 0x00*16   221,367 instructions
seed 0x01      219,351
seed 0x02      221,367
seed 0xff*16   221,615
seed 01..10    221,367
```

but layer 2's sixteen output bytes are **identical in all five**. So that word
selects a branch inside the region, not the value the region produces.

**What that leaves, stated exactly.** With ASLR off and the stack isolated, a
walk is bit-reproducible; the output varies with the packet (three inputs, three
outputs, verified) and is now independent of everything else that was varying
before. `-45020` is a pure function of the 16 packet bytes in this configuration.
The remaining question is therefore not "what else feeds the decision" but
"which packet, if any, steers the dispatcher off `0x905c2`" -- and the
dispatcher reads buffer byte `+3`, whose value the region computes.

### 5.8f The Android lane is whole, and it never had a wall (2026-10-02)

**Two lanes, do not conflate them.** `run-native.sh` drives Apple's **Android**
engine (`libstoreservicescore.so` / `libCoreADI.so`, x86_64, run natively under
a Bionic linker, no emulation). That is the lane §5.8a opened and the lane this
section is about. The **Windows** lane is `CoreADI64.dll` executed through
perun's PE32+ runtime, and it is the lane the `-45020` barrier belongs to.
Nothing in this section says anything about `-45020`; the Windows barrier is
still open and still where §5.8b--§5.8e left it.

On the Android lane `run-native.sh` provisions end to end with no edits to the
script:

    [prov] PROVISIONING COMPLETE
    [adi]  re-check ADIGetLoginCode=0
    === SUCCESS ===
    X-Apple-I-MD-M: dp+14uJa5KDz4OxueI4Rav3cfuq3nUaJBT+HaksvYSUaMQk03PzK...

Verified 5/5 runs. **The "cold" part of that claim is withdrawn** — see §5.8o:
`rm -rf adi-data` failed silently against a root-owned cache, so the round trip
was not exercised. The result itself reproduces on the untouched 27-Sep binary
in `/opt/data/apk/x86/` under plain `hermes`, with no root, no `sudo` and no
patched library.

What read as a barrier here was never one. Every symptom appeared as one of only
two observables -- hang forever, or exit 0 with zero output -- and all of them
came from the environment:

| symptom | actual cause |
|---|---|
| hangs, `strace` ends at `futex(FUTEX_WAIT_PRIVATE)` on `/proc/stat` | nothing: `fgets` under `sysconf(_SC_NPROCESSORS_ONLN)` inside Bionic's first `malloc`. The process was healthy; the trace was just read at the wrong moment |
| exits 0, no output | `env` on `PATH` was a 328-byte shell shim that rewrites `PATH` and never `exec`s its argv. Exit code 0, zero effect |
| `CANNOT LINK EXECUTABLE: libcurl.so not found` | `sudo -E` strips `LD_LIBRARY_PATH` regardless of `env_keep += "*"`. `env` must be passed *after* `sudo`, not before |
| `Unable to locate package gdb-llvm` | not in Debian 13. `apt-get install` aborts entirely on one unlocatable name, so a single bad entry installs nothing |
| root cannot `exec` the engine | root cannot follow a symlink in `/tmp` (sticky dir, foreign owner). The interpreter has to live outside `/tmp` |

The futex row is the one to keep: a `futex(FUTEX_WAIT_PRIVATE)` seen after a
`read("/proc/stat")` is Bionic's `stdio` lock inside the allocator's first
`sysconf`, and it says nothing about Apple code, in either lane.

**The `libc.so` patch was wrong and has been reverted.** Patching
`__sysconf_nprocessors_onln` to `mov eax,4; ret` at `0x2b230` was a reasonable
reading of the futex trace and a plausible fix. It is not required:
`/opt/data/x86sys/lib64/libc.so` matches the pristine
`/opt/data/il/libc.so.orig` (`dc55254e238c54c16bf9c1a22fe422b0`) and the lane
provisions. The patched build was also confirmed working, so the patch was
neither necessary nor harmful -- it was simply not the cause. Recorded here so
nobody re-derives it.

**A negative control is now part of the Android lane.** `doctor.sh` checks all
seven preconditions and exits non-zero on any failure, so a green run means the
chain was actually verified rather than absent:

    ./doctor.sh            # check only
    ./doctor.sh --run      # check, then run

It verifies the Bionic sysroot, the APK libraries and the `libstdc++.so` alias,
the NDK path, the TLS pin against a live `gsa.apple.com`, the `ADI_RESOLVE`
address, the `PT_INTERP` marker in `adi_native.raw`, and -- the check that would
have caught the worst fault -- that `env` resolves to a real `env` and is not
shadowed by a wrapper. The TLS and reachability checks are the MITM tripwire:
if a proxy ever enters the path, the pin verification fails there and names
itself, instead of surfacing later as an unexplained provisioning error.

### 5.8o The Android lane, re-verified with asserted cold starts (2026-10-05)

§5.8f records "5/5 cold runs, each after `rm -rf adi-data`". That verification was sound in appearance and wrong in fact, and the same mistake recurred today, so both are recorded here rather than quietly replaced.

**Why the 5/5 claim did not hold.** The stand runs through `sudo` (the loader needs it), so the `adi-data/` it writes is root-owned. `rm -rf adi-data` from the invoking user fails with `Permission denied`, and a script that only checks its own exit status reports a cold start anyway. Every run then loads the cached `adi.pb` and prints a perfectly good `=== SUCCESS ===` without touching the network. The tell is in the log: **zero `[net]` lines**, and `ADIGetLoginCode=0` printed straight after the identity block instead of `-45061 (not provisioned: provisioning now)`.

**What is established now, on asserted runs.** Each of the three verification runs opens its log with `cold: cache absent (verified)` — the deletion is checked, not assumed — and every one carries eight `[net]` lines:

    [net] GET  .../GsService2/lookup                    -> 200 (25576 bytes)
    [net] POST .../MidService/startMachineProvisioning -> 200 (1109 bytes)
    [prov] spim received (347 bytes decoded)
    [prov] cpim ready (276 bytes, session=3601880849)
    [net] POST .../MidService/finishMachineProvisioning -> 200 (1440 bytes)
    [prov] ptm/tk received (routing info: 50660608)
    [adi] re-check ADIGetLoginCode=0
    === SUCCESS ===

`X-Apple-I-MD` rotates per run and `X-Apple-I-MD-M` is stable, which is the intended behaviour. So the §5.8f result is real as a result; what was wrong was only the cold-start claim, and it is withdrawn rather than restated.

**The four walls, and what each one actually was.** All in the Bionic runtime, none in Apple's code, each found with a control binary:

| wall | mechanism |
|---|---|
| loader ignores `LD_LIBRARY_PATH` | resolves only `/system/lib64`, `/vendor/lib64`; raised in a private mount namespace |
| `linker64` `__dl__ZL10g_dl_mutex` at `0x17040` | image carries `0x4000`, robust bit set with no owner, so the first `dlopen` waits forever |
| 61 further robust mutexes | same shape, across `libselinux`, `libLLVM` and the Apple libraries |
| `flockfile` at `0x23a20` | 26-byte tail call into `pthread_mutex_lock`; the single cause behind every stdio hang, including `libcurl`'s `BIO_gets` on the CA bundle |

**What did not work, measured.** Cutting `libCoreFoundation.so` from the preload list does not remove it: it is named in `NEEDED` by both `libstoreservicescore.so` and `libmediaplatform.so`, and it is present in the working 27-Sep reference set. Removing the GUI stack from the sysroot turns the hang into `could not load library "libbinder.so"`. The stack hangs in its *constructors*, not in anything Anisette calls — no Apple library lists `libhwui`, `libRS` or `libLLVM` in `NEEDED`.

**Tooling notes that cost the most.** `unshare -r -m` cannot bind-mount here ("wrong fs type"); `mkdir` inside the namespace lands in the shared layer regardless; `debugfs` lives in `/sbin`, which is not on `PATH`. A rebuild script that copies `linker64` over the patched copy silently reverts `g_dl_mutex` and kills the lane — the one script of its kind that was written was deleted after it did exactly that twice.

### 5.8g The publisher table was wrong, and the clean path is now observable (2026-10-02)

The barrier map in §5.8b lists one "publisher" per ADI code (`0x8ffbd`→`-45020`,
`0x905c2`→`-45018`, `0x8ef2d`→`-45002`, `0x8ef22`→`-45034`). **That table does not
survive a check, and the check was possible only after two things changed.**

**The baseline ladder reproduces verbatim**, from a cold run of the shipped script:

| rung | invocation | return |
|---|---|---|
| 1 | `vdfut768ig 0xcfe0b46a ctx 0 0`, no poke | `0xffff5016` (`-45034`) |
| 2 | same frame, `--poke=0x19db98=scratch` | `0xffff5036` (`-45002`) |
| 3 | same frame, gate not poked | `0xffff5024` (`-45020`) |

All three rungs need all four positional arguments (`HANDOVER.md` § 9, note on
`perun call`): with `r8`/`r9` left zero the call silently narrows and returns
`-45002` whatever the gate holds, which reads like the clean result.

**The clean path is now observable, which it was not before.** `HANDOVER.md` records
that a trace cannot be taken in the configuration that returns `-45020`: the ring
dump sits inside the `STEP_ARMED` branch, and arming the walk changes the state it
measures. Hardware breakpoints fix that, because they write a debug register rather
than patching the page and never single-step. The release binary is stripped, so
neither `break mprotect` nor any symbol resolves, and gdb's Python API refuses
`BP_CATCHPOINT`; the working arming point is a `catch syscall write`, which fires
after the image is mapped and after its first print, when the page is readable.

Mechanism proven on the guest export entry, with the frame intact:

    HIT export entry vdfut768ig 0x7c85afc0
    rcx 0xcfe0b46a   rdx 0x7ffff7bde000
    #0  0x7c85afc0 in ?? ()      <- guest
    #1  0x55555562ae80 in ?? ()  <- perun

**`0x8ff0a` is not reached on the clean path.** Armed, with the run returning
`-45020`, it never fires. §5.8e's "the only success site" is therefore not
executed in this configuration at all.

**The publisher table is wrong, and the `-45018` entry cannot exist.** Sweeping
`objdump` for the immediate idiom:

| code | sites loading it into `edi` |
|---|---|
| `-45020` `0xffff5024` | **14** |
| `-45018` `0xffff502c` | **0** |
| `-45002` `0xffff5036` | **46** |
| `-45034` `0xffff5016` | **37** |

There is no `mov $0xffff502c,%edi` anywhere in the image, so "`0x905c2` publishes
`-45018`" cannot be right as stated. Each code is loaded at many sites — this is the
body's repeating shape, not a set of single publishers — and the table took one
arbitrary instance of each idiom and named it the publisher. `0x8ffbd` is the first
of the fourteen `-45020` sites; `0x8ff0a`, listed as a success site, is the fifth
and carries the *same* `mov $0xffff5024,%edi`, i.e. it is an `-45020` site and not a
success site at all.

**What the clean path actually executes.** On the `-45020` run one publisher fires,
`0x905c2`, which by disassembly loads `$0xffff5024` — `-45020`, not `-45018`. On the
poked `-45002` run it does not fire. So the two paths diverge before publishing, and
the divergence is now located on the publishing step itself rather than inferred.

All fourteen `-45020` sites lie in `0x8f000..0x91000`, below the opaque smear region
`0x189000..0x1a5500`, so they are ordinary linear-disassembly code and not smear
artefacts.

**Still open.** Where the two paths diverge before the publish step, and what selects
`-45020`. What is established here is narrower and firmer: the clean path's return
value now has a known publishing site, and the site is not the one the map named.
### 5.8h One publisher of fourteen runs, and the CFF dispatcher does not run at all (2026-10-02)

Continuing §5.8g on the same clean-path instrument. x86_64 has four debug
registers, so the fourteen `-45020` sites were covered in four batches of four;
gdb stops in execution order, so the first reported hit is the first executed.

**Exactly one of the fourteen executes.** `0x905c2`, once. The other thirteen do
not execute at all on the clean path — not later, not conditionally, not at all:

| batch | sites | result |
|---|---|---|
| 1 | `0x8f722` `0x8f96c` `0x8fb8a` `0x8fd94` | no hit |
| 2 | `0x8ff0a` `0x900cd` `0x9029d` `0x90443` | no hit |
| 3 | `0x905c2` `0x90780` `0x9090a` `0x90a96` | **`0x905c2` hit, once** |
| 4 | `0x90b60` `0xb469c` | no hit |

So the thirteen alternatives are not "reached but bypassed at the last step". On
this configuration they are never entered.

**The CFF dispatcher does not execute.** `0xb15c8` was armed in the same run and
never fired, while `0x905c2` fired "after 0 dispatcher hits". The address is
validated by disassembly, and it is the documented instruction:

    7c8b15c8:  0f b6 04 01    movzbl (%rcx,%rax,1),%eax

This matters more than the `-45020` bookkeeping it carries. §5.8b–§5.8e describe a
113-block dispatcher that selects among publishers by an index folded from packet
byte `+3`, and that is the mechanism a large part of this project has been
reconstructing. On the clean path that dispatcher is not in the execution chain at
all. Whatever selects `-45020` here, it is not the CFF index.

**`0x905c2` is not a return site either.** Its shape:

    7c8905b4:  48 63 04 87       movslq (%rdi,%rax,4),%rax
    7c8905b8:  48 8d 35 d7 ff ff ff   lea    -0x29(%rip),%rsi   # 0x7c890596
    7c8905bf:  48 01 c6          add    %rax,%rsi
    7c8905c2:  bf 24 50 ff ff    mov    $0xffff5024,%edi
    7c8905c7:  ff e6             jmp    *%rsi

It arms the code in `edi` and then tail-jumps through a second, independent
jump table. The `-45020` value is therefore *carried*, not returned, and the
return happens further down that chain. The four bytes above it are themselves a
table dispatcher — same shape as the CFF one — so `0x905c2` is a target it
selected, not its origin.

**No static predecessor exists.** Sweeping the disassembly finds zero direct
branches to `0x905c2` and zero references to the address as an immediate, which is
consistent with arrival by computed jump. At the hit `rsp` is `0x7fffffffb4c0` and
the four stack words are all zero, so the block carries no recoverable frame: it is
entered with a stack that does not describe the chain that led to it. Reading the
predecessor statically is therefore not available, and the walk-arming trace cannot
be used here because it changes the state being measured.

**What this leaves.** Established: on the clean path exactly one `-45020` publishing
site executes, the CFF dispatcher is not executed, and `0x905c2` hands off through
a jump table rather than returning. Open: which code selects `0x905c2`, and where
the chain that carries `-45020` in `edi` finally returns it. The next cheap step is
the same instrument applied to the jump table at `0x890596` — the entry index in
`rdi`/`rax` at entry to `0x905b4` names the chosen block, and that index is what
has to be explained.
### 5.8i The return is a shared epilogue, and the CFF dispatcher never runs (2026-10-02)

Third round on the clean path with the same hardware-breakpoint instrument.

**The clean path does not execute the CFF dispatcher.** `0xb15c8` armed in the
same run as `0x905c2` reported `after 0 dispatcher hits`: the publisher fired with
the dispatcher count still at zero. The address is validated by disassembly and is
the documented instruction —

    7c8b15c8:  0f b6 04 01    movzbl (%rcx,%rax,1),%eax

§5.8b–§5.8e reconstruct a 113-block dispatcher that chooses among publishers by an
index folded from packet byte `+3`. That mechanism is not in the clean path's
execution chain. Whatever selects `-45020` there, it is not the CFF index.

**One publisher of fourteen executes, once.** Four batches of four hardware
breakpoints, gdb stopping in execution order: batch 1 (`0x8f722` `0x8f96c` `0x8fb8a`
`0x8fd94`) no hit, batch 2 (`0x8ff0a` `0x900cd` `0x9029d` `0x90443`) no hit, batch 3
(`0x905c2` `0x90780` `0x9090a` `0x90a96`) hit on `0x905c2`, batch 4 (`0x90b60`
`0xb469c`) no hit. The thirteen alternatives are not reached and then bypassed; they
are never entered.

**`0x905c2` is not a return site. The value is carried, then moved to `eax` by an
epilogue every publisher shares.** Read at the `jmp`:

    7c8905b4:  48 63 04 87          movslq (%rdi,%rax,4),%rax
    7c8905b8:  48 8d 35 d7 ff ff ff  lea    -0x29(%rip),%rsi   # 0x7c890596
    7c8905bf:  48 01 c6             add    %rax,%rsi
    7c8905c2:  bf 24 50 ff ff       mov    $0xffff5024,%edi
    7c8905c7:  ff e6                jmp    *%rsi

    at the jmp:  rsi=0x7c85b0b1  rax=0xfffffffffffcab1b  rdi=0xffff5024

    7c85b0b1:  89 f8                mov    %eax,%edi
    7c85b0b3:  0f 10 35 00 16 00 00 movaps xmm6,XMMWORD PTR [rsp+0x1600]
    7c85b0bb:  0f 10 3d 10 16 00 00 movaps xmm7,XMMWORD PTR [rsp+0x1610]
    ...                                    (xmm8..xmm10 likewise)

So the sequence is: publish into `edi`, jump to `0x7c85b0b1`, and that common tail
copies `edi` into `eax` and restores the callee-saved XMM registers before returning.
`0x905c2` is one of several entry points into that shared epilogue, and the code the
caller receives is decided entirely by which entry point was taken.

This is why the publisher framing of §5.8b never produced a return address to read:
there is no per-code return to find. There is one return, shared.

**On the instrumentation limit.** The walk-armed configuration and gdb cannot be used
together: with `PERUN_STEPS` set, perun drives its own single-step and consumes
`SIGTRAP`, and gdb takes the same trap first, so the process stops under the debugger
before the walk runs. The 147-step window between dispatcher and publisher exists only
in that walk-armed configuration, and perun's own ring is the instrument that can read
it there. Ring capture for the `-45020` run is in progress.

**Open.** What decides which of the entry points is taken. At the dispatch the index
is a signed 32-bit table offset (`0xfffcab1b` into a table based at `0x7c890596`),
and nothing measured so far says what sets it — the caller-reachable inputs were
already swept (§5.8e) and none of them moved the result.
### 5.8j The decision is one compare, and it is on the table index (2026-10-02)

The walk-armed run for `-45020` completed: 222 935 steps written, ring capacity
`1 << 18` = 262 144 so nothing wrapped and the whole trace from step 0 is on disk.
The three dispatcher hits land where the project had them, one off:

    dispatcher 0x7c8b15c8 : steps 96035, 108764, 222765
    publisher  0x7c8905c2 : step  222912
    shared epilogue       : step  222913

The window between the last dispatcher hit and the publisher is **147 steps**,
exactly the figure the walk-armed chronology predicted. Full listing in
`/opt/data/adi-re/decision_147_steps.txt`.

**The decision is a single compare, and it selects the table index.** Steps
222903–222912:

    222903  7c89059a  cmp    $0x4069d333,%r9d
    222904  7c8905a1  setne  %cl
    222905  7c8905a4  sete   %bpl
    222906  7c8905a8  lea    (%rdx,%rbp,1),%eax      ; eax = rdx + (r9d == 0x4069d333 ? 1 : 0)
    222907  7c8905ab  cltq
    222908  7c8905ad  lea    0xcf6dc(%rip),%rdi      # 0x7c95fc90   the jump table
    222909  7c8905b4  movslq (%rdi,%rax,4),%rax
    222910  7c8905b8  lea    -0x29(%rip),%rsi        # 0x7c890596   the table's base
    222911  7c8905bf  add    %rax,%rsi
    222912  7c8905c2  mov    $0xffff5024,%edi

with `rdx = 0x651`. So the outcome is a **one-slot choice** in the table at
`0x7c95fc90`, resolved against a fixed base `0x7c890596`:

| condition | index | table entry | target | meaning |
|---|---|---|---|---|
| `r9d != 0x4069d333` | `0x651` | `0xfffcab1b` | `0x7c85b0b1` | shared epilogue, returns `-45020` |
| `r9d == 0x4069d333` | `0x652` | `0x00000034` | `0x7c8905ca` | computation continues, nothing published |

The table entry for the failing slot matches the runtime value exactly, and the
target it yields is the shared epilogue identified in §5.8i. The two slots differ
by one, so the whole difference between `-45020` and continuing is this compare.

**What `r9` actually is.** At the dispatcher entry `r9 = 0x4069d332`; by step 222776
it has become `0xf0c5d587`, and that is the value the compare rejects. The
`0x4069d33x` family therefore appears on both sides: `0x4069d332` enters the
dispatcher, and `0x4069d333` is the constant that would let the call proceed. The
project's §5.8e "five recognised versus four unrecognised, exact comparison"
describes this same family; what was missing was that the comparison selects the
**index**, not the code directly, and that the code itself is reached through the
table plus the shared epilogue of §5.8i.

**One correction to the expectation this was checked against.** `0x8f064` is not a
target of this table at all — scanning indices `0..0x6ff`, no entry resolves to
`0x7c88f064`. It is reached, but not as the neighbour of this decision, so it cannot
be the success half of it. The actual other half is `0x652 → 0x7c8905ca`.

**Still open, and now narrow.** What sets `r9` between the dispatcher (`0x4069d332`)
and the compare (`0xf0c5d587`): 147 steps, and `0x4069d332 → 0x4069d333` is a
difference of one in the low byte of a value already in the selector family at the
dispatcher boundary. That is where the next measurement belongs.
### 5.8k Forcing the branch moves the error, and `r9` is computed, not read (2026-10-02)

Three measurements on the §5.8j decision, all with the walk off.

**Forcing `r9d = 0x4069d333` moves the return from `-45020` to `-45034`, 3/3 each.**

| run | return |
|---|---|
| control, no override | `0xffff5024` (`-45020`), 3/3 |
| `r9 = 0x4069d333` at the fork | `0xffff5016` (`-45034`), 3/3 |

The fork itself executes on the clean path exactly once, with `r9d = 0xf0c5d587`
and `rdx = 0x651` — the same values the walk-armed ring records at step 222903. So
the decision site is live on the clean path and the compare is load-bearing.

But **passing the compare is not success**. Reaching `0x652 → 0x7c8905ca` does not
return `0`; it lands on `-45034`, one rung further along. The `mov $0xffff5024,%edi`
at `0x905c2` still executes on the way, because it sits between the table load and the
`jmp` and is not guarded by the branch. What the override actually changes is which
block the chain enters, and the next block has its own failure.

**`r9` is arithmetic, not a memory read.** Across the 147-step window `r9` changes
exactly once, at step 222776, and the writer is a fold in the dispatcher body:

    7c8b15d7  lea    -0x773bf45f(%rcx,%rax,2),%eax
    7c8b15de  or     %edi,%eax
    7c8b15e0  or     %ebp,%eax
    7c8b15e2  mov    %eax,%ecx
    7c8b15e4  xor    $0x527df37e,%ecx
    7c8b15ea  and    $0x527df37e,%eax
    7c8b15ef  lea    -0x1214204c(%rcx,%rax,2),%r9d

so `r9d = (eax ^ 0x527df37e) + (eax & 0x527df37e)*2 - 0x1214204c` over the value
already in `eax`. The classic xor-then-and obfuscation shape; no load, so nothing
external is read to produce it. `r9` arrives at the dispatcher as `0x4069d332` and
is destroyed before the compare that tests for `0x4069d333`.

**What the `0x652` branch actually contains.** Disassembled from `0x7c8905ca`:

    7c8905ca  mov    %cl,%bl
    7c8905cc  imul   $0xa3182b1a,%ebx,%eax
    7c8905d2  lea    0x0(,%rbp,8),%ecx
    7c8905d9  sub    %ebp,%ecx
    7c8905db  sub    %ecx,%eax
    7c8905dd  add    %edx,%eax
    7c8905df  movabs $0x76785310c29eeead,%rcx
    7c8905e9  mov    %rcx,0xbe8(%rsp)
    7c8905f1  movq   $0x0,0xd28(%rsp)
    7c8905fd  movq   $0x0,0xcc8(%rsp)
    7c890609  movq   $0x0,0xb60(%rsp)
    7c890615  movq   $0x0,0xb38(%rsp)
    7c890621  xor    %edx,%edx
    7c890623  xor    %ebp,%ebp
    7c890625  cmpq   $0x0,0x80(%rsp)
    7c89062e  setne  %dl
    7c890631  sete   %bpl
    7c890648  lea    0xcf641(%rip),%rcx        # 0x7c95fc90

It does not overwrite `edi` with `0` and does not return. It keeps folding, clears
five stack slots, clears `rdx` and `rbp`, tests `[rsp+0x80]` against zero, and
**reaches the same jump table at `0x7c95fc90` for a second dispatch**. So `0x652`
is not the success path with a different ending — it is the next link of the same
chain, which is exactly why forcing it produces `-45034` instead of `-45020`.

**The compare is exact to the bit.** A forced-neighbour run completes the picture,
three runs each, all deterministic:

| `r9` forced at the fork | return | `cmp $0x4069d333,%r9d` |
|---|---|---|
| control, `0xf0c5d587` | `0xffff5024` (`-45020`) | fails |
| `0x4069d334` (immediate neighbour) | `0xffff5024` (`-45020`) | fails |
| `0x4069d333` | `0xffff5016` (`-45034`) | passes |

The neighbour behaves exactly as the control, so the single bit the comparison turns
on is the whole of it. This is the same shape §5.8e recorded for the `0x632b8d6e`
selector, now reproduced on the clean path by forcing the register rather than
inferring it from a trace.

**The fold is verified arithmetically.** Taking the operands the ring carries six
slots ahead of the `lea`, the whole six-instruction sequence reproduces the
observed value exactly:

    rcx=0x773bf40a  rax=0x55  edi=0x200  ebp=0xb05c0000
      lea eax = rcx + rax*2 - 0x773bf45f = 0x55
      or  edi = 0x255
      or  ebp = 0xb05c0255
      xor ecx = 0xe221f12b
      and eax = 0x105c0254
      lea r9d = 0xf0c5d587      <- matches the ring at step 222776

Two things follow that the earlier reading of this window did not have. `ebp` is
not an input that gets set once before the third dispatcher hit: it changes
11 140 times across the window, so it is a working register of the body and
"who sets ebp" is the wrong question. And the operands are recoverable only at a
six-slot offset, because the ring's slot is written before the recorded `rip`
executes; reading them from the row that carries the `rip` itself is wrong by
five or six slots and yields a plausible-looking wrong answer.

**The fold is a flag test, and the flag is already 1 when the branch is taken.** The
xor/and pair with the same constant collapses, by `(X^Y) + 2*(X&Y) == X + Y`, to
`r9d = eax + 0x527df37e - 0x1214204c`, and `0x527df37e - 0x1214204c` is exactly
`0x4069d332`. So the compare against `0x4069d333` passes if and only if `eax == 1`.
The identity was checked on 200 007 values with no failure, and the collapse
reproduces the observed `0xf0c5d587` from `eax = 0xb05c0255` exactly.

`eax` is born from the buffer, four instructions before the fold:

    movzbl (%rcx,%rax,1),%eax        ; the dispatcher byte, zero-extended
    mov  %eax,%ecx
    xor  $0x773bf45f,%ecx
    and  $0x5f,%eax
    lea  -0x773bf45f(%rcx,%rax,2),%eax
    or   %edi,%eax
    or   %ebp,%eax

Three contributions reach `eax` and it must equal `1`, so all three must carry no
bit above the low one. Measured they are `edi = 0x200`, `ebp = 0xb05c0000` and the
byte-derived term `0x55`, with `ebp` built at `0xb15b3` as
`lea 0x1600211(%rbp,%rbx,2),%ebp`.

Forcing the branch and stopping at the shared epilogue shows what the flag became:

    rax = 0x1     <- exactly the value the compare was asking for
    rdi = 0xffff5016

so with the branch taken the flag is already correct and the failure has moved
into a different variable. None of the 37 `mov $0xffff5016,%edi` sites fires on
this path, checked one site per run, so `-45034` is not published by that idiom
here at all; it reaches `edi` some other way, and identifying that is now the
open question rather than the branch.

The stack slot the continuation tests is a live context pointer, not zero:

    [rsp+0x80] = 0x00007ffff7bde000

which is exactly the `ctx` the run was given (`poke ctx[0x0] ... abs
0x7ffff7bde000`), so `cmpq $0x0,0x80(%rsp)` takes its non-null arm.

**What the 0x652 branch publishes, and what it reads.** Forcing the branch and
single-stepping a hundred instructions from the 0x652 target gives the whole
continuation:

    mov  edi,0xffff5036          <- publishes -45002, unconditionally
    xor  r11d,r11d
    jmp  rdx
    ...
    lea  eax,[r8+0x8]
    mov  rcx,QWORD PTR [rsp+0x80]
    cmp  eax,DWORD PTR [rcx+0x8] <- reads ctx[+8]

So the branch past `-45020` does not publish `-45034`, which is what the call
actually returned. It publishes `-45002` at RVA `0x89065d`, with no guard on the
way, and then keeps folding and reaches the context. The `-45034` observed at the
epilogue is written later than these hundred instructions, and none of the 37
`mov $0xffff5016,%edi` sites fires, so it does not arrive that way either. Both
`-45002` and `-45034` are set on this path, in that order, and the second overwrites
the first before the epilogue copies `edi` into the return register.

That also retires the reading that forcing the branch "advances the state machine
one stage". It does not: it removes the `-45020` publish and reveals the next
publish, which is `-45002`, and the reason the final value is `-45034` is still
unaccounted for.

**Where `-45034` comes from, and a harness bug that hid it.** Stepping the forced
branch and logging every change of `edi` gives two writes and no more:

    step 28  0x7c89065d  mov $0xffff5036,%edi   -> edi = -45002
    step 47  0x7c8906a8  mov $0xffff5016,%edi   -> edi = -45034

and the walk then ends, `edi` still `0xffff5016`, which is what the epilogue copies
into the return register. So `-45034` is published at RVA `0x8906a8`, nineteen
instructions after `-45002` is published at `0x89065d`, both on the forced path
and both unguarded.

An earlier sweep of all 37 `mov $0xffff5016,%edi` sites reported that none of them
fires, and that was wrong: the sweep's own gdb script ended its hit report with
`printf "HIT: -45034 site 0x%s"` with no argument for `%s`, so gdb raised
`Wrong number of arguments for specified format-string` at the moment of the hit
and the run was scored as a non-fire. Re-run with the format fixed, **two** sites
fire on this path: `0x8906a8` and `0x8b0cac`. The negative result was an artefact
of the instrument, and the positive result it hid is the answer to the question
it was meant to settle.

**The `-45034` continuation reads the filesystem, and the first thing it wants is
the provisioning blob.** Between the two publishes the guest computes a table index
and asks for the caller's buffer size against its own expectation:

    lea    0x8(%r8),%eax
    mov    0x80(%rsp),%rcx
    cmp    0x8(%rcx),%eax      ; ctx[+8] against r8+8
    setbe  %dl
    seta   %bl                 ; bl decides the index offset
    ...
    add    %r9d,%ebx           ; index = r9d + bl

With `ctx[+8] = 0x10` and `r8 = 8` the comparison lands exactly on equality, `bl`
is `0`, and the walk publishes `-45034` at `0x8906a8`. That is a caller-controlled
field: `ctx[+8]` is the output size the frame declares, and §5.8d had already shown
this whole shape to be immune to argument sweeps, which is consistent with this
being the same check.

Raising `ctx[+8]` to `0x40` and `0x100` does not return a success code. It moves
the walk into code that touches the filesystem, and it stops there because
`GetFullPathNameW` had no implementation:

    [perun] TRAP: KERNEL32.DLL!GetFullPathNameW(...) — no implementation
                (unresolved import; shim missing)

That import was absent from the whole tree, so this is a genuine gap rather than a
build artefact. With a shim added that resolves through the host, the guest asks
for two files:

    GetFullPathNameW("...\adi.pb", 260)
    GetFullPathNameW("...\adi-843A713B.pb", 260)

which is the first time this project has seen the Windows lane name a file at all,
and it names the very blob §5.8b investigated. The prefix is garbage bytes rather
than a directory, so it is not a path this runtime produced; the suffix is right.
`adi.pb` exists on disk at 606 bytes, so the next question is which global holds the
prefix and why it is not the provisioning path.

**The path prefix is uninitialised memory, and the lane never initialises it.**
Running the identical command three times gives three different prefixes before
the `adi.pb` suffix, which rules out any fixed global: a constant would repeat.

    run1 prefix-hash=f5475a5a
    run2 prefix-hash=869a34dc
    run3 prefix-hash=a60564a7

Poking candidate `.data` globals does not fix it either, and the reason is worth
recording because it cost a measurement. `--poke-ptr=RVA=VAL` is two indirections:
the guest global at `base + rva` holds a pointer, and `VAL` is written *through*
that pointer. Pointing it at a global whose slot is still zero crashed perun
itself, in its own address space, which is what produced a run of six zeros and
briefly looked like "the global is not involved". `--poke=RVA=TOKEN` is the direct
form that stores a pointer into the global, and with it the prefix changes but
stays garbage.

The cause is visible in the harness rather than the guest. §5.8a records the
Android sequence as `SetProvisioningPath` -> `SetAndroidID` -> `GetLoginCode` ->
`ProvisioningStart` -> `ProvisioningEnd`. On this lane the runtime invokes
`vdfut768ig` and nothing else: `SetProvisioningPath` appears in the tree exactly
once, in a comment. So the guest is asked for a provisioning blob from a prefix
that no caller ever set, and it reads whatever was on the stack.

That reframes the `-45034` site. It is not a check on the provisioning data. It is
the guest assembling a path for a file whose location it was never told, which is
why no argument sweep could have moved it and why the suffix was right while the
prefix was noise.

The next step is therefore not another memory sweep but a call sequence: find the
Windows-side equivalent of the Android setter and run it before `vdfut768ig`. The
obstacles are already known, and they are the reason §5.8e could not read the blob:
the whole `-45020` to `-45002` ladder is the call-signature mismatch that would
have to be solved first.

**`cvu8io98wun` is the initialiser, and it takes the provisioning path in `rcx`.**
The image exports exactly two entry points, `cvu8io98wun` at `0xe4b00` and
`vdfut768ig` at `0x5afc0`, and the first is the one §5.8a had called the
initialiser without ever calling it. Called with a UTF-16 path buffer in `rcx` it
returns `0`; called with zeros, or with the path in `rdx`, it returns `-45002`.
So its shape is `(path_in_rcx, ?, ?, ?)` and `0` means success.

`PERUN_INIT=<export>` with `PERUN_INIT_ARG0`/`PERUN_INIT_ARG1` now runs such an
export once before the call under test, which is what the Android harness does
through `SetProvisioningPath` and which this lane had no way to express:
`perun call` takes one export and `PERUN_SEQ` repeats that same export.

The initialiser changes the walk, and the change is in the right direction: with
it, the guest no longer calls `GetFullPathNameW` at all. The garbage path is gone
because nothing tries to assemble one. The return is still `-45034`, so the
initialiser is necessary and not sufficient: whatever the path was feeding is now
present, and the next gate is downstream of it.

**Where the walk actually ends once the session is initialised.** An earlier
reading of this said the walk leaves the image, and that was wrong. The jump after
the `-45002` publish is inside it:

    7c85b0a9  mov $0xffff5036,%edi
    7c85b0ae  jmp *%rbx              -> 0x7c85b11f, stable across four runs, rbp = 0xa3

`0x7c85b11f` is inside `0x7c800000..0x7c9a5000` and is the body that follows the
epilogue, so `-45002` is armed and execution continues in the same module. The
addresses that looked like an escape, `0x556cca27` and `0xf7e3xxxx`, are perun's
own PIE image and the host libc: the tracker was still single-stepping after the
guest call had already returned, at roughly step 141. The error was bounding the
walk by instruction count instead of by the return, which is the same mistake as
reading a call's stack after it has exited.

What survives of the earlier reading is one measured fact: with the initialiser the
walk stops publishing `-45034`, and `-45002` at `0x85b0a9` becomes the last value
the guest arms. The index that selects this route is `rbp = 0xa3`, and it is stable,
so it is systematic rather than derived from unseeded state.

**`0x4069d332` is the stored initial value, not a computed one.** The `.data` word at
RVA `0x19d050` reads `0x4069d332` at the moment `vdfut768ig` is entered, and it reads
the same with and without the initialiser:

    rva 0x19d050 = 0x000000004069d332

The constant the fork compares against is its successor, `0x4069d333`, and by the
identity of §5.8k the compare passes iff `eax == 1`, that is iff this word ends up
one higher than it starts. The dispatcher's fold produced `0xf0c5d587` from that
starting value, which is the observed `r9`, so the stored word is the *base* the
fold is computed against, not a result.

That also fixes a boundary condition this series kept misstating. The fork at
`0x89059a` is reached only when the caller declares `ctx[+8] = 0x40` or larger:

    ctx[+8] = 0x10 -> no fork at all, the walk ends earlier
    ctx[+8] = 0x40 -> fork reached, r9d = 0xf0c5d587, and the forced override works

with `ctx[+8] = 0x10` the call returns `-45034` without ever reaching the decision
this project has been analysing, and a forced `r9` there does nothing at all. Every
forced-branch result in §5.8k and §5.8j therefore rests on the larger declared output
buffer, which is also the configuration in which the guest goes looking for a file.

**The init opcode reaches the `-45020` barrier, and the second argument decides.**
Driving the dispatcher with the init opcode `0xb0eda7af` and a non-null `arg1`
produces `-45020` itself, not one of the shallower codes, and it is stable 5/5:

    init vdfut768ig(0xb0eda7af, 0)      -> 0xffff5036  (-45002)
    init vdfut768ig(0xb0eda7af, ctx)   -> 0xffff5024  (-45020)
    init vdfut768ig(0xb0eda7af, scratch) -> 0xffff5016  (-45034)

`scratch` is a valid guest buffer and it does not do it, so this is not "any
pointer". A second argument that looks like a context is what carries the call to
the barrier, and the barrier then answers `-45020` where the provisioning call
alone answers `-45034`. Overriding `ctx[+0x8]`, `+0x10`, `+0x18`, `+0x20` and
`+0x28` in turn does not change the `-45020`, so the discriminating content is
already in the frame as `perun call` builds it, not in the slots this project has
been sweeping.

The frontier has therefore moved without the barrier itself moving: the barrier
is reachable, and it is now the init command with a context-shaped second argument
that reaches it. This is the first configuration in the project where the `-45020`
path is entered by an input other than the provisioning call, and it is the one to
work from next.

**The envelope is the caller's second argument, and the initialiser corrupts the
header.** Three facts, each checked directly.

The envelope. `ctx[+0x0]` is the data pointer and `ctx[+0x8]` the size, and the
size is what discriminates. With `ctx[+8] = 0x40` the init opcode reaches `-45020`;
with `scratch` as the second argument the guest reads `scratch[+8]`, which is `0`,
fails the bound, and returns `-45034`. `scratch` is a real guest buffer, so this is
not "a pointer" but a buffer whose declared size passes the check. The second
argument must be the context.

The corruption. `cvu8io98wun` writes four bytes at `[rcx+0]`, and the first call
argument is that same address when the initialiser is pointed at `scratch`:

    no initialiser                 scratch+0 = 0x0000000002000000
    initialiser, rcx = scratch     scratch+0 = 0x0000002000000001
    initialiser, rcx = own buffer  scratch+0 = 0x0000000002000000

The middle line is the corruption: `00 00 00 02` becomes `01 00 00 00 02 00 00 00`,
which is the `0x2000000001` pattern. The header the guest reads at entry is gone,
and the walk ends at step 56 without reaching the branch this project has been
analysing. Pointing the initialiser at a buffer of its own leaves the header intact,
so the invocation must never reuse `scratch` for it.

The shim is not at fault for the path. `SHGetFolderPathW` writes through
`write_wide`, which copies UTF-16 and then stores a terminating zero, maps `0x8023`
to `Common`, and returns `S_OK`, and the run confirms it is called and returns
`/opt/data/home/.perun/appdata/Common`. `PathAppendW` is never called, so the
`PathAppendW`-then-append story does not hold for this path. And `GetFullPathNameW`
appears only on the forced branch of §5.8k, never in a natural run: without forcing
`r9`, the guest never reaches the code that builds a path at all, so the garbage
prefix was never the natural state of this lane. It belongs to the forced-branch
configuration and does not explain the returned `-45034`.

**A Windows-shaped folder path changes nothing, and the byte that would satisfy
the compare is `0x01`, not `0x2b`.** Returning `C:\Users\perun\AppData\...` from
`SHGetFolderPathW` leaves the string the guest hands to `GetFullPathNameW` byte for
byte what it was, and it still contains no `C:`:

    SHGetFolderPathW(csidl=0x8023) -> "C:\Users\perun\AppData\Local\VirtualStore\Common"
    GetFullPathNameW("<same garbage>\adi.pb", 260)

So on this branch the guest does not read the folder buffer at all, and a
Windows-shaped path is a shape the host does not have and the guest cannot act on.
The POSIX-looking path is therefore not the cause of the garbage prefix; the prefix
is assembled from something else that no shim in this project has written. The
drive-letter variant was reverted rather than left in place, since it changed
nothing observable and would have made the shim report a layout that does not exist.

The `eax == 1` derivation also has to be done against the real instructions. `rcx`
is not a constant at that point, it was written one instruction earlier as
`byte ^ 0x773bf45f`, so it moves with the byte:

    byte 0x01 -> ecx = 0x773bf45e -> lea = 0x01
    byte 0x2b -> ecx = 0x773bf474 -> lea = 0x6b

Solving the sequence over all 256 byte values gives exactly one that reaches the
compare: `0x01`. The `or edi` and `or ebp` remain fatal regardless, because `edi`
carries the declared output size and `ebp` carries a derived address, and an `or`
cannot clear a bit: with `edi = 0x200` the result is at best `0x201`. So the flag is
not reachable by choosing a packet byte; it needs the two mask registers to be zero,
which means the state they are built from has to be different, not the input.

**`edi = 0x200` is the low half of a 33-bit sum, not a declared size.** The mask that
makes the flag unreachable is arithmetic, not a policy field. The chain is visible
whole in the ring, immediately before the third dispatcher hit:

    [222761] rip=0x7c8b15b3  edi 0x2 -> 0xff5731
    [222763] rip=0x7c8b15bd  edi 0xff5731 -> 0xff573100     (shl $0x8)
    [222764] rip=0x7c8b15c3  edi 0xff573100 -> 0x200         (add $0xa8d100)

and the last step is exact:

    0xff573100 + 0xa8d100 = 0x100000200     (33 bits)
    low 32 bits           = 0x00000200     <- the value the guest carries

So `edi` lands on 512 by coincidence. It is not the caller's declared output size
and not an error mask; it is whatever the low 32 bits of an overflowing sum happen
to be, and the constant `0xa8d100` is chosen so that the overflow lands on `0x200`.
That is why `edi` has not moved across the whole fold and why §5.8e could not have
moved it by sweeping caller inputs: no caller input reaches this sum.

`ebp` is the other half and is not yet accounted for. The ring records it
changing 17 143 times, and the value in the fold, `0xb05c0000`, appears at step
222753 before being overwritten at 222754 and set again at 222762, so it is
produced inside the same block. Its two `lea` inputs could not be read reliably
from the ring because the operand columns were not confirmed against the
instruction encoding, and a plausible-looking substitution is exactly the kind of
wrong answer this series has produced before. It stays open rather than guessed.

**The two masks are two different buffer bytes, and `edi` is the version byte.**
The packing hypothesis holds: the three contributors do occupy disjoint bit
fields, `lea` in bytes 0, `edi` in byte 1, `ebp` in bytes 2-3, and they are combined
with `or` so the compare's `eax == 1` demands all three at once. The byte sources
are now identified:

    7c8b159b  lea    -0x16ca8af1(%rax),%edi
    7c8b15a1  movzbl (%rcx,%rdi,1),%edi      <- edi comes from a buffer byte
    ...
    7c8b15c8  movzbl (%rcx,%rax,1),%eax      <- eax comes from a different byte

`edi = 0x2` is the packet's version byte, the one written by `--poke=scratch+0x3=0x2`,
and the chain from it is exact at every step:

    byte 0x02                       (scratch[3])
    and  $0x2f            -> 0x02
    lea  (0x02^0xff572f)+4 -> 0xff5731        ring: 0xff5731
    shl  $0x8             -> 0xff573100       ring: 0xff573100
    add  $0xa8d100        -> 0x00000200       ring: 0x200

Solving that fold over all 256 byte values, the single byte that makes `edi` zero is
`0x00`. So the flag needs two different bytes of the same packet to hold `0x01` and
`0x00` at two different indices, plus an `ebp` of zero. That is a concrete
requirement rather than "the input is wrong", and it says the packet must be shaped,
not merely non-null.

One thing this does not resolve, and it cuts against the rest: the fold at
`0x8b15de` lives in the dispatcher, and the dispatcher has never been observed
executing on the clean path, while the fork at `0x89059a` there still sees
`r9d = 0xf0c5d587`, the value the dispatcher fold produces. The same number therefore
arises by two different routes, and which of them runs in production is still not
established. Everything in this subsection describes the value, not the route.

**Two negative results close the two hypotheses this series had left open.**
`PERUN_FORCE_AT=<rva>:<reg>=<value>,...` now forces named registers in the live
guest context when the walk reaches that address, which is what a debugger could
not do here: the walk and gdb both consume SIGTRAP and cannot run together. It is
verified against a control, forcing at the export entry and seeing the handler fire,
and it accepts both the 32- and 64-bit register spellings because the masks are
named `edi` and `ebp`.

The first result is negative. The two buffer reads that feed `eax` and `edi` do use
different registers as offsets, so they are indeed two different bytes:

    7c8b15a1  movzbl (%rcx,%rdi,1),%edi
    7c8b15c8  movzbl (%rcx,%rax,1),%eax

but forcing `edi = 0` and `ebp = 0` at the `or` changes nothing. The address is
reached three times per run and the return stays `-45020` for every byte tried,
including `0x01`:

    byte 0x02, edi=ebp=0 forced   -> -45020
    byte 0x01, edi=ebp=0 forced   -> -45020

So the masks are not what decides this path. Combined with the fold living in the
dispatcher, which has never been seen executing on the clean path, the honest
reading is that this entire line of work describes the walk-armed configuration and
its value, not the frontier. The frontier is whatever returns `-45034` in a natural
call, and it does not go through the dispatcher, the fold, or these masks.

The second is also negative. Pointing `ctx[+0x18]` at a real UTF-16LE buffer holding
`adi-data` does not change the string the guest passes to `GetFullPathNameW`:

    poke ctx[0x18] = 0x7ffff7fb5000     (a UTF-16LE "adi-data")
    GetFullPathNameW(";IUe0\ufffd...\adi.pb", 260)

and the prefix still differs from run to run, so it is still whatever was left on
the stack. `ctx[+0x18]` is not where the prefix comes from.

Both of these were the last two standing explanations for the garbage path, and both
are now excluded by measurement rather than by argument.

**Correction: those two `-45034` sites do not survive, and the frontier is
`0x8905c2`.** The claim that the natural `-45034` is published at `0x66c2d` and
`0x7016b` was half right: both sites do execute, in that order, 3/3. What was
missed is what the call then returns. The natural full-frame call returns
`0xffff5024`, `-45020`, at every declared size from `0x10` upward, so the `-45034`
they publish is overwritten before the caller sees it.

Sweeping the `-45020` publishers the same way settles it. Of the fourteen
`mov $0xffff5024,%edi` sites, in the natural path exactly one fires:

    0x7c8905c2   (RVA 0x8905c2)

and the publish order is fixed 3/3:

    1  -45034 @ 0x66c2d
    2  -45034 @ 0x7016b
    3  -45020 @ 0x8905c2   <- survives to the return

`0x8905c2` is the site this project measured in its first hardware-breakpoint
round, before any walk was armed and before any register was forced. That
measurement was right and the several rounds that followed drifted away from it
into the walk-armed configuration, where the fold, the masks and the flag base all
belong but describe a path production does not take.

Two errors of my own in reaching this, both from not validating the instrument:
`rbp` was used as the table index when `rax` already holds the loaded entry, and
`rax` was then used as the index, which sent both jump targets outside the image
before the arithmetic was corrected. The value at the breakpoint is the entry, not
an index into the table, and the two targets then land inside the module
(`0x66c35` and `0x70178`).

So the frontier is a single site, it is reached without the dispatcher and without
forcing anything, and the next question is narrow: what selects `0x8905c2` over the
other thirteen, given that all fourteen are byte-identical in form.

**The guest allocates its own path buffer and passes it to `GetFullPathNameW`
without writing anything into it.** The caller is at guest RVA `0x138f80`, reached
through frame 1 rather than through `[rsp]`, because the shim's prologue has already
moved the stack pointer by the time the breakpoint fires:

    7c938f62:  call   0x7c933834          ; allocate, result in rax
    7c938f67:  movl   $0x22,(%rax)        ; write one DWORD tag, 34
    7c938f6f:  xor    %r9d,%r9d          ; hFile = 0
    7c938f72:  mov    %rdi,%r8           ; lpFilePart
    7c938f75:  mov    %ebx,%edx          ; nBufferLength
    7c938f77:  mov    %rax,%rcx          ; lpFileName = the fresh block
    7c938f7a:  call   *0x7c942278        ; GetFullPathNameW, IAT
    7c938f80:  <- return address, what frame 2 reports

So the garbage prefix is not uninitialised stack that a shim failed to write. The
guest allocates the block itself, stores a single DWORD in it, and hands it over as
a file name. The repeated records a fixed stride apart seen at `0x555557e4adc0` are
those allocations, each tagged `0x22`, and the walk fills them one after another.
Nothing in this project can make that buffer contain a path, because nothing in this
project is ever asked to.

`SHGetFolderPathW` is not the source. The guest asks for exactly one CSIDL, `0x8023`,
and the shim answers it correctly:

    SHGetFolderPathW(csidl=0x8023 create=true out_path=0x7fffffffc670)
      -> "/opt/data/home/.perun/appdata/Common"

so the four-candidate-directory reading is excluded by measurement: `0x1a`, `0x1c`
and the module directory are never requested, and a Windows-shaped path changed
nothing earlier for the same reason. The shim now logs every CSIDL with its buffer
pointer so a later read-back is visible rather than assumed.

What remains is not a formatting problem. The guest reaches the file-search stage
with an allocation it never populates, on the forced branch only: in a natural call
it publishes `-45020` at `0x8905c2` and returns without going near any of this.

**Correction, and the flag moves the barrier one stage.** The claim that the
dispatcher, the fold and the compare belong only to the walk-armed configuration was
wrong; they all run in a natural call. Measured directly, each on its own
breakpoint:

    0x7c8b15c8  dispatcher executes, three times, r9 = 1 on entry
    0x7c89059a  compare reached, r9d = 0xf0c5d587, rdx = 0x651
    0x7c8905c2  publisher reached, rax = 0xfffcab1b, rsi = 0x7c85b0b1

The earlier "zero dispatcher hits" came from a two-breakpoint script that armed
badly and scored as zero, the same class of instrument error this series has kept
making. The dispatcher reaching three times in a natural call is exactly what the
walk chronology recorded, so the walk and the natural path were never separate here.

Forcing the flag at the `or` and reading the outcome settles the barrier itself.
With `eax = 1`, `edi = 0`, `ebp = 0` set on the live context:

    compare      r9d = 0x4069d333   passes
    jmp target   0x7c8905ca          index rdx + 1 = 0x652
    return       0xffff5016         (-45034)

against the untouched control, three runs and two runs respectively:

    flag forced    -> 0xffff5016  (-45034)   3/3
    control        -> 0xffff5024  (-45020)   2/2

So the flag is the barrier and passing it advances one stage, to `-45034`. With the
masks zeroed and `eax` left alone the fold becomes visible:

    0x3b, 0x2, 0x55 across the three hits
    r9d = 0x4069d387 = 0x55 + 0x4069d332

which is the identity of §5.8k holding on the natural path. The remaining gap is
that the third `lea` term has to be `0x01` rather than `0x55`, which is the packet
byte question, and the masks are produced by arithmetic inside the body rather than
by any caller input.

`mov $0xffff5024,%edi` at `0x8905c2` executes on both routes, because it sits
between the table load and the `jmp` and is not guarded by the compare; what the
compare decides is where control goes afterwards, not whether `-45020` is armed.

**The path builder is MSVC UCRT code inside the library, not guest logic.** The two
addresses are not obfuscated at all, and Ghidra names both immediately:

    0x7c933834  __doserrno
    0x7c938fa8  _wfullpath

`common_fullpath_user_buffer` is the UCRT helper behind `GetFullPathNameW`, and the
caller is `_wfullpath`:

    wchar_t *_wfullpath(wchar_t *_FullPath, wchar_t *_Path, size_t _SizeInWords)
    {
      if ((_Path == 0) || (*_Path == L'\0'))  return _wgetcwd(_FullPath, ...);
      if (_FullPath == 0) { n = GetFullPathNameW(_Path, 0, 0, 0); p = _calloc_base(...); ... }
      return common_fullpath_user_buffer(_FullPath, _Path, _SizeInWords);
    }

    wchar_t *common_fullpath_user_buffer(wchar_t *buf, wchar_t *name, uint64 size)
    {
      if (size == 0) { *__doserrno() = 0x16; _invalid_parameter_noinfo(); }   // EINVAL
      else if (size < 0x100000000 && (n = GetFullPathNameW(name, size, buf, 0)) && n < size)
        return n ? buf : (*__acrt_errno_map_os_error(GetLastError()), 0);
      else { *__doserrno() = 0x22; }                                          // ERANGE
      return 0;
    }

This corrects the reading that the guest "allocates a buffer, writes one DWORD tag
and hands it over uninitialised". `mov [rax],0x22` is `*__doserrno() = ERANGE` and
`mov [rax],0x16` is `EINVAL`; the call at `0x138f62` is `__doserrno()`, not an
allocator. The repeated records seen a fixed stride apart in memory were errno
writes, not path candidates.

What the register state actually shows at the shim, against the UCRT signature:

    rcx = _Path      = 0x555557e4adc0   the garbage string
    rdx = _SizeInWords = 0x104 (260)
    r8  = _FullPath  = 0x7fffffff9350   a host stack buffer

So the output buffer is a perfectly ordinary host stack slot, and **the input string
is guest memory that the guest itself filled**. Nothing in this runtime hands that
string over, and nothing here can repair it: `SHGetFolderPathW` is asked for
`CSIDL 0x8023` and answers correctly, and the guest does not use that answer for
this path.

The remaining question is therefore precise and sits above the UCRT: which guest
routine builds `_Path`. The callers of `_wfullpath` are the place to read next, and
they are below the CFF that ends at `0xb5c98`, so they decompile to ordinary C++.

**The whole chain below the guest is three UCRT functions, and it dead-ends
there.** Counting references and filtering by whether the referring address is in
an executable section, because not every xref is code:

    GetFullPathNameW        <- common_fullpath_user_buffer   2 sites, all executable
    common_fullpath_user_buffer <- _wfullpath                2 sites, all executable
    _wfullpath              <- is_usable_drive_or_unc_root   2 sites, all executable
    is_usable_drive_or_unc_root <- (none in the image)

The filter matters: one reference to `common_fullpath_user_buffer` looked like a
call site at `0x1a0990` and looked like the answer, but `.pdata` starts at
`0x1a0000` while `.text` ends at `0x141b70`, so that address is an unwind record
and not code at all. Following it led nowhere.

`is_usable_drive_or_unc_root` has no direct caller anywhere in the image, so the
guest reaches it indirectly, through a computed jump out of the obfuscated body:

    bool is_usable_drive_or_unc_root(wchar_t *path) {
      if (wcspbrk(path, L"./\\") == 0) return false;
      saved = *__doserrno(); *__doserrno() = 0;
      p = _wfullpath(local_238, path, 0x104);
      if (!p && *__doserrno() == 0x22) p = _wfullpath(0, path, 0);
      else *__doserrno() = saved;
      if (!p) return false;
      len = wcslen(p);
      return len == 3 || is_root_unc_name(p) ? GetDriveTypeW(path) > 1 : false;
    }

The garbage is therefore produced before any of this runs: `path` arrives as the
argument, is handed unchanged to `_wfullpath`, and reaches the kernel call
untouched. Nothing on this side of the boundary can fix or even see it, and the
caller that fills it lives behind the CFF. That closes the UCRT question and
hands the next step back to the obfuscated region, where the flag already gave
one stage of progress.

**What the flag actually decides, and a second instrument failure worth recording.**
Arming the three known publishers at once gives the same sequence in both modes:

    PUBLISH -45034 @ 0x66c2d
    PUBLISH -45034 @ 0x7016b
    PUBLISH -45020 @ 0x8905c2

but the control returns `-45020` and the forced-flag run returns `-45034`. So the
publishes are not what differs; control flow after `0x8905c2` is. That is exactly
what the compare decides: index `rdx` gives `rsi = 0x7c85b0b1`, the epilogue, and
the armed `-45020` reaches the caller; index `rdx + 1` gives `rsi = 0x7c8905ca`,
the continuation, and whatever happens downstream publishes `-45034`.

The second failure is mine and it is a repeat. A tracker that single-steps `edi`
from the export was used to locate the final `-45034`. It reported addresses inside
perun's own PIE from step 196, which means the guest had already returned and the
counter was walking host code. The same defect was caught earlier in this series,
the conclusion was retracted, and the instrument was then reused unchanged. The
recorded publish order and the return values come from hardware breakpoints, which
do not have this failure mode; nothing from the stepper is recorded here.

So the state is narrow and firm: the barrier is the compare at `0x89059a`, passing
it costs one stage and changes `-45020` to `-45034`, and both numbers are published
before the decision point, which is why sweeping publishers was never going to
resolve it. What remains is the `-45034` gate reached through `0x8905ca`, and it
should be attacked with breakpoints rather than with step counters.

**The `-45034` behind the continuation is published at `0x8906a8`.** Sweeping the
37 `-45034` publishers with the flag forced changes which ones fire, so the site
is a function of the route rather than a fixed answer:

    control, nothing forced    0x66c2d, 0x7016b
    flag forced                0x8906a8, 0x8b0cac

Arming the jump and the publisher together gives the whole chain in one run:

    jmp *rsi   rsi = 0x7c8905ca   index = rdx + 1 = 0x652
    PUBLISH -45034 @ 0x8906a8

So after passing the compare, control lands at `0x8905ca`, walks a short distance
and publishes `-45034` at `0x8906a8`, which sits in the same region as the
compare. That site looks like the rest of the family:

    movslq (%rbx,%rbp,4),%rbp
    lea    -0x3d(%rip),%rdx
    add    %rax,%rdx
    mov    $0xffff5016,%edi
    mov    %ebp,%r9d
    jmp    *%rdx

and it is the first gate past the barrier: the flag reaches it, and it is now the
thing to take apart. Nothing about `-45034` is a formatting or shim problem: both
numbers are armed by the library, both before the decision, and the difference is
one jump target.

**One folded value drives both gates.** The continuation computes the index for the
`-45034` block from the same `r9d` that the barrier's compare uses, so there is
not a second independent quantity to satisfy:

    0x890678  cmp   r8+8, [ctx+8]        ; r8 = 8, ctx[+8] = 0x10, so 0x10 <= 0x10
    0x89067e  seta  bl                   ; bl = 0, not strictly greater
    0x89068d  add   r9d,ebx
    0x890690  movslq ebx,rax             ; index = 0x648
    0x890693  lea   table
    0x89069a  movslq (table)[rax*4],rax
    0x8906a8  mov   $0xffff5016,%edi    ; -45034

`ebx = 0x648` comes from `r9d`, and `r9d` is the folded flag value
`eax + 0x4069d332`. So the value that satisfies the barrier's compare is the same
value that picks this next gate, and passing the first one does not by itself pick
the right branch here: it changed the index from whatever the unfed run used to
`0x648`, and `0x648` lands on `-45034`.

That is a tighter statement than "two gates in sequence". It is one computed
quantity consumed twice, and the second consumption wants a different range of the
same value. The size comparison contributes only the `bl` term, which is zero here
because `r8 + 8` equals `ctx[+8]` exactly; making it non-zero is the obvious next
lever, and `ctx[+8]` is caller-supplied.

**The size lever moves the index but not the outcome.** Sweeping the caller's
declared size with the flag forced, `bl` does respond and the index does move, but
both neighbouring entries land on the same publisher:

    ctx[+8]=0x08   r8+8=0x10 > 0x08    bl=1   index 0x649   -45034
    ctx[+8]=0x10   equal              bl=0   index 0x648   -45034
    ctx[+8]=0x20   less               bl=0   index 0x648   -45034
    ctx[+8]=0x40   less               bl=0   index 0x648   -45034

So the size comparison is not what decides this gate; it only shifts the table
index by one, and entries `0x648` and `0x649` both resolve to `0x8906a8`. Declaring
a larger output buffer, which was the obvious lever once `bl` was found to be zero
by equality, changes nothing here. That rules the caller's declared size out as the
control for `-45034`, which is worth having recorded because it was the last
caller-reachable quantity in this corner.

**There is exactly one folded value that clears the barrier, so there is nothing to
sweep.** Forcing `eax = N` at the `or` sweeps the folded result, and only `N = 1`
reaches the continuation at all:

    N=1     r9d = 0x4069d333   index 0x648   -45034 @0x8906a8
    N=2,3,4,8,16,32,64,128,256   the compare fails, the epilogue is taken

That is the exactness of the barrier seen from the other side: it is a single
value, not a range. And it bounds what is reachable past it. After the continue,
the index for the next gate is built from `r9d` plus `bl`, and `bl` is a single
bit from `seta`. So exactly two indices are reachable, `0x648` and `0x649`, and both
resolve to `0x8906a8`.

With the flag cleared, `-45034` is therefore unavoidable along this route: no
folded value other than 1 reaches it, and among the two indices it does reach, both
land on the same publisher. Moving past it needs something the caller controls that
has not been tried, not a different value of the quantity already found.

**The caller's surface is exhausted on this route.** With the flag forced, every
remaining field the caller sets is inert:

    ctx[+0x8]  0x08 / 0x10 / 0x20 / 0x40   index 0x648 / 0x649 / 0x648 / 0x648   -45034
    ctx[+0x10] 0x40                          index 0x648                            -45034
    ctx[+0x18] 0x40                          index 0x648                            -45034
    ctx[+0x20] 0x40                          index 0x648                            -45034
    ctx[+0x28] 0x40                          index 0x648                            -45034
    ctx[+0x30] 0x40                          index 0x648                            -45034

Taken with §5.8e's packet sweep and the folded-value sweep, that is the whole of
what a caller can influence on this path, and none of it moves `-45034`. The declared
size shifts the index by one and both neighbours land on the same publisher; the
other fields do nothing at all; the folded value admits a single passing point.

So the honest end state is a closed door rather than an open question: with the flag
cleared, this route cannot get past `-45034`, and the next attempt has to change
something structural rather than tune an input. The candidates this leaves are a
different call shape entirely, a caller that performs the session Android performs
(§5.8d's `cvu8io98wun` plus whatever else it needs), or work on the real barrier
rather than on the branch behind it.

**A live SPIM changes the computed cache name, which is the first sign that the
packet reaches the identifier computation.** The packet was built the way the
Android harness frames a provisioning call:

    [+0x00..+0x03] 00 00 00 02
    [+0x04..+0x0B] ffffffffffffffff   dsid = -1
    [+0x0C..+0x0F] 5b 01 00 00        347, little-endian
    [+0x10..]       347 bytes from /opt/data/itunes-recon/spim.raw

    ctx[+0x00] = packet   ctx[+0x08] = 0x200   ctx[+0x0c] = 0x200

With an all-zero packet the library names the cache `adi-843A713B.pb`. With the
live SPIM it names **`adi-00000001.pb`**. The hash in the filename is not a machine
identifier after all; it is derived from the packet, and the zero packet happened to
produce `843A713B`. That retires the reading in §5.8c that `843A713B` was a hardware
signature.

The return value does not move. Live SPIM without forcing still returns `-45020`,
the same as a zero packet. With the flag forced on top of the live SPIM the walk
gets further than it ever has: it reaches the file stage, calls
`GetFullPathNameW` for both `adi.pb` and `adi-00000001.pb`, and then faults at
`0xb49e5`, which is `or $0xc7480000,%eax` in the same jump-table idiom as
everything else around it. No unimplemented import is involved; the shim log shows
only `SHGetFolderPathW` and `GetFullPathNameW`.

Neither run writes a cache file. The directory
`~/.perun/appdata/Common/Apple Computer/iTunes/adi` is created by
`SHGetFolderPathW` with `CSIDL_FLAG_CREATE`, and it stays empty, so the library never
gets as far as opening or creating the blob.

Two things are now measurable that were not before: the packet content moves the
identifier, and the library reaches the file stage rather than stopping at the
barrier. What is still missing is a populated base directory, and the earlier
measurements say the guest never uses the answer `SHGetFolderPathW` gives it.

**There is no writer: the buffer is already garbage before the guest runs.** The
buffer address is deterministic for a fixed command line, `0x7ffff7e223a7`, three
runs out of three, and reaching `GetFullPathNameW` is five out of five. But a
hardware watchpoint on that address never fires, at the unaligned address or at the
aligned word beside it, and the reason is visible once the buffer is read at the
moment the export is entered:

    === AT EXPORT ENTRY, before the guest runs ===
      content at 0x7ffff7e223a7:  0xc35b 0x1f0f 0x0080 0x0000 0x8300 0x39e2

That is already the garbage. The library does not build the base directory during
this call at all; it reads a slot that nothing ever wrote. So the question "where
does the base directory come from" has the answer "from nowhere" on this path, and
the prefix is not a failed concatenation but the absence of one. The `\adi.pb`
suffix is present, so something appends the file name to whatever the buffer holds,
and the buffer is untouched stack.

This also explains why the cache directory exists but the file never appears:
`SHGetFolderPathW` with `CSIDL_FLAG_CREATE` makes the directory, and the guest never
obtains a usable path with which to put anything in it.

One caveat on the measurement, recorded because it cost runs: adding hardware
breakpoints to this configuration changes whether `GetFullPathNameW` is reached at
all. Five runs with one breakpoint reach it; runs with two sometimes do not. The
instrument perturbs the path here, which is the same class of failure already logged
in §13b and is the reason the single-breakpoint readings are the ones quoted.

**Where this leaves the barrier.** `r9` is not a caller-supplied value, so §5.8e's
sweep of caller-reachable inputs could not have moved it and correctly did not. It is
a fold over `edi`/`ebp`/a table lookup inside the dispatcher body, and the constant it
is tested against is `0x4069d333`. The thing that decides `-45020` has now been named
down to the instruction and shown to be internal, which moves the question from
"what input steers it" to "what fills `edi`, `ebp` and `rax` at `0xb15d7`".
### 5.8l End state, consolidated (2026-10-02)

This supersedes the running narrative of §5.8a–§5.8g. Where those sections
disagree with this one, this one is what was measured and this one wins.

**The barrier is a single compare and it is passed.**

    0x89059a   cmp   $0x4069d333,%r9d

The fold that feeds it collapses to a plain add. The `xor`/`and` pair at
`0x8b15e4`/`0x8b15ea` uses the same constant, and by
`(X^Y) + 2*(X&Y) == X + Y` the whole sequence reduces to

    r9d = eax + 0x527df37e - 0x1214204c = eax + 0x4069d332

so the compare passes **if and only if `eax == 1`**. Solved over all 256 buffer
bytes, exactly one reaches that: `0x01`.

Clearing it works and is reproducible. Setting `eax = 1`, `edi = 0`, `ebp = 0` in
the live context at the `or` on `0x8b15de` gives `r9d = 0x4069d333`, control goes to
`0x8905ca` instead of the epilogue, and the return moves from `-45020` to
`-45034`, three runs out of three against a two of two control.

**What the compare decides is the jump target, not the code.** `mov
$0xffff5024,%edi` at `0x8905c2` sits between the table load and the `jmp *%rsi`
and is not guarded by the branch; it runs on both routes. Index `rdx` sends `rsi`
to the epilogue `0x7c85b0b1` and the armed `-45020` reaches the caller. Index
`rdx + 1` sends it to `0x8905ca`, and downstream `-45034` is published at
`0x8906a8`. Both numbers are armed before the decision point, which is why
sweeping publishers never could have answered the question.

**Past the barrier the caller's surface is exhausted, but the flag itself is not.**
Every input a caller controls has been swept: the packet (512 runs over the two
bytes that decide whether the compare is reached at all), the folded value (one
passing point), the size compare (one bit, and both neighbours land on the same
publisher) and the remaining `ctx` fields (inert). None moves `-45034`.

That closed the input, not the gate. §5.8n goes at the barrier from the other
side and finds that the two frame bytes the fold reads are **image bytes under our
control**, reachable with `--patch`, and that driving them puts `eax` at exactly the
required `1` and `edi` at `0`. Only `ebp`, the machine hash, is left. So the next
step is no longer "try another input": it is to find what feeds `ebp`.

**The cache name is derived from the packet, not the machine.** With a zero packet
the library asks for `adi-843A713B.pb`. With the 347-byte SPIM from
`/opt/data/itunes-recon/spim.raw` in a properly framed packet it asks for
`adi-00000001.pb`. The `843A713B` of §5.8c is therefore a value the zero packet
happened to produce, not a hardware signature.

**Two lanes, and they do not meet.** The Android lane (`run-native.sh`, Apple Music
`libstoreservicescore.so`, native under a Bionic linker) provisions end to end, five
cold runs of five. Everything above is the Windows lane (`CoreADI64.dll` through
perun's PE32+ runtime). Neither conclusion transfers to the other.

### 5.8m Claims in §5.8a–§5.8k that later measurement overturned

Each was believed and acted on, and each is wrong. They are listed so that a later
reader does not re-derive them.

| claim | where | what measurement showed |
|---|---|---|
| the CFF dispatcher `0xb15c8` never executes | §5.8g | it executes **three times** per run; the zero came from arming two hardware breakpoints at once and scoring the un-armed one as a miss |
| the `-45020` publisher is `0x8ffbd` | §5.8b table | the site that runs is `0x905c2`; the table names one instance of a repeated idiom |
| `0x905c2` publishes `-45018` | §5.8b | it loads `0xffff5024`, which is `-45020` |
| `0x8ff0a` is the ADI code resolver and the only success site | §5.8b | it is the fifth of fourteen sites that load `-45020`; nothing about it is a success path |
| a cache or allocation is tagged with `0x22` and holds path candidates | §5.8k | the call is `__doserrno()`; `0x22` is `ERANGE` and `0x16` is `EINVAL` |
| the walk leaves the image at `0x8905c2` | §5.8h | the step counter was still running after the guest returned and walked perun's own code |
| `GetFullPathNameW` is broken because `SHGetFolderPathW` returns a POSIX path | §5.8k | a drive-letter path changed nothing; the guest never reads that buffer |
| `843A713B` is a Hardware Device Signature | §5.8c | it is a function of the packet |
| the garbage path is a POSIX-vs-Windows formatting problem | §5.8k | a drive-letter path changed nothing; the guest never reads that buffer |
| `0x133834` allocates the path buffer and stamps it | §5.8k | it is `__doserrno()`; `0x22` is `ERANGE` |
| the packet byte feeds the flag arithmetic | §5.8n | every register at both fold reads is identical across packets; the packet selects a route |
| patching other bytes in the fold window kills the run | §5.8n | that was a stale gdb script, not a dead run; `0x164506` controls the second byte |

| the garbage path is stack a shim failed to fill | §5.8l | the buffer is never written at all, by anyone |

The common error in every row is the same: a plausible reading of one artefact
taken for a measurement, usually with an instrument that had silently stopped
working. §13b of the research skill records the rule that came out of it.

### 5.8n The frame bytes are controllable by patch, and two of three terms now match

The barrier can be walked without touching a register, by patching bytes of the
image. The writer behind the frame byte the dispatcher reads is at RVA `0x72641`:

    0x7c87262b  xor  dl, BYTE PTR [rdi+rcx+0x4]
    0x7c872637  xor  dl, BYTE PTR [rdi+rcx+0x3]
    0x7c87263b  xor  dl, al
    0x7c87263d  mov  BYTE PTR [r11+rbp], dl

The value comes from `rdx`, and the fold indexes the image **by the frame offset**,
so offset 2 folds the byte at `0x164505` and offset 3 folds `0x164506`. Both are
reachable, each by a linear relation found by sweep:

    frame byte 2 = 0xff - value at 0x164505
    0x164506 = 0xb3            -> frame byte 3 = 0x01

With

    --patch=0x164505=ff --patch=0x164506=b3

the three terms at the `or` on `0x8b15de` are

    eax = 0x1          the required value
    edi = 0x0          zeroed
    ebp = 0x843a0000   the machine hash, and 0x843a is also the cache filename prefix

so `ebp` is the last thing standing between a clean configuration and the
barrier. No register is forced anywhere in this; it is two byte patches.

Two cautions. `r9d` at the compare reads `0x4069d332`, that is `eax == 0`, even
though the `or` measured `0x843a0001`: the dispatcher runs three times and the
compare is fed by a different invocation from the one sampled at the `or`, so the
patches must be read against the invocation that actually reaches the compare.
And `--patch` shifts the guest stack base (`0x...c800` becomes `0x...c7e0`), because
patching pages RWX changes the mmap layout; any measurement that hard-codes a guest
stack address has to be redone after adding a patch.

**The flag is not a packet check, and that is now proven rather than suspected.**
The fold's two contributors come from two different buffer bytes, and both are
reached uniquely:

    byte A read at 0x8b15a1  ->  edi == 0  only for 0x00
    byte B read at 0x8b15c8  ->  lea == 1  only for 0x01

Those bytes are read from a guest stack frame at `rcx = 0x7fffffffc7b0`, offsets
`2` and `3`, not from the packet directly, so what matters is what the guest
copies into that frame. Sweeping both bytes over all 256 values each, and both
orders, gives a closed result: only `packet[2] == 0x00` reaches the compare at all,
and within that only `packet[3]` in `{0x01, 0x02}` gets as far as it.

    packet[2]=0x00 packet[3]=0x01   r9d = 0x4069d331   (eax = 0xffffffff)
    packet[2]=0x00 packet[3]=0x02   r9d = 0xc2f8fe58   (eax = 0xb05c0255)

The target is `0x4069d333`, which needs `eax == 1`. Neither reachable route
produces it, and the other 254 values never reach the compare. Both reachable routes
return `-45020` unforced.

So the dispatcher offers exactly two routes to this call, and the barrier is not a
function of the packet. `packet[3]` is a path selector — `0x02` is provisioning,
`0x01` is a neighbouring branch that lands two short — and nothing a caller can put
in the packet selects a third. What satisfies the flag must come from session state
the guest copies into that stack frame, which is the same state that would have to
supply the missing base directory.

**What the packet actually steers is the route, not the fold.** Reading both
contributors at both packet values shows every input identical:

    READ-A  rcx=0x7fffffffc790 rdi=0x2 byte=0x71  rax=0x16ca8af3
    READ-B  rcx=0x7fffffffc790 rax=0x3 byte=0x3b  rdi=0x7100 rbp=0x843a0000

with `packet[2]=0x00 packet[3]=0x01` and `packet[2]=0x00 packet[3]=0x02` alike, while
`r9d` at the compare differs (`0x4069d331` against `0xc2f8fe58`). The frame the
dispatcher reads is the same stack block in both cases and the bytes it reads are
the same. So `packet[3]` does not feed the flag at all; it selects which of the
dispatcher's routes the call takes, and the fold runs identically on both.

That closes the question the sweep raised. The flag is unreachable from the packet
not because the two bytes are wrong, but because the packet never reaches the
arithmetic that produces `eax`. What differs between the routes has to be found at
the dispatch itself, not at the reads.

The frame itself is not populated from our packet either: at both read sites it
holds the same bytes whatever `packet[3]` is, and they are not the packet's. That
is consistent with the missing base directory — one frame, never written by anyone.

**The writer is caught, and the flag is one controlled step away.** The byte the
dispatcher reads at the frame is written by a hash fold over bytes of the image
itself:

    0x7c87262b  xor dl, BYTE PTR [rdi+rcx+0x4]    ; rdi = 0x7c964500, rcx = 2
    0x7c872637  xor dl, BYTE PTR [rdi+rcx+0x3]
    0x7c87263b  xor dl, al
    0x7c87263d  mov BYTE PTR [r11+rbp], dl       <- writes 0x71, RVA 0x72641

The value came from `rdx`, and the two bytes folded in are `0x7c964505 = 0x8e` and
`0x7c964506 = 0xc6` in `.rdata`. That is why the frame byte never changes with
the packet: it is derived from the module, not from the input. `--patch` reaches
it. Sweeping the byte at RVA `0x164505` gives an exact linear relation,

    frame byte = 0xff - value at 0x164505

so `--patch=0x164505=ff` drives the byte to `0x00`, which makes the `edi` term
vanish. With that patch alone the compare reads `r9d = 0x4069d332`, that is
`eax == 0`, one short of the `0x4069d333` the barrier wants. The three terms at
the `or` are then

    eax = 0x3b        the second frame byte, also a hash fold
    edi = 0x00        driven to zero by the patch
    ebp = 0x843a0000  a machine-derived value, and 0x843a is the prefix that also
                      appears in the cache filename

So the machine hash does exist and is not in the filename — it is in `ebp`. The
two remaining levers are both known and both are image bytes: the byte feeding the
second read, and whatever feeds `ebp`. No forcing, no gdb: `--patch` alone walks
the barrier from `-45020` to within one unit of passing.

**Only one of the two frame bytes is reachable, and only one input byte controls it.**
Both frame bytes are written by the same instruction and both are hash folds, but
patching each byte of the folded window in turn shows what is actually live:

    0x164505 -> 0x00   B2 changes, B3 unchanged, run survives
    every other byte    the run dies before the fold

So `0x164505` is the one safe lever, and it drives `B2` on the exact relation
`B2 = 0xff - value`. `B3` does not come from that window at all — patching it
either does nothing or kills the run, which means the bytes are live data the
library depends on rather than merely hash input. With `B2` driven to `0x00` the
three terms at the `or` reduce to

    eax = 0x3b   the second frame byte, source not yet located
    edi = 0x00   reached, by patch alone
    ebp = 0x843a0000   the machine hash

and the compare sits at `eax == 0`, one unit from the `eax == 1` it wants. The two
remaining terms are `B3` and the machine hash, and `B3` is the nearer of the two
because it is a byte and the hash is derived state.

Note for whoever continues: `--patch` shifts the guest stack base (`0x...c800`
becomes `0x...c7e0`), because patching pages with RWX changes the mmap layout. Any
measurement that hard-codes a guest stack address has to be re-checked after adding
a patch.

**Two of the three terms are now exactly on target.** The second frame byte is
written by the same instruction as the first and is equally controllable: the fold
indexes the image by the frame offset, so offset 2 folds the byte at `0x164505`
and offset 3 folds `0x164506`. Sweeping the second one gives `0xb3 -> 0x01`, and with

    --patch=0x164505=ff --patch=0x164506=b3

the terms at the `or` are

    eax = 0x1          the required value
    edi = 0x0          zeroed
    ebp = 0x843a0000   still the machine hash

so the only thing standing between the clean configuration and the barrier is
`ebp`. No register is forced anywhere in this; it is two byte patches.

One subtlety worth keeping: `r9d` at the compare reads `0x4069d332`, that is
`eax == 0`, even though the `or` measured `0x843a0001`. The dispatcher runs three
times and the compare is fed by a different one of them from the one sampled at the
`or`. So the two patches have to be read against the invocation that actually
reaches the compare, and the term-by-term view above is from a single invocation.
That is the next thing to pin down, together with the source of `ebp`.

**The barrier is passed. `vdfut768ig` returns 0, natively.**

The three dispatcher invocations were distinguished, and that is what closed it.
Numbering them by order of execution, with `rcx` showing which buffer each reads:

    READ-A inv #1  rcx=0x7fffffffc800  rdi=0x2  byte=0x71   guest stack
    READ-B inv #1  rcx=0x7fffffffc800  rax=0x3  byte=0x3b
    READ-A inv #2  rcx=0x7ffff7fb6000  rdi=0x2  byte=0      scratch
    READ-B inv #2  rcx=0x7ffff7fb6000  rax=0x3  byte=0x1
    READ-A inv #3  rcx=0x7ffff7fb6000  rdi=0x6  byte=0      scratch
    READ-B inv #3  rcx=0x7ffff7fb6000  rax=0x7  byte=0

Only the third feeds the compare, and the third reads **the caller's scratch at
offsets 6 and 7** — not the guest stack frame that every earlier measurement was
looking at. Invocation 2 is already in the passing shape, `eax=1 edi=0 ebp=0`, and
it goes unused. The relations from §5.8n then apply directly to our own buffer:
byte 6 must be `0x00` for the `edi` term to vanish and byte 7 must be `0x01` for
`lea` to produce `1`.

    --poke=scratch+0x6=0x00 --poke=scratch+0x7=0x01

    OR-INV #3  eax=0x1  edi=0  ebp=0
    COMPARE    r9d=0x4069d333      passes
    call#0 vdfut768ig returned 0x0 (0)

Five runs of five, no gdb, no `--patch`, no forced register:

    returned 0x0 (0)      x5
    without the two pokes: returned 0xffff5024 (-45020)

That is the barrier down. The call then proceeds past the gate it has been
returning `-45020` from, reaches the cache-file search for `adi.pb` and
`adi-843A713B.pb`, and returns success. The base directory in those paths is still
the uninitialised buffer of §5.8l, so the provisioning blob itself is not yet
written; what is settled is that the `-45020` gate was never about the packet, the
frame or the declared sizes, and that the flag is two bytes in a buffer the caller
already owns.

### 5.8a Anisette v3 runs locally (2026-09-27) — and what the `-45075` wall actually was

**Anisette v3 client headers are generated natively on this x86_64 host: no Wine, no QEMU, no emulation layer of any kind, and no remote re-signing server.** The engine is an x86_64 Android binary and the host is x86_64, so the Apple libraries execute directly. Artefact `run-native.sh` (`crates/perun-cli/examples/adi-android/`, commit `43f16eb`), two consecutive clean runs:

    [prov] PROVISIONING COMPLETE
    [adi]  re-check ADIGetLoginCode=0
    === SUCCESS ===
    X-Apple-I-MD:   AAAABQAAABCD2VMydR0aP5z/n/T6xDdcAAAABA==
    X-Apple-I-MD-M: PoaEPJnI5dOPGux58kIVfjvsa+ppLP8d13CEX4aNygVT+mTT1sA6n21nZrHHaFxYfa7q0E3CekDOWAGJ

Acceptance, checked rather than asserted: `<key>ec</key><integer>0</integer>` in Apple's `startMachineProvisioning` response with `ed` and `em` both empty, all three hops HTTP 200, reproduced 3/3 runs. `X-Apple-I-MD-M` is stable across runs and `X-Apple-I-MD` rotates per token pair, which is the pair's intended behaviour. The earlier qemu-aarch64 route (`run.sh`) reached the same result and is kept for the arm64 kit; it is not what the end state depends on. This is a separate lane from the SAP/FairPlay work above and shares no code with it.

**The engine is the Android `libstoreservicescore.so`, not the PE above.** The harness is `adi_test.c` from ipatool's `adi-engine` branch, driving the classic obfuscated exports of Apple Music 4.9.6 (§ 5.8a source note): `kq56gsgHG6` = LoadLibraryWithPath, `Sph98paBcz` = SetAndroidID, `nf92ngaK92` = SetProvisioningPath, `aslgmuibau` = GetLoginCode, `rsegvyrt87` = ProvisioningStart, `uv5t6nhkui` = ProvisioningEnd.

**The cause of `-45075`, and why it is not the `-45018` wall.** `libstoreservicescore.so` builds its provisioning state out of the libc underneath it and passes a pointer to that state as the flattened dispatcher's second argument. Under glibc that state is a few KB while the index derived from the call seed is ~168 MB, so the table read leaves the process and the library returns `-45075`. Under Bionic the index lands in range:

| | glibc host | Bionic host |
|---|---|---|
| `ADILoadLibraryWithPath` | `-45075` | `0` |
| `ADISetAndroidID("4C4848FC386C00D6")` | `-45075` | `0` |
| `ADIGetLoginCode` | never reached | `0` |

No Apple code is patched. The same `.so` files behave differently only because the libc under them differs. Provision's `adi.d` names the code `libraryLoadingFailed`, which is exactly what it is; it was mistaken for a state gate for several turns, and a stub `dlopen` returning success is what let the engine run on into data built for a libc that was not there.

**Obtaining the runtime.** A real Bionic is not in the AOSP source mirrors, which are unreachable from here in any case. It is in the `sys-img` repository: `dl.google.com/android/repository/sys-img/android/sys-img2-1.xml` lists `system-images;android-21;default;arm64-v8a` as a 211 MB zip. Its `system.img` is plain ext4, so `debugfs` extracts a real `linker64` and the real Bionic `.so` set from it with no mount and no privileges. A trivial Bionic binary built with the NDK clang runs under the result, and then so does the engine. Two traps cost time: Bionic does not propagate `$ORIGIN`-rpath to a dependency's own `DT_NEEDED`, so the Apple library directory must also be on `LD_LIBRARY_PATH`; and `libstdc++.so` does not exist in the Apple Music APK, being the NDK's alias for `libc++_shared.so`, which a symlink satisfies.

**Deviations from the stock `adi_test.c`, both recorded inline in the committed source.** `CURLOPT_RESOLVE`, driven by an `ADI_RESOLVE` environment variable, because Bionic does not read `resolv.conf` on this path — `android_getaddrinfo` goes to netd over the `dnsproxyd` socket and there is no netd under qemu-user — so resolving inside curl leaves the TLS path and the Host header untouched. And `ADI_DUMP_LOOKUP` / `ADI_DUMP_START`, which write the raw GrandSlam response bodies so `ec` can be read rather than trusted. Worth reporting upstream separately: `adi_test.c` reads `r2` after `free(r2)` in the `finishMachineProvisioning` branch; error path only, so it did not bite, but it is a use-after-free.

**Not vendored.** The Apple libraries, the extracted sysroot and the system image are inputs, not sources; `.gitignore` in that directory enforces it. The Apple certificate chain is `apple_chain.pem` from the same repository, since the Apple root is absent from the Mozilla bundles.

**Open.** The tokens are generated and the provisioning round trip completes, but an authenticated Store request carrying them has not been made — that needs credentials. `ADI_RESOLVE` with pinned addresses is a patch, not a design: the durable fix is a `dnsproxyd` resolver shim, or reading the server name from the TLS `CERT_COMMON_NAME`, which removes the address dependency entirely. The Windows `CoreADI64.dll` `-45018` wall in § 5.8 is untouched by all of this: a different library, a different gate, still open.

**How the native x86_64 run works, since it contains no emulator at all.** The engine is an x86_64 Android ELF and the host is x86_64, so the Apple libraries execute directly; there is nothing to translate. The one Linux-specific step is that an Android binary names its interpreter `/system/bin/linker64`, which does not exist on this host. `run-native.sh` repoints `PT_INTERP` at a real `linker64` extracted from an Android system image with `debugfs`, and the kernel loads that as the interpreter — the ordinary mechanism, used for its ordinary purpose, not an emulation layer. The arm64 kit still goes through `run.sh` and `qemu-aarch64-static` and reaches the same result; it is not what the end state depends on.

**Resolved 2026-09-28: the calling convention is measured, and the dumper works.** Both of the open threads in the original version of this section are closed.

*The convention.* `vdfut768ig` takes its selector in `rdi` and the frame in `rsi` — the ordinary SysV pair, read directly off the caller rather than inferred. `libstoreservicescore.so` is not flattened, so the three instructions before the call are plain MSVC output:

    1dbd23: mov  %r15d,%edi
    1dbd26: mov  -0x220(%rbp),%rsi
    1dbd2d: call *0x79aed(%rip)        # 0x255820

*The dumper.* It interposed `dlsym` and could not work: the caller resolves the entry with `dlsym(handle, …)`, and a handle-scoped lookup never consults an `LD_PRELOAD` export, so the library's own definition always wins. That is structural, not a bootstrap bug, and the three failures recorded in the ADI call-site log outside this repository (`RTLD_NEXT` not skipping the preload, no `__loader_dlsym` at API 21, a null `st_name` ending the hand-parsed walk) are all real but beside the point. What replaced it is a **single store into the GOT slot the caller calls through**: writing a wrapper address at RVA `0x255820` captures every invocation with no symbol resolution anywhere. It runs, the engine provisions, and sixteen dumps are captured in one run.

*What the dumps settled.* Eight calls per session. `rdi` carries a 32-bit value that changes per phase and is compared by equality — the ADI selectors, five of nine recognised, four not. `rsi` is a caller stack address, so the frame is the caller's own stack, not an output buffer. The library writes **one 32-bit field** into that frame, at `+0x0c`, overwriting the caller's value `4` with `16` on the call that produces a token — the length of the body it wrote. Nothing else in the frame is touched: a 24-byte identifier elsewhere in the frame is identical before and after.

*What it did not settle.* The Android opcode `0xc774292`, which the phase dump attributed to `SetAndroidID`, is not in the Windows selector set at all (§5.8, row 24). The two builds dispatch on different tables. The success path is `0xcfe0b46a`; `0x3e58e7f9` runs after the success banner, and most of the Windows campaign was spent on it before the ordered dump was read closely.


### 5.9 The StoreKit client lane (production use of this runtime)

The store lane turns the session above into a working App Store client (`perun store`, or the `ipatool` persona's strict grammar). Endpoint discovery is bag-driven: each session fetches `init.itunes.apple.com/bag.xml?guid=…` and reads `authenticateAccount`, `sign-sap-setup`, `sign-sap-setup-cert`, and `sign-sap-version` (the string `"200"`) from the `urlBag` sub-dict — hardcoded fallback defaults exist, but no request proceeds on a missing key. The signer runs the § 5.1 guest contract against the bag URLs and emits `X-Apple-ActionSignature` per signed body; login and the DAAP history call are the two signed call sites (§ 5.6).

Authentication is MZFinance password auth with out-of-band 2FA: the code the user receives by push/SMS is appended to the password on the retry round and signed fresh per attempt. One ambiguous shape: `MZFinance.BadLogin` with empty failureType and no code in play is a hard failure, but it does not prove wrong credentials — the correct password can draw it (with the 2FA code arriving anyway), so the error names the `--auth-code` retry path; the full failure mapping is unit-tested in `classify_auth_failure`. Pod redirects (3xx with `Location`) re-POST the original body without incrementing the attempt counter; shed load (204, 404, 5xx, 429 with `Retry-After`) backs off and resends up to three attempts. Credentials persist in an AES-256-GCM vault bound to the pinned machine address (PBKDF2-HMAC-SHA256, 100 000 iterations); `auth revoke` wipes vault and cookie jar, while session reset clears cookies only.

Search runs the public iTunes Search/Lookup APIs in the account's storefront country, with client-side scopes on top of the plain search: `--developer` (artist/seller name), `--id` (developer catalog by artist id), and `--description` (description text). Every `country=` parameter (search, both lookups, artist catalog, MDM/visionOS version resolution) derives from the login's `storeFront` — there is no region override flag or variable, so an app absent from the account's storefront (verified: US-only Hulu invisible to an RU account, `resultCount: 0` vs `1` for `country=US`) fails at lookup before any byte flows. Scopes probe at backend maximum and apply the requested limit after filtering. Purchase is free-license only (`price > 0` aborts); Arcade titles retry once under GAME pricing, and the known already-licensed shapes map to success.

Downloads survived the 2026 download migration through a three-stage fallback chain — legacy `volumeStoreDownloadProduct`, then DownloadDispatch `redownload` on an empty song list, then `updateProduct` on an empty-500 — with the latest external version id resolved per platform when the caller does not pin one (the MDM lockup API for tvOS, the `apps.apple.com` product page for visionOS, memoized per process). Bodies stream into a `.tmp` file behind a strict `Range` gate (206 continuation checks, 416-means-complete, a 200 after resume truncates the partial to 0 before the fresh body streams). Purchase history is a three-stage DAAP flow (login/update/items, the latter two SAP-signed), newest-first with page/max-results pagination.

The downloaded OTA stream is restreamed into a standard `.ipa` without ever being decompressed: local headers are rebuilt byte-identical (source extra preserved, with a ZIP64 block added when an entry overflows 32 bits), deflated entries gain a data descriptor (16-byte, or 24-byte with 64-bit sizes for ZIP64 entries), central-directory extras carry over with stale ZIP64 stripped and fresh structural values regenerated, and FairPlay `.sinf` blobs from `SC_Info/Manifest.plist` are injected per replication path, with `iTunesMetadata.plist` and `iTunesArtwork` added. Archives that overflow 32-bit sizes, offsets, or the 64K entry count emit real ZIP64 structures (ZIP64 EOCD + locator, `0xFFFFFFFF` placeholders) instead of truncating. Input is streamed through a `File` with a single 66 KB tail read for the EOCD, one read for the central directory, 30 bytes per local header, and entry bodies moved through a fixed 512 KiB buffer; the custom pure-Rust inflate serves only the small metadata reads. macOS `.pkg` downloads and paid apps are explicit errors, not silent gaps. The README owns the command grammar; this section records the wire behavior underneath it.

**Replication peak RSS is a function of the central directory, not of the package.** The package size is irrelevant to it: entry bodies never accumulate, only the parsed directory does, three times over (the directory bytes, the parsed records, and the rebuilt records held for the write). Measured on 24 synthetic and 16 real packages, a least-squares fit over four anchor points (12 entries to 65 534, directory 1 KiB to 19.3 MiB) gives

```
peak RSS ≈ 2.8 MiB + 165 B × entries + 2.95 × cd_size
```

and predicts every measured point to within 8 %. The consequences are worth stating plainly, because they are not what the size of the download suggests. Real App Store packages stay well under 32 MiB: the largest measured is 31.96 MiB for 47 007 entries in 3.14 GB (Tanks Blitz), and 16 packages spanning 107 to 47 007 entries and 4.6 MB to 3.14 GB all land between 3.8 and 32.0 MiB. The 3.14 GB package and a 4.6 MB package differ by a factor of 683 in size and by a factor of 10.6 in resident set. What the formula does **not** give is a 35 MiB guarantee over the whole input space: an archive at the ZIP64 boundary of 65 534 entries with maximum-length (255-byte) names carries a 19.3 MiB directory and measures **70.2 MiB**, twice the budget. The bound is on the directory, so the honest statement is per-entry-count and per-directory-size, not per-package, and any cap expressed in MiB of package size says nothing about it.

## 5.11 The October White-Box Campaign (2026-10-13 → 2026-10-20): the word to the live oracle

This section consolidates the second great arc of the Windows
lane: the verdict word's anatomy, the pure-Rust white box, the
caller hunt across the host corpus, and the strategic pivot to
the live Android oracle. The two PLATFORM PATHS are recorded
SEPARATELY — the Windows lane (CoreADI64.dll under the perun
projection) and the Android lane (libCoreADI.so under the
native stand) share one engine but were measured with
different instruments, at different addresses, and with
different constants. Nothing measured on one path is quoted
as a fact of the other without an explicit cross-note.

### 5.11a The Windows lane: the word, the fold, and the white box

**The verdict word.** The Configuration call (0xcfe0b46a)
publishes a four-byte verdict word into pkt[4..8] — our
sessions always `9058b9ad`, the failure digest. The
write-only watchpoint (writewatch.rs, PROT_READ packet page +
SEGV resume) caught the writers: FOUR byte-stores
(0x6fe0d/0x6fe9c/0x6faa9/0x6fc95), each a planter-fed MBA
mixer, no fork in sight (§5.10 already knew the fork lives
upstream). The channels' collapsed forms
(word_channels.rs in perun-adi-core):

    pkt+4 = G4(image[0x162cb0 + ((r9d>>24)^0x72)])   -- bijective
    pkt+5 = image[0x14b830 + MBA5(a)] ^ 0x13          -- MBA5(a)=(0x1a82438f+a-((a*2)&0x11e))^0x1a824375
    pkt+6 = (G6(image[0x183cf0 + MBA6(r13b)]) ^ r13d ^ 0x4b) ^ 0x26  -- parametric in r13d
    pkt+7 = image[0x159270 + MBA7(r9b)] ^ 0x64        -- MBA7 over a=r9b^0xfb, mask 0x1c4

Parity proven: on the ww1 measured entry the channels
reproduce [90 58 b9 ad] byte for byte. The SUCCESS WORD is
little-endian 01 00 00 00 — the ONE is the +4 channel's
output; its unique preimage under G4 is image byte 0x69, and
the +6 channel's target depends on the session's own r13d
(the G6 mixers reach 128 of 256 lows, so at the ww1 r13d the
needed low is unreachable — the word is a thermometer of the
fold-computed indices, not of any caller input).

**The r9 conveyor.** The writer cluster's register r9d is
folded by a six-step XOR conveyor in the prologue tail
(0x6f854..0x6f892): r9d = [rsp+0x68] (the tape, r15d>>8 of the
previous round) ^ [rsp+0x5c0] ^ T8[[rsp+0x88]] ^ T14[(ebx>>16)
&0xff)^0xe4] ^ T12[cl^0x70] ^ Tdx[(bpl+0x70)^0x70]. The four
T-tables are 0x404/0x408-byte heap blocks allocated INSIDE the
cfg prologue (between the early series and the conveyor); the
TIDX probe captured the round's own words — T8[0x8e]=
0xaf9ea051, T14[0xbb]=0xb7aa8ad2, T12[0xc9]=0xc440a9e3,
Tdx[0x34]=0xf75cebac — and the algebra closes: tape ^ frame5c0
^ the four words = 0x73dc77fa, the measured cluster-entry
r9d. EVERY channel seed is then a pure shift of r9d
(frame140=r9d>>16, its +5 mixer input = low^0xe5=0x39,
r13d=r9d>>8, r13b, r9b). The tables' structure: T8[k] =
0x4145a051 + ((X[k]<<12)|0x59)<<16 — the a051 tail is the
INIT DIGEST family's low half swept additively, a carry
(0x45+0x59=0x9e), not a copy. The word is a rigid function of
the guest's own constants: honest init, different identity,
per-run nonces all leave it byte-identical (measured).

**The SPIM ingress and the gated egress.** The SPIM never
touches its dedicated page (read-watch: ZERO faults on the
honest call): it travels INSIDE THE PACKET (pkt[0x10..0x15b])
and the generator reads it through an arithmetic access —
0x67639 `mov r15,[rsp+0x48]` (the packet), 0x6763e `add al,
[r15+rdx-0x45a3f7f]` (the masked offset that emptied every
static scan). The delta battery (four SPIMs, one call): the
all-zero SPIM answers the word 872b88b6 and a different body;
the real SPIMs answer 9058b9ad with bodies diverging from
pkt+0x14 — the output IS SPIM-dependent. The egress is GATED:
the OUT buffer (ctx+0x80) stays empty on every -45020 run;
the 276-byte CPIM unloads only on the success verdict.

**The early series.** The cfg packet generator (the 368 writes
the watch logged) is a 647-INSTRUCTION LINEAR BODY
(0x67015..0x67891) with ONE byte store, hopping through the
cursor table back to its head; 368 passes, r9=0..0x16f
verified continuous. Its 32 guest reads classify into the
planter rows, three masked image families
(-0x39bae07e/-0x47b862f6/-0x786f0193), the 14-byte image
window at 0x148300 (r8=0x7c948300), the SPIM ingress, one
frame-object read, and the cursor/planter dwords. Transcribed
instruction-for-instruction into perun-adi-core
(early_zone.rs, 618 lines; transpile_simd.py extended with
rol/movabs/mul/baseless-lea); the driver (early_series.rs)
runs the 368 iterations and its zero-entry smoke test
generates live bytes. The iter0 snapshot (the write-watch's
own SEGV handler capturing WRITE#0's sixteen registers plus
the frame, 8592 bytes, no int3) drives it: 4/368 bytes match
the measured early tape — the honest boundary being that the
snapshot is the iteration-0 EXIT state and every iteration
reseeds rdi through its own CFF block chain (the 0x67b00
second hop table — a STATIC .rdata array of 1400+ signed
dword offsets from the base 0x67a96, the GLOBAL vdfut hop
labyrinth indexed by the session tape; the FIRST hop instead
rides the runtime cursor page 0x7c95fc90). The early dl-tape
(early_tape_guest.bin, the watch's own captures) is the
packet's FIRST layer — SPIM-dependent, 2/368 overlap with
the cluster's SECOND layer (the 45-round writer cluster
overwrites it).

**The white box (perun-adi-core).** The standalone crate owns:
simd_cycles (the SSE lane kernel + 21 baked broadcast round
keys), fold_zone (the 1772-instruction cascade of the
TRANSFORM fold — 0x6c5fe..0x6e453, NOT on the cfg path),
word_channels (the four channels, parity-proven), conveyor (the
r9 fold, algebra-pinned), cpim (the 276-byte anatomy —
ver5|session16|lenA 0xa0|bodyA 160|digest 32|lenB 0x34|ver4|
bodyB 52; 0xe0+0x34=0x114 exact; byte-exact round-trip),
chain (Entry::measured -> fold -> channels; nothing
hardcoded), early_zone/early_series (the cfg generator), and
generate_cpim_with_early (the contour: the tape fills body A
and the digest when a drive is supplied; never smuggling the
SPIM). parity_cpim: a fresh 347-byte SPIM parses, the chain
over the real image reproduces the measured r9d and the word,
the generator emits an anatomy-valid container, and the
reference round-trips. The honest gap to a byte-parity body
A is one named structure: the CFF labyrinth's rdi-reseed
blocks.

**The verdict gate.** The -45020 is THE VERDICT GATE, not
machinery: the word never folds to 00000001 on our synthetic
frames (the success preimages exist but the fold-computed
indices must land on them). The transform opcode's live
envelope is byte-identical between the platforms (see
§5.11b) — the gate is the only thing standing between our
white box and the CPIM on the Windows side.

### 5.11b The Windows lane: the caller hunt closed across the whole corpus

The forensic PE audit (tools/audit_pe.py): DataDirectory[14]
(the CLR header) is ZERO in iTunes.exe, CoreFP.dll,
CoreADI64.dll, AOSKit.dll, iCloud.exe and iCloudServices.exe
— ALL 100% NATIVE MSVC C++ (Rich Headers with the MSVC
linkers; iTunes imports MSVCP140/VCRUNTIME140/UCRT). The
RT_CODE section of iTunes.exe is a ~2 KB runtime CPUID
feature-probe block — NOT .NET ReadyToRun; the old
managed-metadata story is purged from this document. The
vdfut/cvu strings sit in iTunes.exe, CoreFP.dll and
AOSKit.dll with ZERO static xrefs — because CoreFP resolves
through an ENCRYPTED-TABLE LoadLibraryA/GetProcAddress loader
(the resolver at RVA 0x19568e8, five delay-load thunks
resolving the MSVC FLS quartet first; the vdfut string outside
any thunk record in the encrypted-table zone beside the
registry route SOFTWARE\Apple Inc.\CoreADI).

The candidate sweep, each closed by measurement: the six
CoreFP exports never ask GetProcAddress (the fdjk/lxpgv pair
answers rc=0 on the dialog lane, the rest keep the argument
guards; the two-guest spy stand never fires); the registry
shim seeded with the honest Apple keys and the InstallDir
measured in CoreFP's own .rdata (beside cvu8io98wun) answers
zero registry opens; iTunes.exe's 109 GetProcAddress sites
(tools/scan_itunes_gpa.py) dissect to 105 DIRECT-LEA names
(DirectX, Bonjour DNS-SD, WER, the Vista+ KERNEL32 set, the
transactional registry, themes/IME/UIA, the ATL thunks, WMV
DRM, the twenty VVViTSL speech exports, iTunesPluginMain, the
HE-AAC factory, WLD, typelibs, MiniDumpWriteDump) and four
register-carried plugin resolvers — NO vdfut/cvu/CoreADI
anywhere; AOSKit stands down as 32-bit (it cannot load the
64-bit DLL in-process). The wild vdfut caller is NONE of the
binaries in the corpus; the resolution anatomy (the registry
route, the InstallDir island, the delay-load resolver) stands
as the map for whatever process Apple ships the caller in.

### 5.11c The Android lane: the live oracle

The Android stand (libstoreservicescore.so + libCoreADI.so on
the Bionic runtime) is the ONE WORKING ORACLE: its session
provisions natively end to end. The launch recipe: the
bind-mount namespace (/system and /vendor <- the stage
directory; the Bionic loader demands absolute paths),
adi_native with the libs directory, the CA bundle, and the
ADI_RESOLVE pin. With the engine's adi.pb set aside the stand
ran a COMPLETE fresh provisioning — lookup, start (SPIM),
transform, finish (ptm/tk), PROVISIONING COMPLETE, OTP green
— and captured the FIRST SAME-SECOND LIVE PAIR:
/opt/data/adi-re/live_prov_in.bin (347-byte SPIM) +
/opt/data/adi-re/live_prov_out.bin (276-byte CPIM), the input
and output of one successful transform.

The live transform envelope (the dump_adi proxy at the GOT slot
0x255820) is BYTE-IDENTICAL TO OUR WINDOWS FORM:
ctx[+0x30] = the SPIM pointer (content-proven), [+0x38] =
0x15b, [+0x70] = 0x1d0, [+0x80] = the OUT slot; after the
call [+0x50] = 0x114 (the CPIM length) and [+0x80] the heap
pointer, the packet carrying {00000001, ff..fe} — THE SUCCESS
WORD, LIVE, in the exact shape the Windows channels compute.
The CPIM egress is direct on Android: the transform body
writes the 276 bytes into the heap buffer on the successful
verdict. This is the cross-note that closes the Windows
-45020 question: THE GATE, NOT THE MACHINERY.

The headless decompilation (Ghidra 12.1.4 analyzeHeadless +
pyghidra) names the wrapper and the engine:
/opt/data/il/prov_start_decomp.c carries all eight obfuscated
exports in clean Clang pseudo-C. rsegvyrt87
(ProvisioningStart) @ 0x2deec0 is a THIN TRANSCEIVER:
null-guard -45001, an argument-aligning MBA fold, and ONE
indirect call — vdfut(0x10, ctx, 1, &cpim, &cpim_len,
&session). No crypto in the wrapper. libCoreADI.so's
vdfut768ig @ VMA 0x87550 measures 0xb8ba3 bytes — the same
CFF mega-dispatcher as CoreADI64.dll, with the same opcode
mask family ((op-(2op&0xdeb10b0e))+0x6f588587 — the Android
twin of the Windows (op+(-(2op&0x41d0e0da))+0x20e8706d)), a
512-entry cursor table @ 0x48c0 — STATIC, in .rodata, unlike
the Windows RUNTIME table at 0x7c95fc90 — 262 valid hop
targets, the rip-0x29 hop glue, and the -45002 null-guard.

The derivation engine located on the Android side: the cursor
targets walked with Capstone yield TWELVE SSE fold blocks
(0x8892f..0x8ccb9 — the mirror of the Windows SSE zone), and
hop_445/483 @ 0x8b5d8 show the fold heart: `movdqu xmm3,
[rdi+rcx]` READS THE INPUT BUFFER (rdi = the SPIM packet),
pmovzxbd lifts bytes to dword lanes, pmulld applies
rip-relative round keys, paddd/psubd/pxor fold — the campaign's
fold pattern processing the SPIM bytes directly.

The crypto-scheme verdict (measured on the same-second pair):
body A is NOT AES-GCM, NOT a XOR-masked SPIM, NOT sha256/HMAC
of the SPIM/bodyA/session in any probed combination. THE
ALGORITHM IS THE FOLD CASCADE ITSELF — the SPIM bytes enter
the SSE fold, the cascade's tape becomes body A, the digest is
the cascade's window — exactly the machinery perun-adi-core
transcribes, now with the live pair as its ground truth.

**The platform separation, stated plainly.** Windows
CoreADI64.dll: image base 0x7c800000, vdfut body
RVA 0x5afc0..0xb5c98, RUNTIME cursor table 0x7c95fc90,
planter 0x7c97eca0, word channels at 0x6fa2c..0x6fe9c,
conveyor 0x6f854..0x6f892, early series 0x67015..0x67891,
second hop table .rdata 0x15fc90 (base 0x67a96), opcode mask
(op+(-(2op&0x41d0e0da))+0x20e8706d). Android libCoreADI.so:
vdfut VMA 0x87550 size 0xb8ba3, STATIC cursor table @0x48c0,
hop glue rip-0x29, SSE fold blocks 0x8892f..0x8ccb9, opcode
mask (op-(2op&0xdeb10b0e))+0x6f588587, wrapper transceivers
at 0x2dxxxx in libstoreservicescore.so. The TWO cursor tables
are DIFFERENT ARTIFACTS on the two paths (a runtime page on
Windows, a static .rodata array on Android) — same role, same
mechanics, different storage and different entries. The
envelope form (+0x30/+0x38/+0x70/+0x80) is the one cross-
platform invariant measured identical.

### 5.11d The depot theorem and the mixer cascade (2026-10-22, the live-oracle assault)

The second assault on the live oracle, driven with the new RE
arsenal, cracked the CPIM derivation open. Every fact below is
measured on live Apple provisioning runs; the round-by-round
chronicle is in `FINDINGS.md` (2026-10-22a..h).

**The depot theorem (four same-run verifications).** The whole
zone CPIM[0x18..0xd8) -- body A (160 bytes) and the digest (32
bytes) -- is a CONTIGUOUS SLICE OF ONE RUNTIME TABLE, the "depot":
`cpim[0x18..0xd8) == depot[0..0xC0)` byte for byte, proven by
dumping the depot at the writer's start and comparing to the same
run's CPIM. The unloader is a 28-instruction CFF cycle at
libCoreADI+0xdc6dc..0xdc748: 96 turns, `idx = edi - 0x43cd3cea`
descending by two (an always-false MBA mask selects the cmov
term), `rbx = idx + 0x19`, two byte-stores per turn, both fed from
the depot. It is transcribed into pure Rust --
`perun-adi-core/src/cpim_engine.rs`, `unload_depot` -- with a
live-parity test green on the same-run gdb pair, and an epilogue at
+0x13f7b7 that stores the finished buffer into the envelope slot.

**Determinism laws (three live pairs).** Same identity + same
SPIM ⇒ BYTE-IDENTICAL CPIM (two full runs compared through
session, body A, digest and body B); Apple's server REPEATS a
SPIM for the same identity for ~3 hours; the depot's heap address
drifts between runs (never bake it -- take it from a register at a
known rip).

**The depot map.** A pre-init writes 18 head bytes; the mixer
block -- SIXTEEN byte-stores (+0xe6b9d..+0xe7023; the sixteenth
at +0xe6eaa was the reason earlier short tapes lost 62 positions)
-- runs ELEVEN cycles writing one 16-byte row each (the position
ladder is exactly 3,2,1,0,7,6,5,4,B,A,9,8,F,E,D,C, the inter-cycle
cursor `[rbp-0x38] += 0x10`); a STAGE-2 node OUTSIDE the block
(+0xfbf67..+0xfc07d, with its own key sequence) then REWRITES the
rows 0xA0..0xBF after the mixers and before the writer -- the
mixers own body A, stage-2 owns the digest.

**The mixer arithmetic -- all four families closed on live bytes
(24/24, plus 16/16 for family 1 across two sessions).** Every
mixer: a cycle-key byte selects a planter row through an XOR mask,
the planter byte feeds a family-specific tail, and a masked table
read adds state:
- fam1 (+0xd60): `al = ((c*c + read) ^ FINAL_m)` -- the squaring
  mul measured 11/11;
- fam2 (+0x1a00): same shape, its own masks;
- fam3 (+0x2460): the or/sub/shl tail decoded --
  `cl = ((read - (c3|0x35)) ^ (((read - (c3|0x15))<<3)&0xFF) ^ 0x5F)`;
- fam4 (+0x1390): the nibble tail --
  `cl = (((read - (sel|0xa2)) & 0xF0) | ((read - (sel|2)) & 0x0F)) ^ 0x6D`.
Each mixer carries ITS OWN masks (the full table is
`tools/extract_mixers.py` -> `mixers.json`); the "four-family"
reading flattens them.

**The selector graph and the four-zone theorem.** The live
selectors: mixer-1 `sel = (rbx & 0xFF) ^ 0xFC`, mixer-2
`((rbx>>8)&0xFF)^0x37`, mixer-3 `((rbx>>16)&0xFF)^0xE1` (each
proven on fresh sessions; note `xor ebx, 0x27eb5e18` at +0xe6b41
does NOT execute on live cycles -- CFF routes around the head).
A full selector tape (176 rows = 11 cycles x 16 mixers) is the
measured graph. And the block reads only FOUR masked pointers in
total -- one per family (X1=0x800020c00dc2 for mixers 1/5/9/13,
zone image+0x31080+c; X2/X3/X4 for the other families) -- so the
four dumped zones (load-stable, 386/386 cross-run) cover every
read the block makes.

**The key chain, caught inside the block.** `[rbp-0x48] <- ebx`
at +0xe6c4d (40 taped rows), the tail `ebx = [rbp-0x48] ^
0xa4e7203b` at +0xe6c84 starts the next cycle.

**What stands between the campaign and a white CPIM generator --
every input measured:** the selector weave of mixers 5-16 closed
into formulas from the tape (a paper exercise); `generate_body_a`
-> 160 bytes in Rust; the stage-2 digest node -> 32 bytes (its
rip tape and the depot reference are captured); the SPIM -> key
genesis; and the session/bodyB writers for the full 276. The
capture channel is gdb alone (frida-gum refuses the Bionic
process off-Android: "Unable to locate Android dynamic linker");
one hardware watchpoint at a time; the BP on vdfut768ig
(entry-delta 0x87554) is the reliable gate.

### 5.11e The Rust landing (2026-10-22 night): body A verified 122/122, the digest node transcribed

The assault's closing round: the measured mathematics moves into
the crate, with live parity for body A and an honest gate for
the digest (chronicle: FINDINGS 2026-10-22i, j, k).

**body A in pure Rust (crates/perun-adi-core/src/body_a.rs,
commit c72e0fd).** The sixteen-mixer four-lane block transcribed:
per-mixer final xors, the four zone read offsets (A: c-0x10,
B: c+0x2E, C: c3-0x30, D: c4+0x49 -- the sign slips that once
masqueraded as "family mismatch" were arithmetic errors, fixed
by machine-recomputed read bases), the three tails (the
squaring-mul lane A/B tail with fam1's mul = c*c measured 11/11
while fam2's mul is NOT c^2 on the live route -- the tape's
value is the working multiplier; the or/sub/shl tail of lane C;
the nibble tail of mixer 4). `generate_body_a` assembles the
160 bytes over the measured position ladder. The live parity
test drives it on the run-26 tape against the same run's CPIM:
**122/122, every checkable mixer of every round byte-exact in
pure Rust** -- the three defective tape rows (m12's BP landed
mid-instruction, m14's sat after the final xor, m4's first-round
anomaly) and the out-of-window zone reads are skipped BY NAME,
nothing hidden. The ladder invariant is pinned without live
files.

**The cross-session law, paid for twice:** mixing a run-25
selector tape with the run-26 CPIM scores 0/114 -- the sessions
carry different SPIMs (the ~3h cache lapsed) and the planter is
a per-session table. Same-session inputs are the experiment's
definition, not a nicety.

**The digest node transcribed
(crates/perun-adi-core/src/digest.rs, commit b0ade15).** The
stage-two writer (+0xfbf67..+0xfc07d) decoded from its
disassembly (136 insn, 21 byte-stores): it is NOT a fold
cascade but SHIFT ARITHMETIC packing six session words (W1
[rbp-0xb8], W2 r14, W3 [rbp-0x40], W4 r8, W5 [rbp-0x68], W6
r13) into depot[0xA8..0xBC] through the masked base
0xa879896bfa0398XX whose low 12 bits carry the depot offset
(pos = XX - 0x7CE; 0x87e -> depot[0xB0], verified against the
rowB0 watchpoint hits). The family constants 0x62 / 0x9662 /
0x169662 / 0x64e9699e plus the node's own variants. The eleven
positions 0xA0..0xA7 and 0xBD..0xBF live in untranscribed node
branches -- listed as UNTRANSCRIBED, the honest boundary. The six
words were captured live (run 29: W1=0x6dc88da5 ..
W6=0x1bd35e82, the masked base 0x5786f693fd7de675); that run's
gdb died at the writer stage, so no same-session depot exists
and the live parity test is GATED on the pair's capture -- one
fresh run that logs the words at +0xfbf2d and dumps the depot
at the writer start opens it. The shape invariant (21+11 tiles
the zone exactly; the W1 permutation pinned) runs green without
live files. A CFF lesson banked: a BP at the node's "head"
(+0xfbf00) traps a mid-instruction SIGILL on the live route --
the working capture point is the first store (+0xfbf2d), where
every input slot is still live.

**Where the white generator stands.** Three Rust modules now
carry the depot: the unloader (live-green), body A (122/122
live-green), the digest (transcribed, one run short of live).
The remaining ladder, every step a single measured run or a
decode of already-taped disassembly: the same-session digest
pair; the eleven untranscribed digest positions; the selector
weave of mixers 5-16 (the sel25 tape is the measured graph);
the planter genesis (SPIM -> the 0x2500 stack table); the
genesis of the digest node's frame words; and the session/
bodyB writers for the full 276. Workspace 367 passed / 0
failed, clippy clean; commits 8de85ef, c72e0fd, b0ade15.


### 5.11f The closure era (2026-10-23 → 2026-10-25): the digest law, the selector braid, 276/276, the network runner, and the planter genesis frontier

**Android lane only in this section; the Windows canon (§5.10) is unchanged.** The three-day campaign that followed the Rust landing closed every remaining mathematical surface of the CPIM derivation and moved the project from "transcribed modules with gates" to a fully autonomous white generator with one named missing input (the planter genesis).

**The digest law (final form).** The stage-two digest rows surrendered to a synchronous watchpoint pair armed at the transform entry: the prologue writes depot[0xA0] BEFORE the first node store, so late-armed watchpoints were the cause of every earlier miss. The measured law: the 32 digest bytes are a big-endian layout of EIGHT 32-bit sums, each `w + K (mod 2^32)`, four bytes per block MSB-first, under TWO constants — the prologue half (depot[0xA0]=rcx, [0xA4]=rdx, [0xA8]=r13, [0xAC]=r14) + `0x3ADA8A5E`, the node half (depot[0xB0]=[rbp−0xb8], [0xB4]=[rbp−0x40], [0xB8]=[rbp−0x68], [0xBC]=r8) + `0x9B169662` (and `−0x64E9699E ≡ +0x9B169662`, the two notations are the same constant). The channel words are PHASE-ALIVE: r13 lives through three phases, r14 two, rcx eleven, rdx fourteen — each block is resolved by the register's value ON ITS OWN HIT (a tape replay over the recorded hits, not a static formula). The 0xA0 channel specifically is a prologue `imul ecx,[rcx+0x488a879],0x1f → lea eax,[rcx+0x3ADA8A5E] → shr eax,0x18 → store`. `digest.rs` (DigestInputs/K_LOW/K_HIGH) reproduces all 32 bytes with zero gates on the live pair (754bf75).

**The selector braid.** The sixteen per-cycle selectors decoded from the full block disassembly (block_full_dis.txt): four of them are the rbx-quartet (m1=bl^0xFC, m2=bh^0x37, m3=(ebx>>16)^0xE1, m4=planter_1390[(ebx>>24)^0x85]^5 — the m4 "nibble tail" that once looked like a raw branch is a planter-window indirection); the other twelve ride three cascades of the same term-mask family, `ecx = (x − 2(x&K) + C) ^ R (mod 2^32)`, cascade A: x=r8d×[rbp−0xf8], K=0x5CB1AF98, C=0x2E58D7CC, R=r10d^0x7C010B68; cascade B: K=0xD2CEA9AC, C=0x696754D6, R=r12d; cascade C: r9d^=[rbp−0x78]^0x1E615119, imul r9d,r13d, K=0x1352405E, C=0x09A9202F, R=[rbp−0x148]. The term-mask family is the same algebra as the Windows opcode mask (one engine). Live verification: 16/16 selector formulas × 11/11 cycles (2026-10-23f).

**The four-zone c₁ law.** The zone content is load-stable (baked into `zone_data/`, cross-session 160/160), but the ALIGNMENT is session-live: the static offsets die on a fresh SPIM. The true law: `index = (v − c₁) + 0x100`, with c₁ per family — c1a/c1b=cl, c1c=dl, c1d=RAX(al)=the fam4 giant's selector (a cl-derived c1d is garbage). The weave-backfill (m12 = the selector from the planter tape) closes fam1/2/3 across all ten cycles; the one fam4 tail exception (m15) is `v = the SELECTOR itself` (rax after the s-box xor 0x28), not c3: `b = ((read−(sel|0x35))&0xFF) ^ ((((read−(sel|0x15))&0xFF)<<3)&0xFF) ^ 0x70`, live 10/10. The m4-r1 "raw branch" of session 36 was a coincidence killed by a newer session: the live law is `fold ^ 0x6D` every round; the branch was deleted (dd5722b).

**The full contour closed.** Body A 160/160 → depot 192/192 → container 276/276. The public API `generate_cpim(&SessionInputs)` packs the whole 276-byte container with zero I/O: the version/length header (ver5, 0xa0, 0x34, Bver4) written by the crate, the zones baked in `zone_data/`, the assertions SPIM=347/bodyB=52. `tests/autonomous_cpim.rs` drives the API end to end 276/276 against the live reference pair (8da1232, workspace 371/0). The named carried boundary that remains BEFORE the planter genesis lands: session16 + bodyB52 ride the same-session reference (they are machine-state functions not yet derived), everything else computes.

**The network runner.** `examples/live_provision.rs` speaks the GSA protocol directly on ureq+rustls: the Apple chain pinned as an explicit root store, the akd user agent, the x-mme headers, plist bodies — lookup (the 25.5KB URL bag), start (a fresh 347-byte SPIM), finish (the crate's CPIM, verdict at SPIM match). The measured SPIM law: the server ROTATES the SPIM after every COMPLETED provisioning — a fresh capture and a runner minutes later yield two different SPIMs (sha fc81be59… ≠ 15d7cad0…); the cache is per-attempt (~3h), not per-identity. Consequence: the crate's CPIM is bound to its own session's SPIM, and the planter expand is the one missing input before a live ec=0 (2d706aa).

**The planter: structure, dynamics, and the genesis frontier.** The 0x2700-byte planter decomposes as four 256-byte windows at +0xD60/+0x1A00/+0x2460/+0x1390 — each a COMPLETE PERMUTATION (256/256 unique, bijective), the signature of a key schedule; the head [0..64) is eight 8-byte constants with a repeating mask pattern; ~4% zero bytes. Offline comparison of three sessions' planters (planter_2500/33/34): 254/256 differences per window per pair, the 2 coincidences exactly the birthday-paradox expectation for independent random permutations — NO xor mask, NO shift, NO constant relation. The S-boxes are SESSION-DYNAMIC, keyed by the SPIM: baking is impossible, the genesis (expand_planter) is mandatory. The byte pairs inside a live window (3b 3c, 5a 5d, 22 25 — deltas +1/+3/+5/+7) betray a strict algebraic generator. The fill lives in the INIT phase of the transform's prologue, a relative of the Windows early-series (one engine) (dbc4ebf).

**The genesis hunt (measured dead ends are part of the map).** The planter address is NOT stable across binaries or runs: the online binary's mixer_bt2 (sixteen breakpoints on ALL the planter-read addresses — the only reliable placement, a single BP dies on a rerouted CFF lane) proves planter = the stack slot [rbp−0x30] → 0x7fffffff4af0 (rsp+0x30) with fam1 = 3b3c43445a5d2225696e1116080f7077; but rsp itself floats ~0x100 between runs (env/call-path variance), so a hardcoded rsp offset is not transferable — the SLOT [rbp−0x30] is the only reliable anchor. The offline-SPIM binary (ADI_OFFLINE_SPIM, the network removed from the debug loop) places its planter elsewhere entirely: the step-133300 slot value 0x7ffff78c57c0 points at a CFF dispatcher table (67/256 unique, the repeating 21-84-VAR-af pattern) — an honest self-falsification that removed a false candidate; the real offline-binary planter is still to be located (the signature scan tools/planter_scan.py — four simultaneous 256/256 permutations at the family offsets — is the mechanical finder, ready to run at the first-mixer breakpoint). The stepi mechanism itself is proven end to end: 200k steps execute, the transform completes, the slot writes are logged on a 17-value transition tape from step 500 to 133300. The KDF fill code lives between the transform entry and the first mixer read — the next probe is the slot-anchored poll ([rbp−0x30] → fam1 verification), not a hardcoded rsp offset (e9395e9).

**The offline SPIM path.** adi_test.c reads the 347-byte SPIM from a file (ADI_OFFLINE_SPIM), skipping the network entirely: the transform is pure computation over the SPIM bytes, so the debug loop has no Apple dependency, no timeouts, no rate limits (67a67b1). The container's known loader deadlock (the Bionic netdInit constructor chain under the held linker mutex — anatomically proven, outside our code, cured only by a container restart) is the only environmental blocker; nsrun.sh now recreates the /tmp/pa.so interpreter symlink itself and carries the instant deadlock indicator.

**Where this leaves the lane.** The white generator owns: the container, the anatomy, the unloader, body A, the digest, the selector braid, the zones, the packing — 276/276 with the named carried boundary. The network runner owns the wire. Between the crate and a live ec=0 stands exactly ONE structure: expand_planter(spim, identity) — the four S-box permutations' generation cycle, located between the transform entry and the first mixer, anchored by the [rbp−0x30] slot. Its capture is a slot-poll away; its transcription closes the autonomous generator.
### 5.11g The v26 address census: the fourth zone resolves into the image (2026-11-01)

**Scope and reproducibility.** GDB 12.1 ran the repository's x86_64/Bionic harness on a hosted Ubuntu 22.04 runner. The run used the normal `fetch_libs496.py` path and the real Apple provisioning-start flow; a non-GDB control and the GDB run both exited 0. Apple returned HTTP 200 twice (25,691 bytes and 1,109 bytes); the live response yielded a 347-byte SPIM, and trace-only `ProvisioningStart` returned `rc=0`, `cpim_len=276`. These are provisioning-start measurements, not a claim that this run completed the later finish/OTP exchange. The complete redacted result is `research-runs/planter-trace-41363826141.md` (run `41363826141`, tracer v26); no SPIM/CPIM, raw memory, process pointers, register snapshots, or identity were committed.

**The sixteen read-site census.** The tracer sampled all sixteen known mixer-read sites ten times each (160 stops). Twelve sites resolved to three byte windows in the slot-anchored `0x2700`-byte object, while the remaining four resolved to one module-relative table:

| Family/read surface | Read sites (RVA) | Resolved base | Samples |
|---|---|---:|---:|
| First window | `0xE6B54`, `0xE6CDE`, `0xE6E01`, `0xE6F20` | planter `+0xD60` | 40 |
| Second window | `0xE6BAB`, `0xE6D16`, `0xE6E38`, `0xE6F4E` | planter `+0x1A00` | 40 |
| Third window | `0xE6BF7`, `0xE6D53`, `0xE6E74`, `0xE6F84` | planter `+0x2460` | 40 |
| Fourth zone read | `0xE6C76`, `0xE6DAA`, `0xE6ECD`, `0xE7004` | `libCoreADI.so+0x24070` | 40 |

All observed operands were one-byte reads. The four fourth-zone instructions use the same encoded form, `r14 + rax - 0x6DA8B117`; normalizing the masked base against the module load base gives `libCoreADI.so+0x24070`, with `RAX` as the dynamic index. Across the ten observations per site, the distinct index counts were 7, 8, 9, and 8 respectively. This replaces the earlier unresolved `outside-object` classification for these four sites. It does **not** identify the semantic purpose of every other use of `r14`, nor does an RVA alone establish a high-level symbol name.

**Byte-exact zone cross-check.** At the first resolved fourth-zone read, GDB captured `0x300` bytes beginning at `libCoreADI.so+0x24070`. The capture's first 256 bytes match `fam4_zone.bin` at offset `0x8E` exactly (256/256). The best 256-byte sliding-window matches against `fam1_zone.bin`, `fam2_zone.bin`, and `fam3_zone.bin` were only 5/256, 6/256, and 6/256. The complete 768-byte capture does not equal the complete 768-byte `fam4_zone.bin`; the result proves the exact embedded 256-byte slice, not identity of the whole 0x300-byte region.

- Runtime 0x300-byte region SHA-256: `61f0336ab04a61f1f80a207ee98981cef7cad042231cc3fc1bdf27d6ef0d0f8c`
- First 256-byte runtime table SHA-256: `2c7288c1e94fa04ff724ae26eb3cd3bb7950df9b8701cf1bf3be12559625d457`

This is the live confirmation of the fourth-zone relationship: the four read sites above are backed by a table embedded in the mapped `libCoreADI.so` image, and the bytes read there correspond exactly to a 256-byte slice of the baked `fam4_zone.bin`. Keep this read surface distinct from the planter's own `+0x1390` selector/S-box window: the latter is a different address role and was not reclassified by this comparison.

**The planter anchor and the failed universal signature.** The mutable `[rbp-0x30]` slot was sampled at all 160 mixer stops. Its pointer did not transition; at the first and last sample it still equaled `source+0x20` and the independent writer-base candidate, and the mapped span covered the full `0x2700` bytes. The earlier source-slot-store checkpoint is temporally different: at that earlier store, the slot did not yet equal `source+0x20`; the equality is established by the later mixer-phase samples. A slot-anchored snapshot was therefore retained as the correct measurement point.

The fresh snapshot again rejects the old four-window permutation predicate as a universal condition:

| Window | Changed from pre-transform snapshot | Distinct values at mixer phase | Permutation |
|---|---:|---:|---|
| `+0xD60` | 255/256 | 256/256 | yes |
| `+0x1A00` | 52/256 | 53/256 | no |
| `+0x2460` | 255/256 | 256/256 | yes |
| `+0x1390` | 196/256 | 197/256 | no |
| `+0x1F30` | 256/256 | 256/256 | yes |

A byte-aligned census of the complete 9984-byte object found five 256-byte permutations at offsets `+0x0C50`, `+0x0D60`, `+0x1280`, `+0x1F30`, and `+0x2460`. It did **not** find a final snapshot satisfying the historical four-permutation signature at all four canonical family offsets. The object scan and the window deltas therefore reinforce the previous run's finding: `+0x1F30` is a real permutation-shaped write window, but its semantic role is still open; fam2 and fam4 remain sparse in this live snapshot. The earlier all-four-bijection observation (2026-10-24n) remains a valid result for that capture, not a general invariant of every current live route.

**What is and is not closed.** The mixer-phase anchor is stable; the three in-object read bases and the fourth image-backed zone read are now classified; and the fourth zone has an exact byte-level correspondence with the baked `fam4_zone.bin`. The planter's genesis is still not reconstructed. In particular, this run does not explain the sparse `+0x1A00`/`+0x1390` contents, the `+0x1F30` writer's role, or the full SPIM/identity-dependent construction path. `expand_planter(spim, identity)` remains the named missing generator input. The 33 mapped candidate snapshots and 32 independent writer-window snapshots are evidence from this run, not 33 independent planters or 32 separately proven generators.

**Tooling and artifact.** Tracer v26 adds mapped-address classification for masked module pointers and a redacted runtime-region capture/comparison against the four baked zone files. The run completed with zero breakpoint-installation errors and zero watchpoint setup/callback errors; watchpoints were not used on the production path. CI run: `41363826141`; report: `research-runs/planter-trace-41363826141.md`; code/report commits: `b0d9f6e` (capture/comparison), `8fad385` (report import fix), `671273f` (report commit).

### 5.11h The sparse writers are resolved; all four canonical windows reappear (2026-11-02)

**Scope and reproducibility.** The final v30 run is GitHub Actions run `41379301060`, source revision `6d55659c2eee96853b69bc732f04a596cb8ac922`, with the redacted report committed as `b0e1d50`. GDB 12.1 and the Android x86_64/Bionic harness completed with exit code 0 and zero breakpoint-installation, watchpoint-setup, or watchpoint-callback errors. Apple returned HTTP 200 twice (25,685 bytes and 1,109 bytes); the live response yielded a 347-byte SPIM. The native non-GDB control exited 0 with `ProvisioningStart rc=0` and `cpim_len=276`. The GDB-side trace-only `ProvisioningStart` result was **not observed**, so this run is not evidence that the instrumented path completed the full provisioning exchange. No raw memory, SPIM, CPIM, pointer values, register snapshots, or identity were committed.

**The two sparse-window writers are now identified.** The earlier hardware-tail probes from runs `41366750762` through `41369503883` established a write at fam2 `+0x1AFF` and fam4 `+0x148F`, but the candidate store addresses needed correction. Run `41378982858` resolved both candidates by matching the actual effective address and the post-write instruction boundary. Run `41379301060` then instrumented the exact sites directly:

| Window | Confirmed store RVA | Exact instruction | Direct hits | Unique indices | Base minus source |
|---|---:|---|---:|---:|---:|
| fam2 `+0x1A00` | `0xE2508` | `mov BYTE PTR [rdi+rcx+0x1A00],r14b` | 256 | 256/256 | `+0x20` |
| fam3 `+0x2460` | `0xE25C2` | `mov BYTE PTR [rdi+rax+0x2460],r8b` | 256 | 256/256 | `+0x20` |
| fam4 `+0x1390` | `0xE26AA` | `mov BYTE PTR [r8+rax+0x1390],r13b` | 256 | 256/256 | `+0x20` |
| fifth `+0x1F30` | `0xE24C9` | `mov BYTE PTR [rdi+r15+0x1F30],cl` | 256 | 256/256 | `+0x20` |

Every direct writer breakpoint was enabled and resolved. Each callback entered 256 times in the target transform, produced 256 samples, and had zero sampling errors. The fam2 candidate `0xE250C` is rejected: it decodes as `add BYTE PTR [rdx],bl`, and its computed effective address does not equal the watched byte. The fam4 candidate `0xE26AE` is rejected: it decodes as `nop`. The actual fam4 store is at `0xE26AA`. Thus the fam2/fam3/fam4/fifth byte-store sites and their full index coverage are now directly established; the remaining task is to derive the index and value recurrences rather than infer them from window shape.

Fam1 remains a distinct transport path through `0xFB05B`/`0xFB075`; the final object contains a full fam1 permutation, but this run's direct-writer coverage table does not claim a corresponding 256-hit direct-site census for that transport loop.

**The four-family permutation signature returns in this capture.** At the slot-anchored `0x2700)-byte object, all four canonical windows were 256/256 unique: fam1 `+0xD60`, fam2 `+0x1A00`, fam3 `+0x2460`, and fam4 `+0x1390`. The fifth `+0x1F30` window was also a permutation. A byte-aligned scan of the full 9984-byte object found seven permutation windows:

| Object offset | Cycle count | Fixed points | Cycle-length histogram |
|---:|---:|---:|---|
| `+0x0C50` | 4 | 1 | `1:1, 14:2, 227:1` |
| `+0x0D60` | 4 | 2 | `1:2, 127:2` |
| `+0x1280` | 3 | 0 | `6:1, 71:1, 179:1` |
| `+0x1390` | 20 | 1 | `1:1, 5:3, 15:16` |
| `+0x1A00` | 2 | 1 | `1:1, 255:1` |
| `+0x1F30` | 2 | 1 | `1:1, 255:1` |
| `+0x2460` | 2 | 1 | `1:1, 255:1` |

The extra permutations at `+0x0C50` and `+0x1280` have no established role. The v30 window-evolution table reports 255/256 changed bytes in each canonical family window and 256/256 in the fifth window.

This does **not** invalidate the sparse observations from runs `41203625495` and `41363826141`: those counts remain correct for their respective snapshots. The combined record now demonstrates that the canonical windows' permutation status is capture-dependent. Consequently, the four-permutation signature is neither a universal requirement for identifying the active planter nor a property that can be assumed absent; table content and object identity must be measured separately.

**Sampling boundary and test status.** The active `[rbp-0x30]` slot equaled `source+0x20` and the writer-base candidate at the first and last recorded mixer sample, with zero pointer transitions; only **one** of the sixteen mixer-read samples was recorded in this run. The global process-memory signature scan did not run, although the captured object itself was scanned byte-aligned. The report says the GDB-side trace-only `ProvisioningStart` result was not observed. CI did compile the core and ran its library unit tests: **20 passed, 0 failed, 4 ignored**. The live body-A, full-depot and autonomous CPIM parity tests remain ignored unless explicitly enabled with same-session artifacts. A successful workflow therefore validates the instrumentation run and its redacted writer evidence, not a fresh 160/160 mixer census or SPIM-only CPIM generation.

**What remains open.** The exact writers and index coverage for fam2/fam3/fam4 are now known; the actual arithmetic generating those indices and values is not yet a SPIM/identity-only derivation. The fam1 transport mechanism, the meaning of the fifth `+0x1F30` window and the extra `+0x0C50`/`+0x1280` permutations remain to be explained. Most importantly, `expand_planter(spim, identity)` is still unresolved. The latest run does not close that genesis frontier.

**Tooling and artifacts.** Tracer v30 corrects the fam2 writer address to `0xE2508`, adds fam4 at `0xE26AA`, and removes the false fam4 candidate `0xE26AE`. Code commit: `6d55659`; workflow: `41379301060`; report: `research-runs/planter-trace-41379301060.md`; trace note: `tools/planter_trace.md`. The report is redacted; raw runtime artifacts remain ephemeral.

## 6. Benchmarks

### 6.1 Methodology

- Host: AMD EPYC 7742 (4 vCPU visible), Linux 7.1.10-xanmod1. Perun built with Rust 1.98.0, release profile; the oracle built with Go 1.24.4 against the Unicorn 2.1.1 blob its upstream Makefile pins and vendors. Live network (Apple endpoints, HTTPS) for both sides.
- Both sides run their public, unmodified artifacts. The oracle is t0rr3sp3dr0/sapsigner, cloned fresh from GitHub for these measurements (commit `883ede5`) and built with its own `make vendor build`; not one line of it was touched. Perun is the release binary built from this repository exactly as shipped. Every number in this section comes from one command per side (§ 6.6) — neither binary contains any instrumentation.
- Perun's per-phase figures are read from its own stdout reports. The stock oracle prints no phase timings at all; it reads the payload on stdin and writes the signature to stdout, so its costs are compared at the process level only. An earlier revision of this file carried per-round, compute-only oracle figures taken from temporary in-source timers; they are gone. Numbers that require patched sources cannot be reproduced from the public artifacts, so they do not belong in a public table.
- Process-level accounting comes from the kernel's `rusage` via `wait4(2)`: `ru_maxrss` is the kernel-tracked peak-RSS high-water mark, CPU time is `ru_utime + ru_stime`, wall is the monotonic clock across the whole process. N=3 runs per side, sequential, live endpoints.
- Both sides run the same image corpus (§ 2) and the same 27-byte payload through the same protocol steps. Perun parity criteria: context address 0x7ff7b0000250, 354-byte request, FNV state 0x6094ba41ca7bf5a8, 1428-byte reply acceptance, 501-byte signature — every perun run passed every criterion. The oracle derives its hardware identity from the host's network interfaces; in this container the interface it selects carries no hardware address, so its block measures 485 bytes instead of the 501 a MAC-bearing host produces. It executed the identical protocol steps and exited 0 on every run.

### 6.2 Per-phase latency (perun, from the tool's own reports)

| Phase, as the release binary reports it | Mean (N=10) | Min–max |
|---|---|---|
| Image mapping (4 images, streaming loader) | 31.6 ms | 27.0–44.6 ms |
| SAPInit | 0.640 ms | 0.558–0.881 ms |
| SAPExchange (Round 1 + Round 2 combined) | 215.1 ms | 180.6–252.7 ms |
| SAPSign | 1.06 ms | 0.962–1.211 ms |

Re-measured 2026-09-24 at N=10 (the previous N=3 figures were 39.8 / 0.613 / 201.5 / 1.09 ms); every run returned the 501-byte signature and the reference context address `0x7ff7b0000250`. Perun is the only side here, so this table is a single-session measurement. The SAPExchange row is the complete two-round window exactly as the shipped binary reports it: round-1 guest computation, the HTTPS POST to `signSapSetup`, and round-2 guest computation, end to end. The rounds are not split. Splitting them would take in-source timers the public binary does not carry, and this table holds only numbers a reader can reproduce with the commands of § 6.6. The window's spread (181–253 ms over ten runs) moves with the network round-trip to Apple's endpoint, not with guest work. The image-mapping row is context from the same command, not a protocol step.

### 6.3 Whole-process resources (kernel `rusage`)

| Metric | Oracle (N=3, 2026-09-02) | Perun (N=10, 2026-09-24) |
|---|---|---|
| Wall clock, whole process | 8.97–9.28 s (mean 9.09 s) | 0.222–0.312 s (mean **0.259 s**) |
| Peak RSS (`ru_maxrss`) | 225.1–252.8 MiB (mean 234.4 MiB) | 9.4–9.6 MiB (mean **9.5 MiB**) |
| CPU time, user + sys | 7.42–7.53 s (mean 7.46 s) | 0.074–0.107 s (mean **0.083 s**) |

**The two columns come from different sessions, so treat the ratios as an order of magnitude, not a measurement.** Perun was re-measured at N=10 on 2026-09-24 against the live endpoints; the oracle column is the 2026-09-02 session at N=3 and could not be re-run — its build vendors a pinned Unicorn 2.1.1 blob from `ghcr.io`, which now answers `401` to an anonymous pull, so the reference binary cannot be rebuilt in this environment without a registry token. Against those carried-over figures perun is ~35× faster on wall clock, ~89× on CPU and ~8.6× smaller on peak RSS. Every run in the fresh perun set exited 0 and produced the 501-byte signature.

Both sides talked to the live endpoints during every run of their own session. The stock oracle's wall and CPU include a full asset fetch on every run — upstream `sapsigner` ships no cache, so each run re-streams the same ~32 MB tail slice of the public package that perun fetches once and keeps (§ 6.4). Perun's figures are its warm path: images and certificate from the on-disk cache, one live protocol POST. Its 9.5 MiB peak is the guest mappings (CommerceKit's 1.4 MiB, since CoreFP's `__TEXT` is no longer touched), the runtime, and the pinned rdtsc tables. It is 9.5 MiB and not 27.1 because CoreFP is no longer patched and the ICXS blob is no longer resident: the census emptied the first table and the icxs service preads on demand. The oracle's is the Unicorn engine plus five mapped guest images.

### 6.4 Cold start and the two asset models

Both tools read the same ~32 MB tail slice of the public 1.28 GB update package (2.5% of it), but they pay for it differently. Perun pays once: the first run on a machine with no assets resolves the package's xar table of contents (a few KB), locates the compressed payload, range-reads the tail slice holding the commerce images, verifies all four SHA-256 pins, and writes the cache ($PERUN_DIR/cache/sap, default ~/.perun/cache/sap) — measured live on two days, **8.4 s and 8.1 s wall for ~32 MB** transferred. Every later run is warm; § 6.2 and § 6.3 are warm numbers. The stock oracle pays on every run: upstream ships no cache, so its 9.09 s mean wall in § 6.3 carries the same fetch each time. The measured tail geometry (block boundary, cpio prefix skip) is pinned in perun's fetcher and re-validated per run by the same SHA-256 constants the loader enforces, so a changed upstream layout fails loudly instead of producing a bad mapping.

### 6.5 Comparative table

| Tool | Engine | Whole-process cost (this host, N=3) | Deps |
|---|---|---|---|
| Perun (this work) | native Mach-O projection | 0.259 s wall / 0.083 s CPU / 9.5 MiB peak (warm) | pure Rust + libc |
| sapsigner (2024, stock, the measured oracle) | Unicorn TCG | 9.09 s wall / 7.46 s CPU / 234.4 MiB peak | Go + cgo + libunicorn 2.1.1 |
| majd/ipatool ≥ 2.4.0 | Unicorn TCG (purego) | same engine family; not re-benched here | Go + prebuilt unicorn |
| Signum `sapsigner.exe` (2026-08) | Unicorn TCG (sapsigner lineage) | same engine family; not re-benched here | closed GUI shell |

Only the stock sapsigner oracle was re-benched on this host; the ipatool and Signum rows cite engine-family equivalence (the same Unicorn TCG core running the same guest corpus) and are marked as such rather than measured.

### 6.6 Reproduction

Everything above reproduces from two public artifacts, one command per side.

```bash
# Oracle: the reference Unicorn signer, stock build from a fresh clone.
# It reads the payload on stdin and writes the signature to stdout.
git clone https://github.com/t0rr3sp3dr0/sapsigner && cd sapsigner/impl/emu
make vendor build          # vendors the pinned Unicorn 2.1.1 blob, builds sapsigner.out
printf 'perun native SAP smoke test' | ./sapsigner.out > sig.bin

# Perun: the release binary from this repository, explicit assets directory.
cd <perun-checkout> && cargo build --release -p perun-cli
./target/release/perun sap <assets-dir> --mac AA:BB:CC:DD:EE:FF

# Process-level accounting for either side, from the same rusage source the
# kernel hands to wait4(2) — wall, user+sys CPU, peak RSS:
/usr/bin/time -v <command> 2>&1 | grep -E 'Elapsed|User time|System time|Maximum resident'
```

The first perun command without an assets directory fetches the images itself (~32 MB from the public package, one-time, § 6.4); every later run is warm.

### 6.7 ADI lane: reproduction and the verification log (2026-09-03, tree at the then-HEAD)

### 6.7 ADI lane: reproduction and the verification log (2026-09-03; current commands 2026-09-28)

**Current reproduction, replacing the ones below where they disagree.** These produce every result in §5.8; `D` is the `CoreADI64.dll` path and `L` its `libs` directory.

```bash
cargo build --release -p perun-cli

# stage 1 and 2, and the barrier: the shape that reaches invalidParams2.
#   flags >= 8, a non-NULL pointer at 0x19db98, and a 4-byte version header.
./target/release/perun call "$D" vdfut768ig 0xcfe0b46a ctx 0 0 \
    --poke=scratch+0x3=0x2 --poke=ctx+0x8=0x10 --poke=ctx+0xc=0x0 \
    --poke=ctx+0x0=scratch --poke=0x19db98=scratch

# the three recognised selectors differ from the four unrecognised ones, and the
# comparison is exact: only 0x632b8d6e passes, its neighbours do not.
./target/release/perun call "$D" vdfut768ig 0x632b8d6e ctx 0 0 \
    --poke=ctx+0x0=scratch --poke=ctx+0x8=0x10 --poke=ctx+0xc=0x0 \
    --poke=scratch+0x3=0x2 --poke=0x19db98=scratch

# what the flattened body reads: two globals, named in the order it reads them.
PERUN_SEAL_DATA=1 ./target/release/perun call "$D" vdfut768ig 0xcfe0b46a ctx 0 0 \
    --poke=ctx+0x0=scratch --poke=ctx+0x8=0x10 --poke=ctx+0xc=0x0 \
    --poke=scratch+0x3=0x2 --poke=0x19db98=scratch

# the register-triggered walk: 1.2 s, stops where -45018 was being published.
PERUN_STEPS=2000000 ./target/release/perun call "$D" vdfut768ig 0xcfe0b46a ctx 0 0 \
    --poke=ctx+0x0=scratch --poke=ctx+0x8=0x10 --poke=ctx+0xc=0x0 \
    --poke=scratch+0x3=0x2 --poke=0x19db98=scratch

# proof that a code site executes at all -- 0x6602d is the control that traps,
# 0x8f69d is the -45020 publisher that does not.
./target/release/perun call "$D" vdfut768ig 0xcfe0b46a ctx 0 0 \
    --poke=ctx+0x0=scratch --poke=ctx+0x8=0x10 --poke=ctx+0xc=0x0 \
    --poke=scratch+0x3=0x2 --poke=0x19db98=scratch --patch=0x6602d=cc90909090

# the caller, which now loads and runs here.
./target/release/perun run /path/to/iTunes/CoreFP.dll
```

Two properties of this harness that cost real time and will do so again: **`--patch` needs its `0x` prefix** (`--patch=6602d=…` exits 2 with "bad --patch rva"), and **`perun seq` ignores `--patch` entirely**, so an `int3` probe run through `seq` reports a site as not executing when the patch was never applied.

Every Phase-1 claim reproduces with the shipped binary or a stock tool; the method column names it. No source modification, no one-off instrumentation.

```bash
cargo build --release -p perun-cli
./target/release/perun info  /path/to/CoreADI64.dll
./target/release/perun run   /path/to/CoreADI64.dll --verbose
./target/release/perun call  /path/to/CoreADI64.dll vdfut768ig 0 scratch --verbose

# live object behind the provisioning gate:
./target/release/perun call  /path/to/CoreADI64.dll vdfut768ig 0 scratch \
    --peek=0x19dda0 --peek-ptr=0x19dda0

# the two-trampoline experiment (immediates zeroed, lengths preserved):
./target/release/perun call  /path/to/CoreADI64.dll vdfut768ig 0 scratch \
    --patch=0x66c2d=bf00000000 --patch=0xb5b49=bf00000000

# a multi-call session in one process (§ 5.8):
./target/release/perun seq   /path/to/CoreADI64.dll vdfut768ig --script=session.txt
```

`perun call` reports each invocation as `call#N <export>(...)` and dumps every non-zero qword of the scratch page as `scratch[<offset>] = <value>`, or a single `scratch: all zero (no output written)` line when the guest wrote nothing. An earlier form printed only `scratch[0..64]` as a hexdump; sweeps that filter the dump by the offsets they poked themselves must filter per-qword lines instead.

| # | Assertion | Method (command family) | Result |
|---|---|---|---|
| 1–20 | **2026-09-03, against the earlier single-gate model. Rows 6, 8–13 are superseded: the gate is three stages, not one (§5.8, rows 21–27). Kept because the byte-level facts they record still hold — the disassembly, the import census and the sweep methodology were not invalidated, only the conclusion drawn from them.** | | |
| 1 | PE32+ x86_64, 7 sections, base 0x7c800000 | `perun info` / `perun call --verbose` | Confirmed (entry 0x131b00, sections .text .rdata .data .pdata .gfids .rsrc .reloc) |
| 2 | Statically linked MSVC CRT, no network imports | `objdump -x` import tables | Confirmed (kernel32 93 / advapi32 7 / shlwapi 2 / shell32 1; zero network names; zero CRT DLLs) |
| 3 | Exports: vdfut768ig + cvu8io98wun | `perun call` on both names resolves | Confirmed (2 exports) |
| 4 | DllMain TRUE, 0 traps, 113 APIs | `perun run --verbose` | Confirmed ("DllMain returned TRUE", no trap lines, "shim table 113 APIs") |
| 5 | cargo test 11/11, clippy clean, fmt clean | `cargo test/clippy/fmt` | Confirmed |
| 6 | cmd 0..255 → 0xffff5016, uniform; no file/registry/mutex/enum API in the trace | 256 × `perun call <cmd> scratch`, trace scan | Confirmed (256/256 uniform; all forbidden families absent) |
| 7 | NULL param → 0xffff5036 | `perun call` without scratch | Confirmed |
| 8 | Trampoline bytes: `bf 16 50 ff ff` @ 0x66c2d, `bf 26 50 ff ff` @ 0xb5b49, each followed by `jmp rcx` | `objdump -d --start-address` | Confirmed |
| 9 | 37 sites of the 5016 immediate in .text | `objdump -d` textual scan | Confirmed (37) |
| 10 | Gate: `test %rdx,%rdx` early; default error `0xffff5036` | `objdump -d` entry region | Confirmed |
| 11 | Gate check double deref: `cmp qword ptr [rcx − 0x4f7e9322], 0` @ 0x5b20f | `objdump -d --start-address` | Confirmed |
| 12 | Runtime gate global → heap object; live dump | `perun call ... --peek=0x19dda0 --peek-ptr=0x19dda0` | Confirmed (object[0..64]: first qword 0, then sub-object pointers) |
| 13 | adi dir present/absent/dummy-blob → same 0xffff5016, no CreateFile | create/remove directory + `perun call` | Confirmed |
| 14 | File I/O concentrated at 0x1339d0–0x13f6c5 (15 indirect sites) | `objdump -x` IAT + `objdump -d` call-site scan | Confirmed (CreateFileW 5, ReadFile 3, WriteFile 6, SetFilePointerEx 1 — all inside the span) |
| 15 | Single-trampoline zeroing → 0xffff5026; both → 0x0, hollow success | `--patch=0x66c2d=…` / both `--patch=` | Confirmed (returns 0xffff5026 / 0x0; API trace identical to baseline) |
| 16 | fpinit fpdi endpoints live | `curl` GET probe | Confirmed (HTTP 405 — present, POST-expecting) |
| 17 | −45034 = 0xffff5016 (signed); −45061 = kADINotProvisioned per prior ADI research | arithmetic + project's Android-ADI research notes | Confirmed |
| 18 | Only "adi" string in image: `Global\adi-pb-unique` | `strings`/binary scan | Confirmed |
| 19 | Trap stubs absolute `jmp [rip+0]`; FakeTEB via ARCH_SET_GS, FS untouched | source inspection (stub.rs, teb.rs) | Confirmed |
| 20 | Multi-call session driver: one image load, one `DllMain`, scripted calls in one process; `--load` buffer usable as a token in any option order; `PERUN_SEQ=N` repeats one call in-process | `perun seq … --script=FILE`, `perun call … --load=NAME=FILE`, `PERUN_SEQ=3 perun call …` | Confirmed (DllMain TRUE, 113 shim APIs, spim-first block reaches the header validator at `0xffff5026`; three repeats execute in one process) |

| 21 | Gate is three stages: `unknownAdiCallFlags` → NULL check at `0x19db98` → `invalidParams2` | sweep each field with a control | Confirmed (`+0x08` ≥ 8 passes stage 1; any non-NULL at `0x19db98` passes stage 2; stage 3 returns `0xffff5036` regardless of packet) |
| 22 | `-45034` is `unknownAdiCallFlags`; `struct[+0x08]` is a flag word, not a size | `AdiErrorCode` enum, then bit-by-bit sweep of `+0x08` with `+0x0c`=0 | Confirmed (bits 0/1/2 each return `-45034` alone; every value with bit 3 set passes) |
| 23 | The packet is four bytes: `+0x00..+0x02` zero, `+0x03` = 1 or 2 | single-byte sweep over `+0x04`..`+0x2c` and over `+0x00`..`+0x03` | Confirmed (no byte past the header changes the result; a BE length in `+0x04`..`+0x07`, a 48-byte struct, 28 bytes of padding and a real 347-byte SPIM all give `0xffff5024`) |
| 24 | Five selectors recognised, matched by equality | 9 candidates × one call each | Confirmed (`0xb0eda7af`, `0xcfe0b46a`, `0x3e58e7f9`, `0x632b8d6e`, `0x85fe63b0` → `-45020`; `0xb23c691e`, `0xc774d292`, `0x4069d332`, `0x4069d333`, `0` → `-45019`). `0x632b8d6e−1`, `+1` → `-45019` |
| 25 | The success opcode is `0xcfe0b46a`; `0x3e58e7f9` runs after success | the ordered Android dump: the `SUCCESS` banner follows call 6 | Confirmed (call 6 is `0xcfe0b46a` with a 48-byte payload; calls 7–8 are `0x3e58e7f9`) |
| 26 | The body consults far more than two globals: `0x19d088`, `0x19db98`, `0x19dba0`…`0x19dd90`, `0x19dda0`, `0x19dda8`, `0x19e9c8` | `PERUN_SEAL_DATA=1` — seal `.data`, report each faulting access, then **re-seal** so the next one also faults | **Corrected 2026-09-29.** 42 accesses over 36 addresses. The earlier "exactly two globals" was an instrument defect: the page was unprotected on first fault and left open, so the log counted *pages*, and three globals share the page at `0x19d000` |
| 27 | `0x19db98` opens the path; `0x19d088` selects the other branch; `0x19dda0` faults when non-NULL | sweep of `.data` `0x19d000`–`0x19f0a0`, one qword at a time | Confirmed (3 of 85 qwords change the result) |
| 28 | No filesystem, dynamic-load or hardware call on the Windows path | `PERUN_TRACE=1` over `DllMain` and every call shape | Confirmed (only `LoadLibraryExW`, loader static phase; no `CreateFileW`/`ReadFile`/`PathAppend`/`GetFileAttributesW`/`SHGetFolderPathW`; no `GetProcAddress`) |
| 29 | Hardware APIs are statically imported but never called; note the ANSI forms | import table scan of `CoreADI64.dll` + `PERUN_TRACE=1` | Confirmed (`RegOpenKeyExA`, `RegQueryValueExA`, `RegCloseKey`, `GetVolumeInformationW` imported; `GetAdaptersAddresses` absent from the image; none called) |
| 30 | `CoreADI64.dll` loads `DllMain` TRUE, 113 shims, no unresolved import | `perun run` | Confirmed (two shims added this round: `GetModuleFileNameW`, `IsValidCodePage`) |
| 31 | The Android convention transfers: `rcx` selector, `rdx` frame | unobfuscated caller `libstoreservicescore.so` at RVA `0x1dbd23`–`0x1dbd2d`, plus the GOT-slot dumper | Confirmed (`mov %r15d,%edi ; mov -0x220(%rbp),%rsi ; call *0x255820`; 16 dumps in one run) |
| 32 | `dlsym` interposition cannot work on this caller | the caller resolves with `dlsym(handle, …)` | Confirmed by construction: a handle-scoped lookup never consults an `LD_PRELOAD` export. The GOT-slot swap at `0x255820` is the working mechanism |
| 33 | `r8`/`r9` are read but inert | 8 combinations over `{0, 1, scratch, ctx}` each | Confirmed (all identical) |
| 34 | The `-45002` front is at `0x5b094`–`0x5b7xx`, not `0xd6560` | `PERUN_STOP_CODE=0xffff5036` walk, then a hardware breakpoint on the CFF table load | Confirmed (the value is in `edi` by instruction 57 at RVA `0x5b0ae`; `0x15fc90` has 1 324 rip-relative references) |
| 35 | The gate object is allocated by the library, not supplied by the host | hardware **write** watchpoint on `0x19dda0` | Confirmed (`0x5b517 lock cmpxchg %rcx,(%rbx)`, 0 → a host heap pointer; the address comes from `[rsp+0x710]`, never a literal) |
| 36 | `-45002` is a precondition of the export | two opcodes × seven frame shapes, plus `cvu8io98wun` first | Confirmed (all fourteen runs return `0xffff5036`; `cvu8io98wun` returns 0 and changes nothing) |
| 37 | `%r11` at `0xd6560` is a guest stack local; no vector is present | hardware breakpoint at `0xd6583` | Confirmed (`r11 = rsp + 0x370`; `[+0x08] == [+0x10]` byte-for-byte and non-zero; `[r11+0x20]` is a copy of the derived key) |
| 38 | The five recognised opcodes are a sweep sample, not a set | byte scan of the whole image | Confirmed (none of the five appears as a raw dword; `0x4069d333` appears 17 times, some as `cmp ecx,imm32`) |
| 39 | The gate object is `HeapAlloc(flags=0, size=0x28)` and is not zeroed | `HeapAlloc` in the trace, correlated by address against a gdb run in the same process | Confirmed (`flags=0x0` → `malloc`, so the two zero qwords are the arena's, not the library's; a 40-byte block has no qword at `+0x28`) |
| 40 | Nothing writes the gate object after the `cmpxchg` publishes it | four hardware write watchpoints on `+0x00`…`+0x18`, armed at `0x5b51c` | Confirmed (armed to the end of the call, zero hits — build-then-publish) |
| 41 | `0x19e9c8` is the heap handle, not a CFF offsets table | gdb decode at `0x1353ae`, with the observed `rbx` matched against the allocation log | Confirmed (`mov rcx, [0x19e9c8]` then `call HeapAlloc`; `rbx=0x228` matches `HeapAlloc(flags=0x0, size=0x228)`) |
| 42 | `cvu8io98wun` is not part of the provisioning path | GOT hook on `0x255818` over a complete successful Android run | Confirmed (slot swapped, hook armed, **zero calls**: eight `vdfut768ig` calls, `SUCCESS`, both headers) |
| 43 | `HeapSize` is never called on this path | `HeapSize` in the trace, the shim-side count | Confirmed (0 calls, return code unchanged — the old constant 16 was load-bearing for nothing measured) |
| 44 | The gate object is initialised by the library, at `0x5b321`–`0x5b32f` | hardware write watchpoints on the block, armed before `run` at the address ASLR fixes, filtered to guest addresses | Confirmed (`pxor`/`movdqu` zeroes `+0x00`/`+0x08` in one store, then three register moves fill `+0x10`/`+0x18`/`+0x20`; straight-line, unconditional) |

Artifacts from the sweep (the 256-command histogram and the objdump-based verifiers) are diagnostic and untracked; none ships with the repository.


---

## 7. Ecosystem Context

The August-2026 enforcement wave ("empty 403 / 204 on login") broke every third-party storefront client that lacked the action signature. Three independent solution families emerged within days of each other:

| Family | Representative | Engine | Status |
|---|---|---|---|
| Emulated SAP (Unicorn TCG over the 10.9 images) | reference signer (2024, § 8); majd/ipatool v2.4.0 (2026-08-28) | QEMU-derived JIT | works, minutes-scale first login, external C dependency |
| Native system CommerceKit | ipatool-sapfix (macOS-only, cgo `CKSigningSession`) | host OS | macOS-only, intermittent |
| Rust rewrites of the reference tool | ipatool-rs (uncor3, Kosthi) | vendored emulator / native | early-stage (2026-09); drive the same wire |
| **Native projection (this work)** | Perun | Linux `mmap` + SysV shims, pure Rust | same protocol, 0.26 s warm session incl. live network (see § 6.3); full StoreKit client lane on top (login+2FA → search → purchase → download, live E2E 2026-09-07) |

The commerce gate is a client-attestation gate, not a content-decryption mechanism, and the same 2013 engine satisfies it — the August community consensus that a hardware Secure Enclave was mandatory was falsified on 2026-08-28 when emulated software signatures were accepted by the live endpoints.

## 8. Prior Art, Credits, and Acknowledgments

This work stands on prior research it did not invent, and claims priority only for what it measured itself (the native-projection runtime, the memory invariants of § 4, the poison-test falsification of the FS/GS hazard, the `DisposeStorage` bridge-address convention, and the benchmarks of § 6):

1. **t0rr3sp3dr0/sapsigner** (public since 2024-05, Apache-2.0) — the original open demonstration that the 10.9 commerce pair, driven through a Unicorn interposer with degenerate CF/IOKit/DiskArbitration answers, performs the complete SAP handshake against live Apple endpoints. Perun's shim semantics (§ 4.5) deliberately reproduce its interposer's return values, and its tooling served as this project's differential oracle throughout. Without this prior art the project would have started from a much darker room.
2. **majd/ipatool** (MIT) (and its v2.4.0 SAP runtime, merged 2026-08-28) — the production-grade client that restored third-party storefront access at ecosystem scale, and the de-facto reference for asset acquisition (HTTP-range download of the public update package, SHA-256-pinned extraction of the images). Its Unicorn runtime independently confirms the protocol steps of § 5.
3. **unicorn-engine/unicorn** (GPL-2.0) — the CPU-emulation framework the reference oracle of § 6 runs on (version 2.1.1, vendored by the oracle's own build). It is credited here because the measurements of § 6 compare against it; no Unicorn code is linked into, derived from, or redistributed with perun. The runtime exists precisely because that engine's cost profile did not fit the target use.
4. **The 2026-08 community RE wave** — issue threads on the commerce gate (#513/#520/#522/#523/#526/#528) and the Secure-Enclave PAT analysis that correctly described the modern client while (transiently) mispredicting the server's enforcement; both threads shaped the terminology audit of § 5.4.
5. **lazyeel** — Perun itself: the native loader/shim runtime, the phase-1 ADI provisioning-gate analysis (`CoreADI64.dll`), and this document.

Perun's implementation shares no code with the above; the obfuscated names, offsets, and protocol facts are independently derived from Apple's public binaries and live endpoints (byte-verifiable with § 2's digests).

### 8.1 Third-party crates: runtime and compile-time

The dependency set, read from `cargo metadata` at the target triple, with each licence taken from the crate's own manifest. The split matters for compliance scanners (FOSSA, Black Duck) and for NOTICE obligations under Apache-2.0/MIT, which attach to code compiled into the distributed binary (object form). The two tables below are generated — `python3 tools/gen_license_tables.py`, and `--check` to detect drift — so a dependency bump cannot add a crate that no notice names.

<!-- BEGIN GENERATED: license-tables -->
**Runtime — compiled into the `perun` ELF (36 crates):**

| Crate | Version | License | Author / repository | Role |
|---|---|---|---|---|
| `adler2` | 2.0.1 | MIT | Jonas Schievink, oyvindln (oyvindln/adler2) | transitive under ureq |
| `base64` | 0.23.1 | MIT | Marshall Pierce (marshallpierce/rust-base64) | transitive under ureq |
| `bytes` | 1.12.1 | MIT | Carl Lerche, Sean McArthur (tokio-rs/bytes) | transitive under ureq |
| `bzip2` | 0.6.1 | MIT | trifectatechfoundation/bzip2-rs | bzip2 for the first-run asset fetcher; 0.6 resolves to `libbz2-rs-sys`, a pure-Rust libbzip2, so this is not a C dependency |
| `cfg-if` | 1.0.4 | MIT | Alex Crichton (rust-lang/cfg-if) | transitive under ureq |
| `crc32fast` | 1.5.1 | MIT | Sam Rijs, Alex Crichton (srijs/rust-crc32fast) | transitive under ureq |
| `flate2` | 1.1.10 | MIT | Alex Crichton, Josh Triplett (rust-lang/flate2-rs) | gzip and zlib behind ureq's `gzip` feature |
| `getrandom` | 0.2.17 | MIT | The Rand Project Developers (rust-random/getrandom) | OS entropy for the account vault's salt and the SAP signature |
| `http` | 1.5.0 | MIT | Alex Crichton, Carl Lerche, Sean McArthur (hyperium/http) | the HTTP/1.1 message model under ureq |
| `httparse` | 1.10.1 | MIT | Sean McArthur (seanmonstar/httparse) | transitive under ureq |
| `itoa` | 1.0.18 | MIT | David Tolnay (dtolnay/itoa) | transitive under ureq |
| `libbz2-rs-sys` | 0.2.5 | bzip2-1.0.6 | trifectatechfoundation/libbzip2-rs | transitive under bzip2 |
| `libc` | 0.2.189 | MIT | The Rust Project (rust-lang/libc) | host libc ABI: mmap, sigaction, ucontext, wait4 |
| `linkme` | 0.3.37 | MIT | David Tolnay (dtolnay/linkme) | `distributed_slice` — the shim-table registration macro; the emitted linker sections and runtime slices land in the binary |
| `linkme-impl` | 0.3.37 | MIT | David Tolnay (dtolnay/linkme) | proc macro for `linkme`; the code it generates is linked in |
| `log` | 0.4.34 | MIT | The Rust Project Developers (rust-lang/log) | transitive under ureq |
| `memchr` | 2.8.3 | MIT | Andrew Gallant, bluss (BurntSushi/memchr) | transitive under ureq |
| `miniz_oxide` | 0.9.1 | MIT | Frommi, oyvindln, Rich Geldreich richgel99@gmail.com (Frommi/miniz_oxide/tree/master/miniz_oxide) | the DEFLATE decompressor under flate2 |
| `once_cell` | 1.21.4 | MIT | Aleksey Kladov (matklad/once_cell) | transitive under ureq |
| `percent-encoding` | 2.3.2 | MIT | The rust-url developers (servo/rust-url) | transitive under ureq |
| `ring` | 0.17.14 | Apache-2.0 AND ISC | briansmith/ring | crypto primitives under rustls: SHA-256, HMAC, AES-GCM, ECDSA |
| `rustls` | 0.23.45 | MIT | rustls/rustls | TLS 1.2/1.3 for every App Store and CDN connection |
| `rustls-pki-types` | 1.15.1 | MIT | rustls/pki-types | transitive under ureq |
| `rustls-webpki` | 0.103.15 | ISC | rustls/webpki | certificate chain verification under rustls |
| `serde` | 1.0.229 | MIT | Erick Tryzelaar, David Tolnay (serde-rs/serde) | transitive under ureq |
| `serde_core` | 1.0.229 | MIT | Erick Tryzelaar, David Tolnay (serde-rs/serde) | transitive under ureq |
| `serde_json` | 1.0.151 | MIT | Erick Tryzelaar, David Tolnay (serde-rs/json) | transitive under ureq |
| `simd-adler32` | 0.3.10 | MIT | Marvin Countryman (mcountryman/simd-adler32) | transitive under ureq |
| `subtle` | 2.6.1 | BSD-3-Clause | Isis Lovecruft, Henry de Valence (dalek-cryptography/subtle) | transitive under ureq |
| `untrusted` | 0.9.0 | ISC | Brian Smith (briansmith/untrusted) | transitive under ureq |
| `ureq` | 3.4.2 | MIT | Martin Algesten, Jacob Hoffman-Andrews (algesten/ureq) | HTTP client for the Store lane and the asset fetcher, replacing the external curl binary |
| `ureq-proto` | 0.6.4 | MIT | Martin Algesten (algesten/ureq-proto) | transitive under ureq |
| `utf8-zero` | 0.8.1 | MIT | Simon Sapin, Martin Algesten (algesten/utf8-zero) | transitive under ureq |
| `webpki-roots` | 1.0.9 | CDLA-Permissive-2.0 | rustls/webpki-roots | the compiled Mozilla root store rustls anchors against |
| `zeroize` | 1.9.0 | MIT | The RustCrypto Project Developers (RustCrypto/utils) | transitive under ureq |
| `zmij` | 1.0.23 | MIT | David Tolnay (dtolnay/zmij) | transitive under ureq |

**Compile-time only — executed by rustc during the build, absent from the binary (4 crates):**

| Crate | Version | License | Author / repository |
|---|---|---|---|
| `proc-macro2` | 1.0.107 | MIT | David Tolnay, Alex Crichton (dtolnay/proc-macro2) |
| `quote` | 1.0.47 | MIT | David Tolnay (dtolnay/quote) |
| `syn` | 3.0.5 | MIT | David Tolnay (dtolnay/syn) |
| `unicode-ident` | 1.0.24 | MIT AND Unicode-3.0 | David Tolnay (dtolnay/unicode-ident) |

<!-- END GENERATED: license-tables -->

The runtime set is small and, apart from one crate, uniformly permissive. Thirty-four of the 36 object-form crates are under MIT (31), ISC (2) or BSD-3-Clause (1) — the License column states the licence perun takes, which for an `MIT OR Apache-2.0` disjunction is the `MIT` term. The other two are worth naming:

* **`webpki-roots` 1.0.9 — `CDLA-Permissive-2.0`.** The compiled Mozilla root store under rustls. Permissive in effect, with a patent grant and a notice condition, but not OSI-approved, which is why a compliance scanner flags it where it would pass the others.
* **`ring` 0.17.14 — `Apache-2.0 AND ISC`.** The crypto provider under rustls. Both terms are permissive, and both are required: an `AND` is a requirement, not a choice, so there is nothing to resolve and nothing is taken.

Neither requires perun to disclose its own source or to relicence its code, and both are compatible with distributing perun under Apache-2.0. What they do require is that the notices travel with the binary, which is what the two generated tables exist to make possible.

**This set used to be materially worse, and the difference is the point.** It was 71 crates, and 15 of them were the ICU4X slice under `Unicode-3.0` — a copyleft licence. They arrived through a single edge that had nothing to do with cookies: `cookie_store` → `idna` → `idna_adapter` → `icu_normalizer`, where `idna` validates public suffixes so a cookie jar can decide whether `evilapple.com` is a parent of `apple.com`. Perun only ever talks to `*.apple.com` and `*.itunes.apple.com`, so that entire Unicode normalisation corpus — including two large generated data tables — was linked into the binary to answer a question it could not get wrong. ureq's `cookies` feature is now off and `store::cookie_jar` reads the same curl-format file in 200 lines of std, which removed 25 crates, every `Unicode-3.0` obligation from the object form, and the `idna`-drives-ICU4X edge that caused it. The crates are consumed from the crates.io registry, not vendored, so each crate's full licence text lives in its registry payload rather than in this repository.

## 9. License and Revision History

**Documentation license.** The reverse-engineering documentation, protocol analysis, and architectural research in this file are licensed under [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/). The code implementation is licensed separately under the Apache License 2.0 with a NOTICE file (see the repository root).

**Revision history.**

| Date | Revision |
|---|---|
| 2026-09-01 | Initial public specification. Protocol closed end-to-end (init → exchange ×2 → sign, 501-byte signature) since 2026-08-31; all facts re-verified against binaries and live endpoints on 2026-09-01 (symbol-table audit, FS/GS census + poison experiment, cert re-fetch, benchmark re-run). |
| 2026-09-02 | Optimization pass + zero-config fetcher. Streaming image loader (full image bytes never materialized; peak RSS 26.8 MiB), storeagent dropped from the mapped set (bind-graph cross-reference, live-verified), speculative certificate fetch with a 24 h on-disk cache, and a first-run asset fetcher that range-reads ~32 MB of the public 1.28 GB update package (8.4 s cold start, all digests pinned). |
| 2026-09-03 | Benchmark hardening. Both sides re-benched against their public, unmodified artifacts: the oracle re-cloned from GitHub (commit 883ede5) and built with its own upstream Makefile (vendored Unicorn 2.1.1), perun as the shipped release binary. Per-round exchange rows retired — the stock oracle prints no phase timers and perun's release carries none for the split, so the public table now reports SAPExchange as the single combined Round 1 + Round 2 window and compares the oracle at the process level only (wall / CPU / peak RSS, N=3 per side, kernel rusage). Superseded instrumented figures (per-phase oracle timings, per-round exchange splits) removed; § 6.6 reproduces every number with one command per side. Third-party credits trimmed to what the law and the analysis actually require: NOTICE and § 8.1 now list only code compiled into the binary (runtime vs compile-time split, with unicode-ident's dual license kept distinct), and § 8 keeps the projects the work measured against or built on. Release profile hardened: no DWARF, stripped binaries, no build-host paths in distributed artifacts. |
| 2026-09-07 | Storefront-path additions from the live StoreKit client lane (built on this runtime, E2E the same day: login+2FA → search → purchase → download). New § 5.6 maps which requests the action signature actually gates (login body and the DAAP history body — and nothing else on the storefront surface; purchase/download ride the session cookies+token). New § 5.7 records the 5005 account-state lesson: the code covers both invalid-2FA and unprovisioned-account, and ToS acceptance on any Apple web property flips the same flow to a working login. § 7 gains the 2026-09 Rust-rewrite family (ipatool-rs) and this work's StoreKit client status. |
| 2026-09-07 | Unified specification: the Phase-1 document (STATUS.md) merged into this file and retired. The ADI/PE32+ lane is now first-class here — § 2.2 (CoreADI64.dll ground truth), § 4.7 (Win32 runtime invariants: FakeTEB/ARCH_SET_GS, 113 shims, absolute-jmp trap stubs), § 5.8 (the provisioning-gate analysis: status 0xffff5016, the RVA chain 0x19dda0/0x17eca0/0x5b20f with key 0x4f7e9322, the circular fpdi dependency, the two-trampoline experiment, ways forward), and § 6.7 (the 19-row verification log with reproduction commands). All facts, addresses, and measurements carried over verbatim; nothing dropped. |
| 2026-09-19 | Store-lane specification and factual corrections. New § 5.9 specifies the production StoreKit client (bag-driven signer, MZFinance auth with 2FA and machine-bound vault, search scopes, free-license purchase, three-stage download fallback with per-platform version resolution, DAAP history, OTA restreaming with sinf injection); § 5.1 now distinguishes the bare `perun sap` legacy path from the bag-driven store path. Corrections against the implementation: guest-heap size prefix is 16 bytes (aligned `size_t`), not 8 (§ 4.1); `sysctl` returns −1 while only `sysctlbyname` zeroes `*oldlenp` (§ 4.5); the trampoline zeroes RBX/RBP/R10–R15 (§ 4.6); PE mapping is `MAP_FIXED_NOREPLACE` with fallback, relocations cover DIR64 and HIGHLOW (§ 4.7); the `scaffold` hint names a command that does not exist (§ 5.8). Dependency table: tinyvec 1.13.2, new memmap2 row, pinned proc-macro2/quote/syn versions (§ 8.1). |
| 2026-09-28 | **Read this before the dated rows below.** They are a working log for one day, written in the order the work happened, and several of them are superseded by later ones in the same block. Where a row is wrong, a later row in this block says so and says why; the state that is actually current is §5.8, not any single row here. What the block establishes, in the order the corrections landed: the `dlsym`-interposition dumper is dead, replaced by a pointer swap on the GOT slot at RVA `0x255820`; the Android call convention was read wrongly and then re-read correctly, with `rcx` a masked selector; `-45034` is a flag word, not a size; the packet is four bytes; the gate has three stages and two are passed; the diff group is teardown, not state; the callers are `iTunes.exe` and `CoreFP.dll`, and `CoreFP.dll` runs here. Four instrument defects were found in the walker's own reporting along the way — a window that showed the oldest entries instead of the newest, a re-arm that set `RIP` to the faulting address, a trigger that sampled registers before the instruction ran, and a `--patch` that needs a `0x` prefix — each of which had produced a confident false result first. The rows that survive as current findings are the ones backed by a sweep with a control; treat any row that rests on a single run as a hypothesis. |
| 2026-09-28 | **The `0xd731c` jump is a compiler switch, not an import call, and the -45020 envelope hypothesis is refuted (2026-09-28).** A brief asserted the sequence `movslq (%r10,%rcx,4),%rdx ; add %r12,%rdx ; jmp *%rdx` at RVA `0xd731c` is a tail call into an import, with the nearby constants `0x102` and `0x103` being `WAIT_TIMEOUT` and `ERROR_NO_MORE_ITEMS` so a shim's return value would decide the branch. Both parts are wrong. The table is indexed by a 32-bit sign-extended entry and combined with a 32-bit displacement, which is the shape of an MSVC switch jump table, and the target it reaches is RVA `0xe4c1b` -- inside the library, not a host shim. A shim call would leave the image, and it does not: the guest continues in the library. The two constants are range bounds on a value the flattened code carries between blocks (`sil = rdx > 0x102`, `dil = rdx < 0x103`), folded into the next block's selector; there is no preceding call whose return they could be reading. **The envelope hypothesis is also refuted.** The brief predicted `-45020` would clear once Output Size at `+0x0c` were set to 8, on the reasoning that the routing result needs somewhere to go. Measured: with the command recognised, `+0x0c` swept over 0, 1, 4, 8, 12, 16, 32, 64, 256 and 4096 with `+0x08` fixed at 16 returns `-45020` in every case, and so does a block holding only the version field. The input/output pair is the check already decoded at `0x66bfc` and it is passed; `-45020` is decided elsewhere, and the live publisher for it is the single site at `0x8f69d`. Two of my own readings are corrected here as well. The guest does not leave the image at `0xd731c`; what ended was the walker's ring window, and I attributed the walk's end to a host transition. And the block after a call on this path is the library's own scratch rather than the caller's argument block -- `scratch[0x0]` reads `0xfffffffe01000000` because the environment id and the version were written adjacently, not because the header was rewritten.
| 2026-09-20 | Recorded-defect fixes. Six contained fixes, none touching the SAP/store happy path: 200-after-resume now truncates the partial to 0 inside the HTTP layer before the fresh body streams (§ 5.9); the zip writer emits real ZIP64 structures (EOCD + locator, `0xFFFFFFFF` placeholders, regenerated extra blocks) instead of truncating sizes/counts (§ 5.9); `--limit`/`--max-results`/`--page` reject garbage and out-of-range with a usage error instead of a silent default or wrapping cast (§ 5.9); `--trace-file` redirects stderr to the file so shim/trap trace lines actually land there; the trap message no longer names the nonexistent `scaffold` subcommand (§ 5.8); `perun info` lists imports (DLL, named + ordinal, IAT fallback) and exports alongside headers and sections. The ambiguous `MZFinance.BadLogin` with empty failureType and no code in play stays a hard failure but now names the 2FA path (`--auth-code`) instead of implying wrong credentials — live fire showed the correct password drawing this shape, a code arriving, and password+code succeeding; the failure mapping lives in test-covered `classify_auth_failure`. Doc corpses corrected: no store-level `--mac` flag, bare-`sap` endpoint comment matches the compiled constants, the CD-tail `madvise(DONTNEED)` the comment promised now exists, the inflate header test no longer cites a live download. |
| 2026-09-22 | Gate re-verified from zero without trusting prior notes (stock `objdump` + live runs): the `cmpq` at `0x5b20f`, both trampolines, the 37-site count (both DLL builds), and the table/key mechanism confirmed byte-exact; a first ZF-forcing variant crashed mechanically (register clobber — corrected by the clean rerun in the next row). Calling convention corrected in place: `vdfut768ig` takes two pointers (`rcx` NULL-or-valid, `rdx` required struct with a `+0xc` write), no command-code register exists, the 0..255-uniformity claim is withdrawn; `cvu8io98wun` is the init half (`[+0]=0x2000000001`, `[+8]=0`, `rdx` ignored); the directory walk is stepwise with zero enumeration past `adi/`; registry silence verified against instrumented shims. |
| 2026-09-22 | Clean ZF-flip rerun at `0x5b20f` (`pushf` + mask + `popf`, all registers and flags intact): both ZF values return `0xffff5016` via different routes (ZF=0 skips the directory walk, ZF=1 walks it), so the exit is funneled, not decided, at this `cmp` — single-point flag flip is dead as a bypass. Corrects the dirty `xor ecx,ecx` variant (mechanical crash, not branch evidence) and notes the `eax`-as-state-counter hang plus ~225 table-base consultations scoping way 3. |
| 2026-09-22 | In-process chaining harness (`crates/perun-cli/examples/chain.rs`, 3 unit tests): init leaves 0 `.data` bytes changed, warmed op call still `0xffff5016`, op mutates ~218 bytes in 43 runs, cold control identical — init sequencing eliminated as the missing piece. |
| 2026-09-22 | fpdi transport emulator (`crates/perun-cli/examples/fpdi_emul.rs`, 6 unit tests, 16/16 self-checks byte-exact, live parity verified): GET→405, unknown→404, POST→500 Jersey HTML, non-JSON Content-Type→415, other methods→403. Bodies never discriminate; entity format must come from the caller. |
| 2026-09-22 | Live spim from GSA (`MidService/startMachineProvisioning`, ec=0, 347 bytes, no Apple ID needed for step one) + gateway split (GSA midStart/midFinish vs Windows fpdi, which rejects the same plist); (dsId, spim) by-value feeds never leave -45034 — the Windows arm wants pointers, next via the in-process harness. Machine-ID module (`perun-shims/machine_id.rs`, clean-room MD5, Blackwood modern/legacy pins, Linux collectors, 5 tests). |
| 2026-09-22 | In-process spim feed (`feed_spim`, child-per-case): envelope shape accepted for all ops (always -45018 invalidInputDataParamHeader — arithmetic correction, not -45026), flat/session arms confirm the union model; Ghidra table-xref blindness quantified (24/438). cvu-init chained into the envelope (BC) still -45018. repr(C) invocation (command@+0x10, cmds 0–10, both flags): always -45018, no writes. vovan2200 DataPacket/MainContext shapes return -45034 (flags gate first); DB hybrid (envelope sizes + packet) moves all first-words to -45018; op called twice: no accumulation. Split args (DP2/DP3) still -45034, DF dies. New codes -45041/-45035/-45028 mapped. |
| 2026-09-22 | Header validator decoded (4 byte-reads + OR-fold, INT3-live, exact-match gate) + flat/split-arg matrix: pointer-first confirmed. |
| 2026-09-22 | Header outcome gates on missing state (ZF/r9d/content all funnel): valid header unobtainable offline, proven. |
| 2026-09-22 | P-code struct-touch map: only 27+28 memrefs, listing ends ~0x66c1f (validator region has no Ghidra function at all). |
| 2026-09-22 | Caller architecture (CoreFP 8-call session cluster 0x1b5da30, 4-arg convention, R8/R9 sweep inert, zero direct callers). |
| 2026-09-22 | Status checkpoint: envelope accepted (outer -45034 passed); -45018 is header parse of *Arguments; first header read at RVA 0xb151d (MOVZX EBP,[RCX+RDX]); GSA gateway live (ec:0, 347-byte spim). |
| 2026-09-22 | `perun scaffold` implemented (ways-forward item 5 closed, SAP/store happy path untouched): the new perun-persona subcommand parses Win64 and SysV trap lines — including the hint's quoted `DLL!func(args)` payload pasted back verbatim — and emits a compiling `win32_api!` skeleton with the observed arguments and the owning source-file hint (§ 5.8 item amended in place, README command block extended); both trap reporters name the command again. Proven live: a synthetic PE32+ with one unresolved import fires a real TRAP, the hint feeds `scaffold`, and the emitted stub compiles inside `perun-shims`. |
| 2026-09-24 | IPA replication re-measured end to end. Verified live across 31 production packages up to 3.89 GB (PUBG Mobile) and 47,007 entries in a single archive (Tanks Blitz) with zero errors. 32.3 GB downloaded in total. The `ipa.rs` note was wrong twice: `3.14 GiB` should read 3.14 GB (2.92 GiB), and its "under tens of MiB" RSS claim does not hold — measured 1.0-1.1 GiB peak with wait4/ru_maxrss.
| 2026-09-24 | Multi-call session driver for the ADI lane (§ 5.8, § 6.7 row 20): `perun seq` loads one image and runs one `DllMain`, then drives a script of export calls in a single process (verbs `load` / `poke` / `call` / `zero` / `dump`); `perun call` gains `--load=NAME=FILE` for feeding a file as a named guest buffer, and `PERUN_SEQ=N` repeats one identical call in-process. Option values now resolve after the whole command line is parsed, so a `--load`-registered buffer name works as a `--poke` value in any order — at the cost of a malformed poke value being rejected only after parsing, and `--poke-ptr` writes applying in resolution order. The `call` output format follows: invocations print as `call#N <export>(…)` and the scratch page dumps per non-zero qword (`scratch[<offset>] = <value>`, or an explicit all-zero line) instead of a `scratch[0..64]` hexdump. Verified live against `CoreADI64.dll`; the SAP and store lanes are untouched. |
| 2026-09-24 | Formatting baseline. The whole workspace is formatted with `cargo fmt --all`, so `cargo fmt --all -- --check` exits 0. The formatting landed as its own commit and `.git-blame-ignore-revs` (repo root) lists it, so `git blame` attributes reformatted lines to the commit that last changed them logically instead of to the reformat. The file is honored by GitHub natively; a local clone needs one command once per clone: `git config blame.ignoreRevsFile .git-blame-ignore-revs`. |

| 2026-09-25 | **SAP peak RSS 57.9 → 9.2 MiB: `cache_complete` was reading every pinned asset whole.** It called `std::fs::read` on each of `CoreFP`, `CoreFP.icxs` and `CommerceKit` purely to compare `len()` and a SHA-256 — 35.8 MiB of transient heap, one 27.7 MiB buffer at a time. A `smaps` snapshot at the peak showed exactly that: two anonymous `rw-p` regions of 28 336 kB resident each, 55.4 MiB of the 58.1 MiB total anonymous, and **no guest mapping present at all** — the peak is reached during cache verification, before any image is mapped. `malloc_trim` could not help, because a high-water mark that has already been recorded does not come back down. Size now comes from `metadata()` and the digest is streamed through a 64 KiB buffer with `perun_core::sha256::Sha256`, so the buffers never exist. Warm peak 9 308–9 492 KiB over five runs, against 59 316 KiB before; the store lane already measured 9.7 MiB because a plain `download` never touches the SAP assets at all, so this is what puts the two lanes on the same figure. `streamed_digest_matches_the_pinned_one` pins the streamed hash to the same digests the whole-file path verified, so the optimisation cannot start accepting a corrupt cache. The `malloc_trim(0)` in `SapRuntime::new` is kept for the cold path and its comment no longer claims 20 MB: measured, 9.2 MiB with it and 9.2 MiB without. |
| 2026-09-25 | SAP peak RSS 27.1 → 9.5 MiB, and the rdtsc patch set cut to what a session reaches. An execution census (`archive/rdtsc-census`) showed CoreFP reaches **none** of its 6 269 rdtsc sites on any path that has been driven, so its table ships empty and its 10.5 MiB of resident `__TEXT` disappears; CommerceKit ships all 251. Separately, the image load was spending 198 of its 206 ms re-deriving a SHA-256 the fetcher had already verified, which is now passed in (images 206 → 8.9 ms), and `perun sap` went 402.6 → 231.7 ms. The 485-byte signature that appeared intermittently in a soak was the `IOIteratorNext` parity counter surviving across sessions; `reset_shim_state` per `SapRuntime` removed it (550/550). Full LTO plus one codegen unit took the binary from 4 139 648 to 3 289 328 bytes. |
| 2026-09-25 | IPA replicator no longer maps its input. It was mmap'ing the whole archive and leaning on `MADV_SEQUENTIAL`, which left peak RSS to the kernel: identical runs of one binary swung 532..1012 MiB on a 3.62 GiB package and climbed as the page cache warmed. `replicate()` now streams through a `File` — 66 KB tail read for the EOCD, one read for the central directory, 30 bytes per local header, entry bodies through a 512 KiB buffer. PUBG 3.62 GiB: 691 676 → 13 148 KiB; Tanks Blitz 2.92 GiB: 625 992 → 32 688 KiB (median, N=5). Output verified: 47 008 entries and CRC clean on Tanks Blitz, 1 079 entries / 14 sinfs / all executables 16 KiB aligned and CRC clean on a live Telegram download. |
| 2026-09-25 | IPA replicator correctness fixes from a 24-package synthetic fuzz corpus and 16 real packages, all four verified by mutation (each test re-broken and confirmed red). **F1:** `parse_central_at` read the record as `(time, date)` while `add_stored` and `finish` write `(date, time)`, so every *copied* entry landed its two halves in each other's field — the modification timestamp of every entry of every package was transposed. One-line reader fix, no writer change. **F3:** `replicate()` now writes to `<dst>.partial` and publishes by `rename`, so a failure anywhere in the copy loop can no longer leave a truncated package at the path the caller was promised a finished one at; the partial is removed on every failure path, including the `Ok(false)` no-bundle case. **F4:** the multi-disk check read `eocd[20..22]`, which is the *comment length*, so every archive carrying an EOCD comment was rejected as multi-disk; the disk numbers are at `eocd[4..8]` and the comment length is now only what it is. **F7:** the EOCD scan believed the last `PK\x05\x06` it saw, which a forgery in a comment or entry data can displace; a candidate is now believed only when the directory it names ends at or before the candidate itself. That made the absolute offsets inside a record a live hazard, so `find_eocd` takes the window's own offset (`find_eocd_at`) — the 66 KB tail of a 3 GB package starts three gigabytes in. Separately, the documented memory model is now empirical: `peak ≈ 2.8 MiB + 165 B × entries + 2.95 × cd_size`, measured over 40 packages, which replaces the previously implied guarantee of a flat ceiling — real packages stay ≤ 32 MiB, but the accepted input space reaches 70.2 MiB at 65 534 entries with 255-byte names. |
| 2026-09-25 | **25 crates out of the object form, and with them the whole ICU4X slice.** `cookie_store` existed for one reason: it is a cookie jar, and it was the only direct source of perun's `mz_at0` session. It also dragged `psl-types`, `publicsuffix`, `idna`, `idna_adapter` and fifteen ICU4X crates, all under the copyleft `Unicode-3.0` — linked into the binary so a cookie jar could decide whether `evilapple.com` is a parent of `apple.com`, a question that cannot arise when the only hosts are `*.apple.com` and `*.itunes.apple.com`. The removal is one manifest line: ureq enables `url` only from its `cookies` feature, so dropping that feature drops `cookie_store`, `url`, `idna` and the corpus behind it. `store::cookie_jar` replaces it in about 200 lines of `std` — the same curl-format file, `Set-Cookie` folding, RFC 6265 path matching, and a per-hop `Cookie` header recomputed so a suffix cookie does not follow the IPA download's 302 onto Apple's CDN. Object form: 71 crates → 36, and no `Unicode-3.0` obligation is left in it. `unicode-ident` keeps that licence build-time only, which it always was. Verified live: the 16-cookie session survives a load/save round trip with identical fields, and `list-purchases` returns all 41 purchases over DAAP, which is the endpoint that 401s first when cookies are lost. Note that Cargo.lock still *lists* the removed crates as optional dependencies no enabled feature requests — that is the resolver's bookkeeping, not the build graph, so the licence generator reads the build graph (`cargo tree`) rather than the resolve graph, which is a superset. |
| 2026-09-25 | **F8** in `strip_zip64_extra`, and the `memmap2` dependency removed. On an extra whose last field declares a size running past the end of the buffer, the truncated branch appended the tail and `break`, and the trailing `if i < extra.len()` then appended the same bytes again — a 9-byte extra came back as 18, silently, on both the local and the central path, and near the `u16` ceiling the doubling crossed the length limit and refused the entry as "local extra too long", naming a size constraint instead of the malformed field. The branch now returns. Pinned by `truncated_extra_tail` and by `strip_zip64_extra_never_grows`, which asserts the general property (output no longer than input, and every surviving byte present in the input in order) over 2 000 pseudo-random extras; both mutation-checked. `memmap2` was declared but never used — it has not been linked into the binary since the replicator stopped mapping its input — so it is out of `Cargo.toml`, out of `Cargo.lock` (nothing pulls it transitively), out of NOTICE, and out of both third-party crate tables. It is removed, not re-attributed: the NOTICE line described a mapping that the streaming rewrite had already deleted, and leaving it would have been a false statement about the distributed object rather than a stale one. |
| 2026-09-27 | **Anisette v3 generated locally, on x86_64 Linux, no Wine and no remote re-signing server (§ 5.8a).** Headers are produced against the real Apple endpoints: `GsService2/lookup` and `MidService/{start,finish}MachineProvisioning` all HTTP 200, Apple answers `<key>ec</key><integer>0</integer>` with `ed`/`em` empty, and `ADIGetLoginCode` is 0 afterwards — reproduced 3/3, `X-Apple-I-MD-M` stable and `X-Apple-I-MD` rotating per token pair. Artefact `43f16eb` on `rnd/phase1-standalone-anisette`. **The engine is the Android `libstoreservicescore.so`, not the PE in § 5.8, and it must be an x86_64 build. The engine source is Apple's own APK (`apps.mzstatic.com/.../applemusic.apk`, Apple Music 4.9.6, versionCode 1447), a universal release whose `lib/x86_64/` carries all eleven classic ADI exports and the same three `libCoreADI.so` symbols. An earlier mirror kit (3.9.0-beta) is no longer used. The 4.x line is not arm-only — 4.9.6 ships x86_64 as well, and it is fetched by HTTP range at run time, never vendored.
| 2026-09-28 | **The `invalidParams2` comparison is a field-to-field bounds check on the object, and the object is not the one at `0x19db98` (2026-09-28).** Walking the `-45002` path with both gates open runs 79 970 guest instructions and ends in the block at RVA `0xd6560`, which reads four fields of a structure through `r11` — `obj[+0x08]` into `rcx`, `obj[+0x10]` into `rdi`, `obj[+0x18]` into `edx`, `obj[+0x2c]` into `ebp` — and then compares `obj[+0x08]` against `obj[+0x10]` with `setne`, and a second pair with `setae`, folding the two into `rax`. That is a bounds and consistency test on an object, the same shape as the `unknownAdiCallFlags` check but one level down. What is new is that the object is not reached through the `0x19db98` slot: populating that slot's target, its `+0x08`, `+0x10`, `+0x18` and `+0x2c` in every combination leaves the return at `-45002`, so `r11` is loaded from a register that the flattened path derived rather than from the slot. The pointer the comparison needs is therefore produced inside the body, and the object it describes is whatever the library builds for itself on the way. That is why seeding four fields of a caller-supplied object does nothing: the value being validated is not the caller's. **The practical consequence is that `-45002` is a self-consistency check on library-internal state, not a missing argument**, and no input the caller controls reaches it. Static analysis agrees it is unreadable from outside: the `.data` globals in this image are addressed only through the obfuscation table, so neither `objdump` nor Ghidra's decompilation resolves them — Ghidra's own output warns it could not recover the jump table ("Could not recover jumptable ... Too many branches") and renders the body as a bare indirect call. |
| 2026-09-28 | **The walker's ring window was showing the oldest entries, not the newest (2026-09-28).** Two rounds of conclusions this project drew about a walk were drawn from a report that printed a window starting at the oldest stored entry rather than the one ending at the last, so the tail of every walk was missing and what was printed had already scrolled out of the ring by the time the run finished. With `n = STEP_IDX` and `slot = (idx + k)`, adding `k` to an index that already points past the newest entry walks forward into slots the ring never wrote. Fixed to end at `STEP_IDX - 1` and start at `STEP_IDX - count`, verified against a walk of 80 218 steps. Two consequences: the window is now the true tail, and in the `-45002` walk the final guest instructions end well before the call returns — the last 128 steps are host code in the epilogue, so the block at RVA `0xd6560` where the comparison happens is not adjacent to the return. This does not change the finding itself, which stands on the walk reaching that block and on the field-to-field comparison decoded there, but it does mean any earlier reading of "the last N steps" from this tool was a reading of the wrong window. |
| 2026-09-28 | **`iTunes.exe` and `CoreFP.dll` are the Windows callers, and CoreFP runs under the same runtime (2026-09-28).** Both `iTunes.exe` (38 MB) and `CoreFP.dll` (33 MB) contain the strings `vdfut768ig` and `cvu8io98wun`; so do the two ADI libraries themselves, which is the export table. `iTunes.exe` is the application, but the more useful caller is **`CoreFP.dll`**: its image base is `0x7c801000`, the same layout this project's runtime already maps and whose `vdfut768ig` path has been walked all along, and it is the module that owns the FairPlay signing path Anisette feeds. A caller that already runs under perun-shims, with no Bionic and no QEMU, is the shortest possible route to the real invocation shape. What could not be done in this round: Ghidra's headless analysis of a 38 MB binary does not finish inside the time budget here, and a static reference search for the string in `iTunes.exe` finds **no** `lea` and no pointer-table entry reaching it — the bytes immediately before the string are a high-entropy run, so that name is obfuscated in the application even though it is plain in the DLLs. The search therefore has to be done on the module where the name is not obfuscated, or inside the decompiler once a smaller module is the target. The interpretation offered for the `0xd6560` check -- `obj[+0x08]` and `obj[+0x10]` being an MSVC vector's `begin` and `end`, so the test is "are the provisioning keys non-empty" -- is consistent with the measurement and with the `-45002` position in the sequence, but it is an interpretation, not something decoded here: nothing in this project has shown what fills that vector. || 2026-09-28 | **The body consults exactly two globals, measured by sealing `.data` and unprotecting on each fault (`PERUN_SEAL_DATA`) (2026-09-28).** The walker could not say what the flattened body reads, only which instruction it was on, so a different instrument was built: mark the image's `.data` pages `PROT_NONE` before the call, let the first read of a global fault, report the address, unprotect that one page, and continue. Each fault names a global in the order the body consults it, with no decoding and no `ptrace`. Over the whole call on the `-45002` path there are exactly two reads: RVA `0x19dda0`, the state pointer, and RVA `0x19e9c8`, which holds a repeating arithmetic sequence and is the second-level indirection table, matching the double-dereference this file already recorded with its `0x4f7e9322` key. **That is the complete set of global inputs to the rejection.** Nothing else in `.data` is consulted, so the `-45002` decision is a function of those two values alone, and the second is an obfuscation artefact rather than state — the first is the object the call allocates and zeroes. This also confirms that the global sweep earlier in this file, which found `0x19db98` and `0x19d088`, was a real sweep: those two slots live in the same region the body actually reads. Building the instrument took two corrections, both recorded in the tooling: the handler must not rewrite `RIP` to the faulting address, since the instruction has not executed and returning re-runs it and faults again, and the ring window must end at the last store rather than start at the oldest. || 2026-09-28 | **`0xcfe0b46a`, not `0x3e58e7f9`, is the operation that returns success, and the priority was backwards (2026-09-28).** The eight-call Android dump this project captured is ordered, and the `=== SUCCESS ===` banner follows call 6, whose opcode is `0xcfe0b46a` with a 48-byte payload; calls 7 and 8 are `0x3e58e7f9` and run *after* the success, so they cannot be the operation being driven. Nearly all of this campaign's effort went into `0x3e58e7f9`. The frame is also read differently than assumed: `frame[+0x00]` is a **pointer to the payload**, `frame[+0x08]` is its length `0x30`, and the 48 bytes themselves live at the address that pointer holds, which the dumper never printed -- it dumped the envelope and called that the arguments. The call-6 envelope decodes as `+0x00` payload pointer, `+0x08` 48, `+0x0c` 4, `+0x18` 0x226564, `+0x20` 1, and three library-internal pointers. Replaying that whole shape on the Windows lane changes nothing: `0xcfe0b46a` and `0x3e58e7f9` both return `-45002` with the flags gate passed, the `0x19db98` gate passed, and the full envelope populated. So the correct opcode was the wrong lead, and `frame[+0x00]` is a payload pointer rather than an output buffer -- which also retires the output-buffer reading of the brief's layout. Both statements are recorded because the previous revision leaned on the opposite of each. |
| 2026-09-28 | **The Windows gate re-measured, and the shared-convention claim refuted (2026-09-28).** The Android `vdfut768ig` convention does **not** transfer to `CoreADI64.dll`, and the difference is not a register-order detail. Direct measurement on the shipped binary: the DLL's own init export `cvu8io98wun` returns 0, `vdfut768ig` in the same process then returns `0xffff5016` = **-45034**, and the check that produces it is `cmp qword ptr [rcx - 0x4f7e9322], 0` — a pure memory test evaluated before any file I/O, so no input reaches it. The object it tests is the 0x28-byte `HeapAlloc` behind the global at RVA `0x19dda0`, and that object is reallocated on every call, which is why writing it between calls changes nothing: seeding its first qword at allocation is overwritten by the guest before the gate runs. Placing the real `adi.pb` from the Android lane under `<CommonAppData>\Apple Computer\iTunes\adi` produces zero `CreateFile`/`ReadFile` calls, so the gate is not a file-presence test. **The decisive point: `rcx` is a pointer in the Windows build, not an opcode.** Passing `0x3e58e7f9` in `rcx` *crashes* by dereferencing it, while the opcodes above `2^31` are masked and all return -45034 unchanged — the opposite of a command dispatch. A `poke-ptr` verb was added to `perun seq` for this work: `call --poke-ptr` applies every write before the call loop, which cannot reach state the guest allocates during the call, and the gate object is exactly that. |
| 2026-09-28 | **§4.1 guest-heap arena: 64 MiB, not 1 GiB.** The previous row of this changelog reported the arena as 1 GiB ending at `0x7FF7_F000_0000`. That was wrong and had never been true: `HEAP_SIZE` in `crates/perun-shims/src/mach.rs` is `0x400_0000` and has read that way since the first implementation, so the arena is `[0x7FF7_B000_0000, 0x7FF7_B400_0000)`. The 1 GiB figure is the PE lane's `region_name` labelling range in `stub.rs`, a trap-report string rather than a mapping, and it was carried into the Mach-O section. Both the address table and invariant 2 are restored to the code. | **Uniformity of the gate behind it, measured the same way.** With the frame laid down, every input value tried — the real 347-byte spim prefix, all-ones, a byte ramp, the Android envelope words `5`/`0x10`/`4`, and a plain `0x02000000` — returns `0xffff5026` = `-45018` with no divergence. (An earlier pass of that sweep reported three patterns as differing; that was a defect in the harness, which matched the substring `core` inside `CoreADI64.dll` and announced a trap that never happened. The uniformity is the real result.) The two gates are therefore distinct: `-45034` is a caller-argument check that any well-formed frame satisfies, and `-45018` is a header validator that nothing tried satisfies. The wall is unchanged; what changed is that it is now reached for the first time and shown to be the only thing standing between here and the dispatcher. **The gdb route is closed by the sandbox, not by the project.** Installing GNU gdb 16.3 into a private prefix and running it against the shipped binary works up to the point of attaching: `ptrace` is denied, so gdb reports "Could not trace the inferior process", and the container also refuses hardware breakpoints ("No hardware breakpoint support in the target"). A software breakpoint is no better, because it needs the same ptrace. Any future plan to walk the flattened dispatcher instruction by instruction must either bring its own tracer (a `ptrace`-based in-process recorder in Rust, which needs no gdb) or accept the int3-probe coverage already used here, which is enough to prove which sites execute but not to read the state behind them. The installed prefix was removed again so the tree does not carry a tool that is present and unusable. **Ghidra on the same two sites, which is the strongest negative result here.** Ghidra 12.1.4 was brought up (it is unpacked on this host; it needs a JRE, and one installs into a private prefix from the Debian archive with no root). It decompiles the *entry* of `vdfut768ig` cleanly and independently confirms the dynamic findings: `param_1` is consumed arithmetically, `param_2` is dereferenced at `+0xc`, and a null `param_2` returns `0xffff5036`. It cannot read the gate itself. Both gate regions decompile to a bare `(*(code *)(param_1 + in_RAX))(...)` with the diagnostic **"Could not recover jumptable ... Too many branches"**, because the flattening indirects through a computed table that the decompiler will not reconstruct. That is the same wall the earlier P-code work hit, now confirmed on a different tool: a static decompiler cannot follow this control flow, and `ptrace` is refused by the sandbox, so neither static decompilation nor dynamic single-stepping is available for the body. The `int3` probe remains the only instrument that reaches these sites, and it proves execution without reading the state behind it. The tools are all in place and the block is real. **The `-45018` site only publishes the decision; it does not make it.** With `PERUN_TRAP_REGS=1` the signal handler now reports the full register file and the top of stack at an int3, which is the one instrument that reaches these sites. At the live `-45018` site (RVA `0xb5b4a`) the state is `rcx=0x7c85b0b1`, `rdx=0x6bd`, `r8=4`, `r9=0x4069d332`. `rcx` is the address `0x5b0b1`, and the bytes there are the function epilogue (`mov %edi,%eax` followed by six `movaps` restores of the callee-saved xmm registers); the block above it at `0x5b0a9` loads `edi` with `0xffff5036` and dispatches. So the guest is already on its way out when the trap fires, and `r9=0x4069d332` is the CFF state token this project's earlier work named. The consequence for the search is concrete: the branch that chooses `-45018` is upstream of `0xb5b4a`, and every probe aimed at that address was aimed at the messenger. **Uniformity explained.** The frame sweep could not move the result because the decision is taken before the frame is consulted in any way this project can influence from outside. **The flattened body is walkable, and an earlier claim that it was not was wrong.** A previous revision of this row said the x86 trap flag could not be used, and put the blame on the kernel: that Linux clears TF from the context restored into a signal handler. That is not what was happening, and the claim was a rationalisation of a bug in the code that was testing it. The priming handler was written as `eflags & !TF`, which removes the bit, when its only job was to install it; the trace stayed at zero and the zero was explained as kernel behaviour. **With the bit set it works.** `PERUN_STEPS=N` single-steps the call from inside the process: TF is installed once, the handler logs RIP, flags, rax and rdi and leaves TF set, and the walk is self-sustaining. Measured: the walk begins exactly at the export entry `0x5afc0`, visits 1 292 distinct basic blocks within 60 000 instructions, and reaches the live `-45034` gate at `0x66c2d` after 109 066 instructions in 1.3 s. So the whole of this analysis rested on an assumption about the kernel that was never true, and the assumption was made by the same process that had the bug in front of it. `PERUN_STEP_UNTIL=<rva>` stops the walk at an address of interest, which is what makes a body this size affordable at roughly ten thousand instructions a second. **This changes what is possible here, not only what is known:** the branch that selects the return code is reachable, and the next step is a walk to it. **How far the walk actually gets, measured.** It starts exactly at the export entry `0x5afc0` and reaches the live `-45034` gate at `0x66c2d` after 109 066 instructions in 1.3 s, so the flattened prologue is fully traversable. The `-45018` site at `0xb5b4a` is not reached within 3.9 million instructions in 400 s, and the bottleneck is the trap itself: single-stepping costs roughly ten thousand instructions a second, and a call that returns `-45018` visits far more of the body than the gate does. That is a throughput limit, not a reachability one -- an unfiltered run completes and returns `0xffff5026`, so the site is executed by the real call, the walk just does not arrive inside the budget. The next thing that would help is a cheaper instrument than a trap per instruction: an int3 planted on the *edges* of the flattened blocks would sample the path rather than trace it, and the block starts are recoverable statically even though the jump table is not. **The CFF jump table is readable, and inverting it finds the predecessors.** The flattened dispatch is `lea table; movslq (table,index,4); lea this_block; add; jmp *reg`, so a target is `block_base + table[index]` and the table at RVA `0x15fc90` is plain signed 32-bit data. Inverting it over every `lea` base in the function yields exactly **three** dispatch sites that can reach the `-45018` site at `0xb5b4a`: `0xb2e6f`, `0xb472d`, `0xb55a0`. Planting an int3 at each shows **none of them executes**. So the `-45018` site is not reached through that table from those bases, which means the edge into it is built some other way -- a second table, or a register moved across blocks, as the chain at the site itself does (`lea 0xaa17d(%rip),%r11` then `mov %r11,%rcx` in one place, and the register arriving pre-loaded in another). The cost of a static inversion is under a second against a walk that needs minutes, and it is the method to extend: the same inversion over every table in the image maps the flattened graph completely. **The decision is reached, and the path to it is now known.** The throughput problem was the handler, not the guest: it did a `write(2)` and a `format!` per instruction, and it kept TF set while the guest was inside a host shim, so one `HeapAlloc` cost tens of thousands of traps. With the handler reduced to two ring stores and the stop taken on a *register* rather than an address, the walk is cheap: **109 458 guest instructions in 1.2 s**, against 3.9 million in 400 s before. `edi == 0xffff5026` is the trigger, so the walk stops wherever the flattened body arrives at the code it is about to publish, independent of where this build stores it. **Stopping on the register is what made the address unnecessary**; the earlier difficulty was largely an artifact of trying to hit a fixed address by walking toward it. The last 256 instructions are the answer: the final edge is `0x7c866d8f -> 0x7c8b5b2b`, and immediately before it `0x7c866d5e: cmp $0x4069d333,%edx`. So `edx` is a selector compared for equality against a family of `0x4069d3xx` tokens -- a command chain, and a different one from the brief's opcodes. Two ways of resuming the walk into host code were tried and are both wrong: clearing TF for a shim means the shim never traps again, and planting an int3 on the shim's return address corrupts the guest, because that byte can be the second byte of an instruction and a return address can be re-entered. Leaving TF on and simply not recording the instructions that are not ours is what works.   **The size gate is on the caller's frame after all — the previous two rows on this are both wrong, and the measurement that settles it is a capacity threshold.** The size check at `0x66bfc` compares one frame field against another plus four. With the cursor field left at zero, sweeping the capacity gives a clean threshold: **capacity 1 and 2 return `-45034`; capacity 4 and above return `-45018`.** Four is exactly `cursor + 4`, so the fields being compared are the caller's own. The buffer pointer at `+0x00` must be readable or the call faults writing through it, and the *contents* of that buffer are irrelevant: zeroed, a byte ramp, and all-ones are indistinguishable. The cursor field at `+0x0c` does not affect the outcome at all. **So, superseding the two rows before it.** The `rbx` register at the stop, `0x74dd4cf41000`, is not the `ctx` that was passed, and that was taken to mean the check reads the library's own object. It does not: the library copies the caller's frame to a heap buffer and reads the copy, which is why the register differs while the semantics are the caller's. An earlier row in this series attributed the uniformity to the frame being consulted in a way this project could not reach, and then corrected itself in the other direction; both were inferences, and the threshold is the measurement that replaces them. What survives is the part that was always right: past the size gate the walk is byte-identical for every frame, the selector `edx = 0x6bb` is computed internally, and **no capacity, cursor, pointer or buffer content supplied by the caller changes the `-45018` result.** The brief's model, an opcode in a register with a frame in the next, still does not describe this entry point. **Correction to the claim of a byte-identical walk, and the full-order trace.** Two rows in this series assert that different frames produce identical walks. They do not. The ring was enlarged to hold the whole traversal -- 109 210 guest instructions in 1.4 s, printed in order -- and the step count *depends on the capacity field*: capacity 4 gives 109 458 steps, 0x10 gives 106 936, 0x100 gives 109 210. The earlier comparison used two values and treated the difference as noise. It was not noise, and the claim was wrong. What is uniform is the *outcome*: **fourteen capacities from 4 to 1 MiB, every combination of cursor, pointer and buffer content tried, and the init export called first or not, all return `-45018`.** The frame changes the path the library walks and does not change what it concludes. The full-order trace also locates where the selector is born: `edx` holds `0xa8d` and is reduced to `0x0a8a` by the `sub`/`add` pair at `0x66c11`/`0x66c13`, from which the `imul` at `0x66cf7` produces `0x4069d332` for the equality chain to consume. So the chain is not entered by the caller and is not adjustable by one; the caller's frame selects among paths *inside* the flattened body, and every path available to it ends in the same answer. **This is the honest state: the input space reachable from the outside has been swept and it is a single point.** **The whole traversal, and what it rules out.** Letting the walk run to the budget rather than stopping at the error gives the complete picture: **80 055 guest instructions**, then the function returns, and the output buffer is never written to. The `-45018` decision is taken at instruction about 59 000, and the remaining 21 000 instructions are 1 536 distinct blocks, **all of them in `.text`** -- rollback and cleanup, with no access to `.data` and no write to the caller's buffer. So the library does not decline to produce a token because it ran out of work: it decides early, then unwinds. The only state it consults on the way is its own, and the only state the caller supplies is the frame, which has been swept. **That closes the search over inputs.** The remaining requirement is not a better frame, a different argument, or a fuller call sequence -- all three are swept and all three converge on `-45018`. It is prior state: something the library must already hold before this entry point is entered, laid down by a code path this walk never reaches because the gate turns it away first. Finding it means finding what would have run *before* step 59 000 on a provisioned host, and this entry point will not show it. The Android lane reaches the same state through real Bionic libc underneath it; reproducing that here is the remaining work, and it is a different problem from the one this walk was solving.   **The header is a 4-byte field, and the published `AdiOtpPacket` layout is refuted by measurement.** An earlier row in this series called the switch a single byte at offset 3. That was a per-bit sweep of one little-endian word and it was not the whole field: the surrounding bytes matter too. Sweeping the packet a byte at a time finds **exactly one** offset in 48 that changes anything, and sweeping that byte over all 256 values gives **1 or 2 and nothing else**. Bytes 0..2 must be zero: with byte 0 set to 1, 0x12 or 0xff and byte 3 at 1, the call is back to `-45018`. So the packet begins with a **4-byte big-endian value equal to 1 or 2**, and the remainder of the buffer is irrelevant. **This corrects the brief.** Its `AdiOtpPacket` has `version: u64` at `+0x00` with the value 1. Read as a little-endian u64 that puts a 1 at byte 0 and a zero at byte 3, which is the configuration that returns `-45018`; only the big-endian reading of a 32-bit field puts the 1 at byte 3, and then the field is not a u64 and not a version. The rest of the published layout was tested against the measured header and does not advance anything: `+0x08` over six values including `-1`, and `+0x10` over three including real buffer addresses, all give `-45025`. The published layout may be right for the Android build, which is a different library; it is not what this one parses. **What is now known about the input is a 4-byte field, its two accepted values, and that no other byte of a 48-byte packet changes the outcome.** `-45025` is still not a token: the function dispatch is entered and the selector it dispatches on has not been found, and the walk cannot yet be aimed at that path.
| 2026-09-28 | **The published Anisette sources, reviewed, and what they do and do not settle (2026-09-28).** `Blackwood-4NT` and the 4PDA thread were read in full against the measurements in the rows above. **What they support.** The common `ADI` header — arguments pointer, input size, output size, flags — is the shape this project found independently: the size check at RVA `0x66bfc` is exactly `input_size >= output_size + 4` on the caller's block. The six exports, the `cvu8io98wun` (version and protocol) / `vdfut768ig` (worker) split, and the environment table (`IdMS` `-2` production, `IdMS1` `-3` UAT, `IdMS2` `-4` QA, `IdMS3` `-5` QA2) all match what is here. The source places a per-operation magic in the first argument, *ECX*, and describes the worker as `__fastcall` on x86 with `ECX:EDX` as inputs and the regular x64 ABI otherwise; that is consistent with the measured behaviour, where the first argument is consumed arithmetically and any small value in it faults. **What they do not settle.** `Blackwood-4NT` says `CoreADI` is heavily obfuscated with FairPlay DRM and that, because the protected material is commercially sensitive, *"no additional details on how FairPlay can be bypassed will be explained here"*. So the per-operation magics are named only for two non-provisioning calls (`0x632b8d6e` for `ADIGetIDMSRouting`, `0x85fe63b0` for `ADISetIDMSRouting`); the provisioning magics are not given, and neither source documents the 4-byte field measured in the previous row. That field is a property of the *arguments block*, is one of two values, and is not either named magic — so "the magic in ECX" and the measured argument-block field are two different things. Passing the documented magics as the first argument faults, which is what the entry does with every small value, and `0x632b8d6e` is above `2^31` so the entry masks it before use. **The packet layout supplied for this phase is refuted by measurement on this build.** It specifies `version: u64 = 1` at `+0x00`, which the library rejects: the first dword must have bytes 0..2 zero and byte 3 equal to 1 or 2, and `1` as a little-endian `u64` cannot satisfy that. The same layout's `dsid` and buffer pointers are irrelevant here — sweeping `+0x08` and `+0x10` over 9 and 3 values changes nothing once the 4-byte field is right. The sources are worth having in the tree for the structure they do confirm; they are not a specification of this entry point, and the field that gates it is in neither.
| 2026-09-28 | **The command selector is the first argument, matched exactly, so five of the reported magics are recognised (2026-09-28).** The brief for this phase and `Blackwood-4NT` both place a per-operation magic in the first argument (`ECX` on x86, `RCX` on x64) and describe the worker as `__fastcall` with `ECX:EDX` as inputs. A row in this file had read that as wrong, on the grounds that the first argument is consumed arithmetically and a small value in it faults. **The observation was right and the reading was wrong.** Those two facts are consistent with a magic: the entry computes `lea eax,[rcx+rcx]`, masks, and *indexes*, so a value below `2^31` is not a valid command and faults, while a value above it is preserved and compared. Testing settles it. With the version-1 header in the arguments block -- four bytes `00 00 00 01` -- the return code depends **entirely** on the first argument, and it is an exact-value match, not a mask: `0x632b8d6c`, `0x632b8d6d`, `0x632b8d6f` and `0x632b8d70` all return `0xffff5025`, while `0x632b8d6e` alone returns `0xffff5024`. Of the reported values, `0x632b8d6e` (`ADIGetIDMSRouting`), `0x85fe63b0` (`ADISetIDMSRouting`), `0x3e58e7f9`, `0xcfe0b46a` and `0xb0eda7af` give `-45020`; `0xc774d292`, `0xb23c691e` and the `0x4069d3xx` tokens give `-45019`; 24 uniformly random 32-bit values all give `-45019`. So the dispatcher recognises a small closed set of commands and answers `-45020` for them, which is a *further* stage than `-45019` (`unknownAdiFunction`): the command is accepted and the call then fails on its arguments. Both codes are new to this project -- the error table had `-45019` and `-45018` and nothing below. **The four-byte field and the first argument are two different things**, which is why sweeping the arguments block alone never moved the result past `-45025`: the version field is necessary to reach the dispatcher, and the command lives in the register. On a confound that cost a run: an earlier part of this work left a real `adi.pb` under the virtual `CommonAppData` tree, and its presence suppressed the `-45019` / `-45020` split entirely, so every sweep after it read `-45018`. The directory was removed and the split reproduced. Any future sweep of this entry point must start from a clean virtual appdata.
| 2026-09-28 | **The `-45020` body check does not read the argument block, and its publishing site is located (2026-09-28).** `-45020` (`invalidInputDataParamBody`) is in the canonical `ADIError` enum, so the code the dispatcher now reaches is a real one and not an artefact. Hypothesis tested and refuted: that the body validator wants an *Environment* field, the signed value `-2` (production), `-3` (UAT), `-4` or `-5` (QA) that `Blackwood-4NT` documents, placed immediately after the version header. Both byte orders were tried at `+0x04`, and every signed value was then swept at every qword from `+0x08` to `+0x38`: all 60 byte positions set to `0xff` one at a time, and `0, +1, +2, -2, -3, -4, -5` at each of seven qwords. **Every one of them returns `-45020` unchanged.** So the check does not read the argument block as a caller lays it out, and the documented Environment field is not where this build looks for it. The `-45020` publisher is nonetheless pinned: of the fourteen `mov $0xffff5024,%edi` sites in the function, an `int3` probe over the `call` harness — which does honour `--patch`, unlike `seq` — shows exactly one executes, RVA `0x8f69d`, and the bytes there are `bf 24 50 ff ff ff`, the same instruction. So the check is a branch immediately upstream of `0x8f69d`, in the same `cmp $imm32,%edi` chain the CFF uses, and the predicate it evaluates is not over the argument block. That is the next thing to read, and the walk is the tool for it: the harness now used cannot pass a magic in the first register, which is the one thing this path needs, so the harness has to grow before the walk can follow it.
| 2026-09-28 | **On the `-45020` path the library writes into the caller's block, and that write is the first observable output (2026-09-28).** The harness gap that blocked the walk is closed: `perun call` takes the command as a literal first argument and a literal or `scratch` / `ctx` second, and the `call` path — not `seq`, which silently ignores `--patch` — carries both `--poke` and `--patch`. With `rcx = 0x632b8d6e`, `rdx` = the frame, `ctx[0]` = a buffer whose first dword is `00 00 00 01`, the call **returns `0xffff5024`** and then faults in host code afterwards, on the magic value as an address. Three things follow. **The command is read from `rcx` and the argument block from `rdx`, which is the published shape**, and the earlier reading that a magic in the first register was refuted was wrong. **The fault is after the return**, not during the call: the return value is printed first, the library then walks its epilogue and touches a pointer it left behind, and `addr` equals the magic that was passed in. That is a defect in the runtime's call path on this branch, and it is why the walk could not follow the path. **And the library writes into the caller's argument block**: `scratch[0]` reads `0x01000000` afterwards, where the version header `00 00 00 01` was before, so the first dword was replaced. A recognised command therefore mutates the caller's buffer before the body check completes, which is why the body sweeps could not distinguish a well-formed argument from a malformed one: the body is validated against a block the library has already rewritten. That also means `-45020` is reported on a partially consumed block, and the correct shape of the request is whatever the library leaves in the block on the success path, not what a caller writes into it beforehand. Establishing that needs the post-return fault fixed, since it truncates the run.
| 2026-09-28 | **A harness defect fixed: `perun call` read through a literal argument, and two of this file's claims were wrong about it (2026-09-28).** Passing a command selector such as `0x632b8d6e` as the first argument made `perun call` fault *after* the guest had already returned, with `addr` equal to the selector. The post-call dump probed the argument for readability and then read it anyway: the probe is a `write(2)` to `/dev/null`, which returns `EFAULT` for a bad range rather than faulting, so it was never a guarantee, and the `from_raw_parts` that followed was unguarded. The dump is now restricted to the ranges `call` actually handed out — the scratch page, the context region, and the image — and anything else is reported as a literal. With that, the `-45020` call completes: `rc 0`, no fault. **Two claims in the previous row are withdrawn.** The library does *not* write into the caller's argument block: the header bytes `00 00 00 01` are what a little-endian `qword` read of that address displays as `0x01000000`, and the harness printed it in that form, so the apparent rewrite was a misreading of a correct value. And the fault was never inside the guest — the return value is printed before the fault line, and both are host-side. **The walk now runs the `-45020` path**, which it could not before: with the crash fixed it traces 83 927 guest instructions before the library leaves the image, at RVA `0xd731c`, through `jmp *%rdx` after `cmp $0x102` / `cmp $0x103` — Win32 error codes, and a dispatch through the import table. The walker does not follow the call, so the trace ends there. That is the next thing to read: the `-45020` decision is somewhere in those 83 927 steps, and the ring holds all of them, so it can be located the way the `-45034` publisher was.
| 2026-09-28 | **The `-45020` path's last guest block, and what the walk now records (2026-09-28).** The walk records `rip` and the low half of `edx`; `rdx` is added to the ring because the flattened dispatcher ends every import call with `movslq (%r10,%rcx,4),%rdx ; add %r12,%rdx ; jmp *%rdx`, so `rdx` at the step before the jump *is* the import address, and recording it names the API without needing the import table read. The `0xd731c` block that the previous row ended on decodes as: a carried value in `rdx` is range-checked against `0x102` and `0x103` (`cmp $0x102,%rdx ; seta %sil` and `cmp $0x103,%rdx ; setb %dil`), the two boolean results are folded into the next selector, the carried value is spilled to `0x15c(%rsp)`, and the block tail-jumps through `(%r10 + rcx*4) + r12`. **So `0x102` and `0x103` are not Win32 error codes and not return values** — they are bounds on a value the CFF carries between blocks, and nothing about them is a timeout or an enumeration error. That was worth separating: reading them as `WAIT_TIMEOUT` and `ERROR_NO_MORE_ITEMS` fits the constants and explains nothing, because the guest has not called anything at that point — the jump is what *makes* the call, from the block after the comparisons. With `rdx` in the ring the tail of the path is visible: the last guest blocks sit at RVA `0xe4c1b`..`0xe4c60` with `edx` stepping `0x14e39c01 -> 0x1a1 -> 0x0 -> 0xdace`, and the `rdx` values along it are the CFF's own state tokens (`0x32f88e9214e39c01`, `0x01fed4c698c3ba3a`), not host addresses. The guest is not sitting on a shim slot at the moment it leaves, so the import it is about to call is not yet determined by the ring — `r10` and `r12`, the table base, are set at entry and never change, and neither is recorded. That is the next field the walk needs.
| 2026-09-28 | **The `-45020` publisher is not any `mov` site, and one of my own negative results was an unvalidated tool failure (2026-09-28).** Fourteen `mov $0xffff5024,%edi` sites exist in the body and every one of them was probed with an int3 on the recognised-command path. None traps. The control site does trap at the same time, so the negative is real and not a mechanism failure: **the return code is computed, not loaded.** The same shape as the `-45034` case, where the live producer was a `sub`/`add` pair rather than any of the thirty-seven `mov $0xffff5016` sites. **A previous row's claim that a single `-45020` site was live is withdrawn.** It was measured with `--patch=6602d` — a bare hex string — which `parse_num` rejects; the run exited 2 before doing anything and the sweep read that as "no publisher". With the `0x` prefix the control traps as expected. Every such probe in this project needs a control before its negative is believed, and the lesson is the one the file already states: a negative from an instrument is evidence about the instrument until the instrument is shown to work on a case that must fire. Two harness facts also fell out. `perun call` needs `0x` on `--patch`; and the walker's ring report is emitted only from the handler's stop path, so a run where the guest returns before the budget prints nothing at all, which reads as "the ring is empty" when the ring is in fact full. The call on this path completes at roughly 110 000 steps, between a 105 000-step budget that fills the ring and a 120 000-step budget that reports nothing.
| 2026-09-28 | **The published OtpPayload layout is inert past the first word, on both recognised commands (2026-09-28).** A brief supplied an `OtpPayload` for the OTP command `0x3e58e7f9`: `version_be` as a `u64` whose byte 3 is 1, `dsid` as -1, then `ptr_mdm`, `size_mdm_ptr`, `ptr_md` and `size_md_ptr` as real pointers, with the envelope carrying an input size of 48 and an output size of 16. Built exactly and run: `-45020` (invalidInputDataParamBody), and the payload is byte-for-byte unchanged after the call, so nothing past the header is even written. A `dsid` sweep over -1, -2, 0, 1, 2 and 3 is uniform. Sweeping each qword of the 48-byte payload to `0xff` one at a time moves the result only for `+0x00` -- overwriting the version header gives `-45018` -- and leaves `+0x08` through `+0x28` completely inert. The same is true of the routing command: with `0x632b8d6e`, a sweep of `+0x0c` over 0 through 4096 and of every byte position 0..47 is uniform. **What these two codes have in common is that the body is validated from the first four bytes and then, whatever follows, is rejected on something the caller does not supply.** The environment id, the dsid, the output capacity and the output pointers are all inert in this build, so the shape the published layouts describe is not what this binary reads. Recorded also: a routing command cannot succeed on an unprovisioned machine by construction, so `0x632b8d6e` is the wrong probe for the happy path, and the OTP command is the right one -- both nevertheless stop at the same body check, which is now the single remaining obstacle and is known to be neither a size check nor a field of the supplied payload.
| 2026-09-28 | **The arguments do not start at +0x20 either, and the -45020 path never publishes the code in edi (2026-09-28).** A second published layout, from a different dissection of the OTP entry point, puts a 4-byte `global_header` at `+0x00` followed by 28 bytes of padding and the arguments at `+0x20` -- `dsid`, `ptr_MDM`, `size_MDM`, `ptr_MD`, `size_MD` -- on the reasoning that the caller's own test had put them at `+0x08` and `+0x10` and the library ignored everything between 4 and 32 as padding. Built and run: `-45020`, unchanged. The padding length is therefore not the discriminator, and the observation that drove it -- arguments at `+0x08` and `+0x10` being ignored -- is a property of the build, not of the format. **The OTP path does not publish its return code in `edi` at any sampled instruction.** The walker's stop trigger fires within 1.2 s of tracing on the `-45018` path, where `mov $0xffff5026,%edi` is what the trap catches. On the `-45020` path, with the OTP command and the same trigger, the walk runs the full traversal and the call returns without ever matching, even though the return value is `0xffff5024`. The two codes are therefore not published the same way: `-45018` is a constant loaded into `edi` on a path the walk visits, and `-45020` reaches `rax` by a route the register trigger does not sample. Locating it means following the value rather than the code, and the walker as built samples registers, not memory -- so the next instrument records writes to the guest-visible output range, which is where a computed code must pass through before it is returned.
| 2026-09-28 | **The register trigger is an unreliable instrument, and a control run is needed before any negative from it (2026-09-28).** The walker's stop condition tests the argument and result registers for the code being published, and it did fire on the `-45018` path in earlier runs. It no longer does. The mechanism is visible in the code: the value is published by an instruction, and TF traps *before* that instruction executes, so the register sampled at the trap still holds the previous instruction's result. Whether the trap observes the new value therefore depends on how many instructions follow the store before the walk leaves the image -- which is a property of the path, not of the instrument. On a path that publishes and returns immediately, the trap never sees it. This invalidates one claim in the preceding row. The statement that the OTP path never holds `0xffff5024` in `edi` was taken from sweeps with this trigger and is not evidence; the trigger could not have fired on that path for the reason above. `rax` is now sampled as well, and the same problem applies. **What survives is the part that did not depend on the trigger**: the fourteen `mov $0xffff5024,%edi` sites, each probed with an int3 against a control site that traps at the same time, none of them executes. That negative is sound because the control ran. **The rule this keeps restating has to be applied to the instrument, not only to the disassembly: a negative result needs a positive control in the same run, and a trigger that has not been seen to fire on the case under test proves nothing about that case.** The next instrument watches the guest-visible output range rather than a register, because a value on its way to `rax` must pass through memory.
| 2026-09-28 | **The packet header is exactly four bytes, confirmed in both directions (2026-09-28).** Sweeping the payload from an all-zero block with the version field set, one byte at a time, gives a clean split: a non-zero value at `+0x00`, `+0x01` or `+0x02` gives `-45018`, while a non-zero value anywhere from `+0x04` to `+0x2f` gives `-45020`. The header is therefore a four-byte field that must be `00 00 00 01` -- a version or a command count in network byte order -- and **nothing after it is examined**. The same split holds for the routing command. Two earlier claims in this file are narrower than this and are superseded by it. One said the switch is a single byte at offset 3; that was measured from a zeroed buffer and happened to be right, and it is right for a different reason than it looks: the three bytes before it must be zero, so the discriminator is the 32-bit field, not a byte. The other said every payload byte was inert, which is also wrong in the other direction -- bytes 0..2 are very much not inert, they must be zero, and a set byte there changes the result. The corrected statement is that the check reads four bytes and then stops, which is what makes every published layout that places arguments at `+0x08` or `+0x20` produce the same answer: there is nothing there for it to read.
| 2026-09-28 | **The init export does not populate the state object; the OTP call allocates it, and that is the -45020 subject (2026-09-28).** The body check reads four bytes of the packet and then rejects, and the two exports populate different things. Read at the gate global `0x19dda0` after each: after `cvu8io98wun` it is `0x0` -- the init export returns 0 and leaves no state object at all -- while after a single OTP call it holds a host pointer to a 0x28-byte block whose first qword is zero. So the object the body check consults is created by the operation itself, and the init export is not what fills it. That is consistent with the two exports' published roles: the init export yields version and protocol data, the operation export does the work, and neither is a substitute for the other in the same process. It also relocates the remaining question. The check is not over the caller's packet (four bytes, fully characterised) and not over a global the init export should have set (it is null after the init). It is over a field of the 0x28-byte object the call allocates, and the first qword of that object is the field the earlier walk named as the gate. **The next step is to fill that object**, which the runtime can do at the point of allocation the way the earlier seeding attempt did, and the earlier attempt failed for a reason now understood: it seeded the first qword, which is the flag, but the guest re-zeroes it immediately after allocation and before the check. Seeding a *different* field, or seeding after the zeroing, is the untried case.
| 2026-09-28 | **Filling the state object does not clear -45020, and the object is smaller than its allocation (2026-09-28).** The next step proposed in the previous row was to seed a field other than the first in the 0x28-byte object the operation allocates. `PERUN_GATE_SEED=<field>:<value>` now writes one qword of that block at allocation. Seeding each of its first four qwords with 1, and field 1 with 2, 0x11, 0x7fffffff, -1 and the image base, every run returns `-45020` -- no value, and no field, changes the outcome. The guest's own zeroing of the flag was therefore not what stood in the way; the block is simply not what the check reads. Incidental and worth recording because it sizes the object: seeding the fifth qword aborts inside glibc with a sysmalloc assertion. The allocation is 0x28 bytes but the object is **four** qwords, 32 bytes, so the fifth qword lands past it. The earlier `--peek-ptr` dump showed 0x28-byte allocations and the walker's register dumps showed a 0x28-sized request; the block itself is 32 bytes and the difference is tail padding. Consequence for the goal: `-45020` is not a state flag in this object and not a field of the caller's packet -- the packet contributes four bytes and the object contributes nothing that a caller can set. What remains is a check over something neither the frame nor this object holds, which is the same place the -45018 wall turned out to be before the version header was found.
| 2026-09-28 | **The session sequence was never replayed: the opcodes split cleanly, and the body check is what refuses (2026-09-28).** Every probe so far issued a single opcode in a cold process -- the equivalent of stepping straight to step 7 of the eight the Android run performs. Replaying all eight in one process through `perun seq` is possible and was done, and it changes the picture in one respect and not in another. With the version header laid down, five of the ten opcodes reach the body check and five do not: `0xb0eda7af`, `0xcfe0b46a`, `0x3e58e7f9`, `0x632b8d6e` and `0x85fe63b0` return `-45020`, while `0xb23c691e`, `0xc774d292`, `0x4069d332`, `0x4069d333` and `0` return `-45019`. The two session-init opcodes the Android dump shows first, `0xb0eda7af` and `0xb23c691e`, are **not a matching pair here**: the first is recognised, the second is not, and `0xc774d292` -- the opcode the Android dump attributes to SetMachineID -- is not recognised either. The opcode table of `CoreADI64.dll` and of the Android `libstoreservicescore.so` are therefore not the same set, and the Android call order does not transfer as a sequence. What the replay does confirm is that the body check is a per-call gate on a session that is still empty: the order does not change any outcome, and seeding the state object does not either. The three recognised opcodes that matter -- the OTP request `0x3e58e7f9`, provisioning `0xcfe0b46a` and `0xb0eda7af` -- all reach it and all are refused.
| 2026-09-28 | **What the call writes into the image, which is where the -45020 subject is (2026-09-28).** `PERUN_DIFF=1` snapshots the image before a call and reports every qword it changes. One `0xb0eda7af` call changes 47 qwords, in three groups: `0x19d020..0x19d058` (eight qwords replaced with what look like encoded values, and `0x19d050` loses the CFF token `0x4069d332`), a lone `0x19d088` that goes from `0x13284975` to `0x13284976`, and a block at `0x19dba0..0x19ddb0` that goes from all-zero to a run of distinct 32-bit-looking values, immediately followed by the state pointer `0x19dda0` being set from zero to a host heap address. The `0x19dba0` group is the finding: a 48-byte structure of per-call data the library builds for itself, written *after* the packet is rejected. It is not an input the caller supplies and it is not the 0x28-byte object the earlier seeding attempt filled -- different address, different size, written by the call rather than allocated by it. That is consistent with everything measured so far: the body check refuses because the state it consults is not yet populated, and the population happens later in the same call, in a structure the caller has no handle on. Also recorded because it invalidates a step: the counter at `0x19ddb8` goes from `0x0000000100000000` to `...003f` in a single call, so it is not a call count and the earlier plan to replay a longer sequence is not expected to change on its own. The five recognised opcodes remain refused, and this is the first account of what the library writes when it refuses.
| 2026-09-28 | **The diff structure is not per-call state, and the packet is read past the header only as input to it (2026-09-28).** The previous row read the group at `0x19dba0` as state the library builds for itself. Tested, that reading is wrong in a way worth recording: across three different recognised opcodes the group is written identically, 47 qwords each time, and its values differ between runs of the same input, so it is derived per run and not per call. It does change when a single packet byte changes, so the library reads the packet beyond the four-byte header -- but the return code does not, and a non-zero byte at `+0x00` alone still gives `-45018` while every other offset in the 48-byte packet gives `-45020`. So the header is still the only thing the decision depends on, and the group is a downstream product of the whole packet, not its subject. The five recognised opcodes all change the same 47 qwords and are all refused identically, which is the cleanest statement yet of the remaining barrier: a recognised command with a correct header is refused on something that is the same for every command, and the caller's packet does not reach it.
| 2026-09-28 | **Two corrections: the diff group is command-specific, and the callback-vtable hypothesis is refuted (2026-09-28).** The previous two rows read the 47 qwords at `0x19dba0` in opposite and both wrong ways. It is not a per-run constant: the set of changed addresses is the same for all five recognised opcodes, but **38 of the 47 values differ between them**, so it is a fixed scratch area the library fills with command-specific data. It is also not the subject of the decision -- it is written during the teardown that follows the refusal, and reading it explains nothing about why the call was refused. That remains the honest description and the earlier framing is withdrawn. The Android frame's `+0x18` and `+0x20` hold code pointers, and the hypothesis that they are host callbacks whose absence is what the body validator rejects is refuted by measurement, not by argument. Setting either or both to 1, to the image base, or to the address of the export's own entry -- three distinct kinds of value, non-null and pointed at code -- changes nothing: every combination returns `-45020`. A null check would have moved on the first, and a call through the slot would have crashed on the third. Neither happened, so the frame is not read past the header at all, which is what the byte sweep had already said.
| 2026-09-28 | **Every caller-reachable input is measured and inert; the barrier is not a payload (2026-09-28).** Closing out the input search. `r8` and `r9` were the last two arguments never given a real test: the cookie in `r9` was tried as zero, as the `vdfut768ig` entry, as the `cvu8io98wun` entry, and as a mid-`.text` address, with `r8` at zero as the Android dump shows, and all four give `-45020`. A real 347-byte SPIM from the Android run was then placed in the packet after the four-byte header and offered to the provisioning opcode `0xcfe0b46a`, the initialiser `0xb0eda7af` and the OTP opcode `0x3e58e7f9`; all three still return `-45020`. So the barrier is not a missing payload and not a missing cookie. The full measured set, every item with a control: the opcode in `rcx` (five values recognised, four not); the four-byte version header (byte 3 must be 1 or 2, bytes 0..2 must be zero); the size pair at `+0x08`/`+0x0c` (threshold exactly cursor+4); the buffer pointer at `+0x00`; the packet body past the header; `r8`; `r9`; the caller's own memory, into which the library writes nothing; the call order, replayed through `perun seq`; the state object, seeded in all four of its qwords across six values; the virtual filesystem, walked by the loader with and without a real `adi.pb`; and the two exports the library has, which are the only entry points that exist. None of them changes `-45020` once the opcode and version byte are right. What remains is a condition inside the flattened body of `vdfut768ig` that is satisfied on a real Windows host by something this environment does not reproduce — the state a provisioned machine carries, since `ADIGetLoginCode` is documented as reporting whether provisioning information was cached on the machine. Two independent oracles agree that the caller does not supply it: the un-obfuscated `libstoreservicescore.so` stamps only the version byte and never assembles a body, and `CoreADI64.dll` exports no wrapper that could. **The `-45020` barrier is therefore characterised but not passed, and `perun adi headers` is not implemented, because shipping the Android engine under that name would be a substitution and not the Windows path the acceptance criterion names.** |
| 2026-09-29 | **The `-45002` front was manufactured by this project's own probe, and the real front is `-45020` (2026-09-29).** `--poke=0x19db98=scratch` writes a host pointer into a slot inside the library's state. With it the call returns `0xffff5036`; remove it and the same call returns `0xffff5024` (`-45020`); remove every poke and it returns `0xffff5016`. **Everything recorded for `-45002` — the `0x5b0a9` front, the `test edi,edi` at `0x66bb8`, the 80 457-instruction walk, the gate object, the `lock cmpxchg` singleton and the three blocks read out of them — describes the library's unwinding after being handed a bogus pointer, and is withdrawn.** `0x19db98` is not a gate. The seven frame shapes and the `r8`/`r9` sweep were measured on that manufactured path and must be re-run against `-45020` before they are believed. |
| 2026-09-29 | **`-45020` is published unconditionally at `0x8ff0a`, and the real payloads are captured (2026-09-29).** On the clean path with a real 16-byte payload the walk runs 222 374 instructions and `0x8ff0a mov edi,0xffff5024` materialises the code with no `cmp`/`test`/`jcc` on the segment; the nearest conditional is `0x8ff25 cmp QWORD PTR [rsp+0x80],0x0`, a stack slot rather than the packet or the frame, so the routing was decided earlier. The three payloads from the working Android engine are saved as `payload_init_1.bin`, `payload_init_2.bin` (both 16 bytes, byte-identical) and `payload_prov.bin` (48 bytes), all starting `00 00 00 02`; a zeroed 16-byte buffer gives `-45018` instead, so the header is load-bearing and the twelve bytes after it are not. Every hypothesis about the body had rested on a synthetic header until now. |
| 2026-09-29 | **Nobody imports CoreADI statically; the module name is assembled at run time (2026-09-29).** All 220 PE files under the extracted iTunes tree were swept: no import-table entry for `CoreADI` or `CoreADI64`, and the string `CoreADI.dll` occurs only inside the two copies of the library itself. The name is the internal one, not the file name, which is why every name-based search for the caller has come back empty. |
| 2026-09-28 | **The packet packer is `0x1dbfd0`, and it reads the frame's five argument slots at `+0x20`..`+0x40` (2026-09-28).** `qi864985u0` is a five-line wrapper: it copies its five register arguments to `-0x38`..`-0x18(%rbp)`, points `-0x10(%rbp)` at the struct at `-0x58(%rbp)`, and tail-calls the packer. The packer at `0x1dbfd0` reserves `0x1278` bytes of stack, takes that struct pointer in `rcx`, and loads `+0x20`, `+0x28`, `+0x30`, `+0x38`, `+0x40` into `r11`, `rdi`, `rsi`, `rdx`, `r8` — which are exactly the five arguments in order: `dsid`, `out_mdm`, `out_mdm_len`, `out_md`, `out_md_len`. It then dispatches on `ebx = 0xfffff8d2 + *(frame+0x00)`, so the pointer at `+0x00` selects the path. **These five slots are past `+0x10`, where the frame built for the Windows lane was empty**, and the Android frame dump confirms they are populated there — `+0x28` and `+0x30` are a heap pointer and a matching length, `+0x38` and `+0x40` likewise. Filling all five in the Windows lane as a plausible OTP request, together and one at a time, does not move the return from `-45020`; a big-endian body length in bytes 4..7 of the packet does not move it either. The TLV hypothesis is refuted by measurement, as is the reading that the packet is four bytes and nothing more: the caller stamps the version and the packer serialises the five arguments, but where it puts them is in the later blocks of the packer, which the dispatcher reaches only after the `0x19db98` NULL check passes. || 2026-09-28 | **All six `CoreFP.dll` exports reject their arguments before touching ADI (2026-09-28).** Called with null arguments, five of the six return `0xffff5bd9` (`-42023`) identically and `YlCJ3lg` returns `0xffff5a58` (`-42408`); `dku592fbFAj` faults. None of them reaches the ADI path: the seal experiment records no read of `.data`, and no export attempts `LoadLibrary` on `CoreADI64.dll` or a `GetProcAddress` for either export name — the only shim activity anywhere in the run is the static-phase `LoadLibraryExW` that the loader itself performs. The uniform return across five distinct entry points is the signature of a shared argument guard, not of five different code paths: these are the FairPlay entry points, and they are refusing input before any work happens, so the caller this project needed is loaded and callable but not yet driven far enough to resolve `vdfut768ig`. That is a narrower and more honest statement than the previous row's "answering rather than refusing" — the module answers, but the answer is a rejection at the door. What driving it needs is a correctly shaped first argument, and nothing in this project has established what that shape is: the module is obfuscated FairPlay code, unlike the Android caller, whose five-argument signature was decoded from the library that wraps it. The remaining route is unchanged and is now the only one: find the argument shape this module wants. || 2026-09-28 | **`CoreFP.dll` now loads and runs under the runtime, and its export returns a FairPlay code (2026-09-28).** Two shims were missing for it — `GetModuleFileNameW` and `IsValidCodePage`, both named by the runtime's own scaffold output — and adding them was enough: the module loads at its preferred base `0x7c800000`, `DllMain` returns TRUE, and the shim table reports 113 resolved APIs with no unresolved import left. Its six exports are obfuscated, and calling one, `X46O5IeS`, returns `0xffff5bd9`, which is `-42023` and therefore outside the ADI range: a FairPlay status, not an ADI error. So the caller that was missing from this project is now running, and it is answering rather than refusing. The seal experiment on it reports no reads of `.data` from that entry, so the arguments, not the module's globals, are what it is short of. This makes `CoreFP.dll` the first live lead that has not been refuted: unlike the packet shape, the `adi.pb` key and the hardware vector, it is a component that demonstrably executes here. Driving it to the point where it resolves `vdfut768ig` by `GetProcAddress` and builds the frame for real is the remaining route to the invocation shape, and it needs a search for which of the six exports is the Anisette entry, plus working arguments for it. || 2026-09-28 | **The hardware-vector theory is refuted: the DLL imports none of the hardware APIs and calls none (2026-09-28).** A theory was offered that `vdfut768ig` builds a vector of hardware identifiers — MAC addresses, volume serial, `MachineGuid` — before generating a token, that our shims answer with nothing, that the vector is therefore empty, and that the `setne` at RVA `0xd6560` is `if (vector.empty()) return -45002`. The shims make this testable, and they answer it. `CoreADI64.dll` imports 103 symbols from KERNEL32 and ADVAPI32, and **`GetAdaptersAddresses`, `GetAdaptersInfo`, `GetVolumeInformationW`, `RegQueryValueExW`, `GetCurrentHwProfileW`, `GetComputerNameW` and `GetSystemInfo` are not among them.** Six of the seven are not even present as strings anywhere in the 1.7 MB image, so it cannot resolve them dynamically either. The seventh, `GetVolumeInformationW`, is present but never called: across the whole invocation the only shim the guest reaches is `LoadLibraryExW`. A vector built from those sources could not be built, and no answer the runtime gave to a hardware query could matter, because the query is never made. **The empty vector is not a shim failure; the collection is not on this path.** This is the third theory in a row that attributed `-45002` to something the guest never touches, after the packet shape and the `adi.pb` key, and the common error is the same each time: an interpretation of one block, treated as the whole story. The measurements that hold are the ones that watched what the guest actually did. What remains unexplained is real and narrow: the `setne` compares two fields of an object the library builds, the object is not the caller's packet, and nothing in this project has shown what fills it. || 2026-09-28 | **The provisioning blob is never read on this path, so its key is beside the point (2026-09-28).** A theory was offered that `adi.pb` from the Android run fails because the Windows build decrypts it with a key derived from `MachineGuid`, CPU and BIOS, so the session vector stays empty and `-45002` follows. The file I/O shims make that testable rather than arguable, and they answer it: across `DllMain` and across every call shape exercised, **not one filesystem call is made** — no `CreateFileW`, no `ReadFile`, no `PathAppend`, no `PathIsDirectoryW`, no `GetFileAttributesW`, and not even the `SHGetFolderPathW` that the earlier round recorded while walking the directory. The `Global\adi-pb-unique` string is present in the image, so the named-object path exists, but on the paths reached here the library never gets as far as looking. A wrong key could only matter if the file were read at all. This retires the whole class of theories about `adi.pb` provenance -- Android-generated versus Windows-generated, encrypted with the wrong key -- as unmeasurable here: they all predict a decrypt failure at a point the call never reaches. It also sharpens what the `-45002` gate is. The check at RVA `0xd6560` compares `obj[+0x08]` against `obj[+0x10]`, and the seal experiment shows the body consults exactly two globals, the state pointer and one indirection table. Whatever fills that object is filled before the check and without the filesystem, which in a library that otherwise reads no external state at this stage points at something derived from the machine rather than from disk. That is an inference, and it is recorded as one: what the vector is filled with has still not been shown by anything in this project. || 2026-09-28 | **The suggested provisioning shape does not move the call past `-45002`, and two earlier readings are corrected (2026-09-28).** A shape for `0xcfe0b46a` was proposed on the reasoning that `ProvisioningStart` must return a CPIM, so `Output Size` at `+0x0c` was zero and the body validator had nowhere to write. Built exactly: envelope `+0x00` to the packet, `+0x08` input 48, `+0x0c` output 512; packet `00 00 00 02`, `dsid` `-1`, the 347-byte SPIM pointer and length at `+0x10`/`+0x18`, a 512-byte CPIM buffer pointer at `+0x20` and the length slot at `+0x28`. It returns `-45002` — and so does every variation: output size 0, 16, 512; with and without the CPIM pointer pair; the SPIM pointer present or absent; the header present or absent. **The `-45020` to `-45002` step came earlier and from something else** — the `0x19db98` NULL gate, not the packet shape. With that gate the call lands on `-45002` whatever the packet contains, which is consistent with the seal result: the body reads the state pointer and one indirection table, and no field of the caller's packet is consulted after the header. Two corrections to earlier rows. The `unknownAdiCallFlags` reading stands and is re-verified here: `+0x08` of 0, 1 or 4 returns `-45034`, while 8, 16 and 32 pass it. But the statement that the gate "is decided by the packet" is not supported — the gate and the flags are independent of every packet field swept. And the row claiming `0xcfe0b46a` had no special status is confirmed rather than corrected: all five recognised opcodes behave identically at every stage. The conclusion of the previous row stands unchanged — `-45002` is the empty-provisioning-keys check over library-built state, not a missing argument — and this round is the direct test of the alternative, with a control at every step. |
| 2026-09-28 | **The `0xd731c` jump is a compiler switch, not an import call, and the -45020 envelope hypothesis is refuted (2026-09-28).** A brief asserted the sequence `movslq (%r10,%rcx,4),%rdx ; add %r12,%rdx ; jmp *%rdx` at RVA `0xd731c` is a tail call into an import, with the nearby constants `0x102` and `0x103` being `WAIT_TIMEOUT` and `ERROR_NO_MORE_ITEMS` so a shim's return value would decide the branch. Both parts are wrong. The table is indexed by a 32-bit sign-extended entry and combined with a 32-bit displacement, which is the shape of an MSVC switch jump table, and the target it reaches is RVA `0xe4c1b` -- inside the library, not a host shim. A shim call would leave the image, and it does not: the guest continues in the library. The two constants are range bounds on a value the flattened code carries between blocks (`sil = rdx > 0x102`, `dil = rdx < 0x103`), folded into the next block's selector; there is no preceding call whose return they could be reading. **The envelope hypothesis is also refuted.** The brief predicted `-45020` would clear once Output Size at `+0x0c` were set to 8, on the reasoning that the routing result needs somewhere to go. Measured: with the command recognised, `+0x0c` swept over 0, 1, 4, 8, 12, 16, 32, 64, 256 and 4096 with `+0x08` fixed at 16 returns `-45020` in every case, and so does a block holding only the version field. The input/output pair is the check already decoded at `0x66bfc` and it is passed; `-45020` is decided elsewhere, and the live publisher for it is the single site at `0x8f69d`. Two of my own readings are corrected here as well. The guest does not leave the image at `0xd731c`; what ended was the walker's ring window, and I attributed the walk's end to a host transition. And the block after a call on this path is the library's own scratch rather than the caller's argument block -- `scratch[0x0]` reads `0xfffffffe01000000` because the environment id and the version were written adjacently, not because the header was rewritten.
| 2026-09-20 | Recorded-defect fixes. Six contained fixes, none touching the SAP/store happy path: 200-after-resume now truncates the partial to 0 inside the HTTP layer before the fresh body streams (§ 5.9); the zip writer emits real ZIP64 structures (EOCD + locator, `0xFFFFFFFF` placeholders, regenerated extra blocks) instead of truncating sizes/counts (§ 5.9); `--limit`/`--max-results`/`--page` reject garbage and out-of-range with a usage error instead of a silent default or wrapping cast (§ 5.9); `--trace-file` redirects stderr to the file so shim/trap trace lines actually land there; the trap message no longer names the nonexistent `scaffold` subcommand (§ 5.8); `perun info` lists imports (DLL, named + ordinal, IAT fallback) and exports alongside headers and sections. The ambiguous `MZFinance.BadLogin` with empty failureType and no code in play stays a hard failure but now names the 2FA path (`--auth-code`) instead of implying wrong credentials — live fire showed the correct password drawing this shape, a code arriving, and password+code succeeding; the failure mapping lives in test-covered `classify_auth_failure`. Doc corpses corrected: no store-level `--mac` flag, bare-`sap` endpoint comment matches the compiled constants, the CD-tail `madvise(DONTNEED)` the comment promised now exists, the inflate header test no longer cites a live download. |
| 2026-09-22 | Gate re-verified from zero without trusting prior notes (stock `objdump` + live runs): the `cmpq` at `0x5b20f`, both trampolines, the 37-site count (both DLL builds), and the table/key mechanism confirmed byte-exact; a first ZF-forcing variant crashed mechanically (register clobber — corrected by the clean rerun in the next row). Calling convention corrected in place: `vdfut768ig` takes two pointers (`rcx` NULL-or-valid, `rdx` required struct with a `+0xc` write), no command-code register exists, the 0..255-uniformity claim is withdrawn; `cvu8io98wun` is the init half (`[+0]=0x2000000001`, `[+8]=0`, `rdx` ignored); the directory walk is stepwise with zero enumeration past `adi/`; registry silence verified against instrumented shims. |
| 2026-09-22 | Clean ZF-flip rerun at `0x5b20f` (`pushf` + mask + `popf`, all registers and flags intact): both ZF values return `0xffff5016` via different routes (ZF=0 skips the directory walk, ZF=1 walks it), so the exit is funneled, not decided, at this `cmp` — single-point flag flip is dead as a bypass. Corrects the dirty `xor ecx,ecx` variant (mechanical crash, not branch evidence) and notes the `eax`-as-state-counter hang plus ~225 table-base consultations scoping way 3. |
| 2026-09-22 | In-process chaining harness (`crates/perun-cli/examples/chain.rs`, 3 unit tests): init leaves 0 `.data` bytes changed, warmed op call still `0xffff5016`, op mutates ~218 bytes in 43 runs, cold control identical — init sequencing eliminated as the missing piece. |
| 2026-09-22 | fpdi transport emulator (`crates/perun-cli/examples/fpdi_emul.rs`, 6 unit tests, 16/16 self-checks byte-exact, live parity verified): GET→405, unknown→404, POST→500 Jersey HTML, non-JSON Content-Type→415, other methods→403. Bodies never discriminate; entity format must come from the caller. |
| 2026-09-22 | Live spim from GSA (`MidService/startMachineProvisioning`, ec=0, 347 bytes, no Apple ID needed for step one) + gateway split (GSA midStart/midFinish vs Windows fpdi, which rejects the same plist); (dsId, spim) by-value feeds never leave -45034 — the Windows arm wants pointers, next via the in-process harness. Machine-ID module (`perun-shims/machine_id.rs`, clean-room MD5, Blackwood modern/legacy pins, Linux collectors, 5 tests). |
| 2026-09-22 | In-process spim feed (`feed_spim`, child-per-case): envelope shape accepted for all ops (always -45018 invalidInputDataParamHeader — arithmetic correction, not -45026), flat/session arms confirm the union model; Ghidra table-xref blindness quantified (24/438). cvu-init chained into the envelope (BC) still -45018. repr(C) invocation (command@+0x10, cmds 0–10, both flags): always -45018, no writes. vovan2200 DataPacket/MainContext shapes return -45034 (flags gate first); DB hybrid (envelope sizes + packet) moves all first-words to -45018; op called twice: no accumulation. Split args (DP2/DP3) still -45034, DF dies. New codes -45041/-45035/-45028 mapped. |
| 2026-09-22 | Header validator decoded (4 byte-reads + OR-fold, INT3-live, exact-match gate) + flat/split-arg matrix: pointer-first confirmed. |
| 2026-09-22 | Header outcome gates on missing state (ZF/r9d/content all funnel): valid header unobtainable offline, proven. |
| 2026-09-22 | P-code struct-touch map: only 27+28 memrefs, listing ends ~0x66c1f (validator region has no Ghidra function at all). |
| 2026-09-22 | Caller architecture (CoreFP 8-call session cluster 0x1b5da30, 4-arg convention, R8/R9 sweep inert, zero direct callers). |
| 2026-09-22 | Status checkpoint: envelope accepted (outer -45034 passed); -45018 is header parse of *Arguments; first header read at RVA 0xb151d (MOVZX EBP,[RCX+RDX]); GSA gateway live (ec:0, 347-byte spim). |
| 2026-09-22 | `perun scaffold` implemented (ways-forward item 5 closed, SAP/store happy path untouched): the new perun-persona subcommand parses Win64 and SysV trap lines — including the hint's quoted `DLL!func(args)` payload pasted back verbatim — and emits a compiling `win32_api!` skeleton with the observed arguments and the owning source-file hint (§ 5.8 item amended in place, README command block extended); both trap reporters name the command again. Proven live: a synthetic PE32+ with one unresolved import fires a real TRAP, the hint feeds `scaffold`, and the emitted stub compiles inside `perun-shims`. |
| 2026-09-24 | IPA replication re-measured end to end. Verified live across 31 production packages up to 3.89 GB (PUBG Mobile) and 47,007 entries in a single archive (Tanks Blitz) with zero errors. 32.3 GB downloaded in total. The `ipa.rs` note was wrong twice: `3.14 GiB` should read 3.14 GB (2.92 GiB), and its "under tens of MiB" RSS claim does not hold — measured 1.0-1.1 GiB peak with wait4/ru_maxrss.
| 2026-09-24 | Multi-call session driver for the ADI lane (§ 5.8, § 6.7 row 20): `perun seq` loads one image and runs one `DllMain`, then drives a script of export calls in a single process (verbs `load` / `poke` / `call` / `zero` / `dump`); `perun call` gains `--load=NAME=FILE` for feeding a file as a named guest buffer, and `PERUN_SEQ=N` repeats one identical call in-process. Option values now resolve after the whole command line is parsed, so a `--load`-registered buffer name works as a `--poke` value in any order — at the cost of a malformed poke value being rejected only after parsing, and `--poke-ptr` writes applying in resolution order. The `call` output format follows: invocations print as `call#N <export>(…)` and the scratch page dumps per non-zero qword (`scratch[<offset>] = <value>`, or an explicit all-zero line) instead of a `scratch[0..64]` hexdump. Verified live against `CoreADI64.dll`; the SAP and store lanes are untouched. |
| 2026-09-24 | Formatting baseline. The whole workspace is formatted with `cargo fmt --all`, so `cargo fmt --all -- --check` exits 0. The formatting landed as its own commit and `.git-blame-ignore-revs` (repo root) lists it, so `git blame` attributes reformatted lines to the commit that last changed them logically instead of to the reformat. The file is honored by GitHub natively; a local clone needs one command once per clone: `git config blame.ignoreRevsFile .git-blame-ignore-revs`. |
| 2026-09-25 | **SAP peak RSS 57.9 → 9.2 MiB: `cache_complete` was reading every pinned asset whole.** It called `std::fs::read` on each of `CoreFP`, `CoreFP.icxs` and `CommerceKit` purely to compare `len()` and a SHA-256 — 35.8 MiB of transient heap, one 27.7 MiB buffer at a time. A `smaps` snapshot at the peak showed exactly that: two anonymous `rw-p` regions of 28 336 kB resident each, 55.4 MiB of the 58.1 MiB total anonymous, and **no guest mapping present at all** — the peak is reached during cache verification, before any image is mapped. `malloc_trim` could not help, because a high-water mark that has already been recorded does not come back down. Size now comes from `metadata()` and the digest is streamed through a 64 KiB buffer with `perun_core::sha256::Sha256`, so the buffers never exist. Warm peak 9 308–9 492 KiB over five runs, against 59 316 KiB before; the store lane already measured 9.7 MiB because a plain `download` never touches the SAP assets at all, so this is what puts the two lanes on the same figure. `streamed_digest_matches_the_pinned_one` pins the streamed hash to the same digests the whole-file path verified, so the optimisation cannot start accepting a corrupt cache. The `malloc_trim(0)` in `SapRuntime::new` is kept for the cold path and its comment no longer claims 20 MB: measured, 9.2 MiB with it and 9.2 MiB without. |
| 2026-09-25 | SAP peak RSS 27.1 → 9.5 MiB, and the rdtsc patch set cut to what a session reaches. An execution census (`archive/rdtsc-census`) showed CoreFP reaches **none** of its 6 269 rdtsc sites on any path that has been driven, so its table ships empty and its 10.5 MiB of resident `__TEXT` disappears; CommerceKit ships all 251. Separately, the image load was spending 198 of its 206 ms re-deriving a SHA-256 the fetcher had already verified, which is now passed in (images 206 → 8.9 ms), and `perun sap` went 402.6 → 231.7 ms. The 485-byte signature that appeared intermittently in a soak was the `IOIteratorNext` parity counter surviving across sessions; `reset_shim_state` per `SapRuntime` removed it (550/550). Full LTO plus one codegen unit took the binary from 4 139 648 to 3 289 328 bytes. |
| 2026-09-25 | IPA replicator no longer maps its input. It was mmap'ing the whole archive and leaning on `MADV_SEQUENTIAL`, which left peak RSS to the kernel: identical runs of one binary swung 532..1012 MiB on a 3.62 GiB package and climbed as the page cache warmed. `replicate()` now streams through a `File` — 66 KB tail read for the EOCD, one read for the central directory, 30 bytes per local header, entry bodies through a 512 KiB buffer. PUBG 3.62 GiB: 691 676 → 13 148 KiB; Tanks Blitz 2.92 GiB: 625 992 → 32 688 KiB (median, N=5). Output verified: 47 008 entries and CRC clean on Tanks Blitz, 1 079 entries / 14 sinfs / all executables 16 KiB aligned and CRC clean on a live Telegram download. |
| 2026-09-25 | IPA replicator correctness fixes from a 24-package synthetic fuzz corpus and 16 real packages, all four verified by mutation (each test re-broken and confirmed red). **F1:** `parse_central_at` read the record as `(time, date)` while `add_stored` and `finish` write `(date, time)`, so every *copied* entry landed its two halves in each other's field — the modification timestamp of every entry of every package was transposed. One-line reader fix, no writer change. **F3:** `replicate()` now writes to `<dst>.partial` and publishes by `rename`, so a failure anywhere in the copy loop can no longer leave a truncated package at the path the caller was promised a finished one at; the partial is removed on every failure path, including the `Ok(false)` no-bundle case. **F4:** the multi-disk check read `eocd[20..22]`, which is the *comment length*, so every archive carrying an EOCD comment was rejected as multi-disk; the disk numbers are at `eocd[4..8]` and the comment length is now only what it is. **F7:** the EOCD scan believed the last `PK\x05\x06` it saw, which a forgery in a comment or entry data can displace; a candidate is now believed only when the directory it names ends at or before the candidate itself. That made the absolute offsets inside a record a live hazard, so `find_eocd` takes the window's own offset (`find_eocd_at`) — the 66 KB tail of a 3 GB package starts three gigabytes in. Separately, the documented memory model is now empirical: `peak ≈ 2.8 MiB + 165 B × entries + 2.95 × cd_size`, measured over 40 packages, which replaces the previously implied guarantee of a flat ceiling — real packages stay ≤ 32 MiB, but the accepted input space reaches 70.2 MiB at 65 534 entries with 255-byte names. |
| 2026-09-25 | **25 crates out of the object form, and with them the whole ICU4X slice.** `cookie_store` existed for one reason: it is a cookie jar, and it was the only direct source of perun's `mz_at0` session. It also dragged `psl-types`, `publicsuffix`, `idna`, `idna_adapter` and fifteen ICU4X crates, all under the copyleft `Unicode-3.0` — linked into the binary so a cookie jar could decide whether `evilapple.com` is a parent of `apple.com`, a question that cannot arise when the only hosts are `*.apple.com` and `*.itunes.apple.com`. The removal is one manifest line: ureq enables `url` only from its `cookies` feature, so dropping that feature drops `cookie_store`, `url`, `idna` and the corpus behind it. `store::cookie_jar` replaces it in about 200 lines of `std` — the same curl-format file, `Set-Cookie` folding, RFC 6265 path matching, and a per-hop `Cookie` header recomputed so a suffix cookie does not follow the IPA download's 302 onto Apple's CDN. Object form: 71 crates → 36, and no `Unicode-3.0` obligation is left in it. `unicode-ident` keeps that licence build-time only, which it always was. Verified live: the 16-cookie session survives a load/save round trip with identical fields, and `list-purchases` returns all 41 purchases over DAAP, which is the endpoint that 401s first when cookies are lost. Note that Cargo.lock still *lists* the removed crates as optional dependencies no enabled feature requests — that is the resolver's bookkeeping, not the build graph, so the licence generator reads the build graph (`cargo tree`) rather than the resolve graph, which is a superset. |
| 2026-09-25 | **F8** in `strip_zip64_extra`, and the `memmap2` dependency removed. On an extra whose last field declares a size running past the end of the buffer, the truncated branch appended the tail and `break`, and the trailing `if i < extra.len()` then appended the same bytes again — a 9-byte extra came back as 18, silently, on both the local and the central path, and near the `u16` ceiling the doubling crossed the length limit and refused the entry as "local extra too long", naming a size constraint instead of the malformed field. The branch now returns. Pinned by `truncated_extra_tail` and by `strip_zip64_extra_never_grows`, which asserts the general property (output no longer than input, and every surviving byte present in the input in order) over 2 000 pseudo-random extras; both mutation-checked. `memmap2` was declared but never used — it has not been linked into the binary since the replicator stopped mapping its input — so it is out of `Cargo.toml`, out of `Cargo.lock` (nothing pulls it transitively), out of NOTICE, and out of both third-party crate tables. It is removed, not re-attributed: the NOTICE line described a mapping that the streaming rewrite had already deleted, and leaving it would have been a false statement about the distributed object rather than a stale one. |
| 2026-09-27 | **Anisette v3 generated locally, on x86_64 Linux, no Wine and no remote re-signing server (§ 5.8a).** Headers are produced against the real Apple endpoints: `GsService2/lookup` and `MidService/{start,finish}MachineProvisioning` all HTTP 200, Apple answers `<key>ec</key><integer>0</integer>` with `ed`/`em` empty, and `ADIGetLoginCode` is 0 afterwards — reproduced 3/3, `X-Apple-I-MD-M` stable and `X-Apple-I-MD` rotating per token pair. Artefact `43f16eb` on `rnd/phase1-standalone-anisette`. **The engine is the Android `libstoreservicescore.so`, not the PE in § 5.8, and it must be an x86_64 build. The engine source is Apple's own APK (`apps.mzstatic.com/.../applemusic.apk`, Apple Music 4.9.6, versionCode 1447), a universal release whose `lib/x86_64/` carries all eleven classic ADI exports and the same three `libCoreADI.so` symbols. An earlier mirror kit (3.9.0-beta) is no longer used. The 4.x line is not arm-only — 4.9.6 ships x86_64 as well, and it is fetched by HTTP range at run time, never vendored.
| 2026-09-28 | **The `invalidParams2` comparison is a field-to-field bounds check on the object, and the object is not the one at `0x19db98` (2026-09-28).** Walking the `-45002` path with both gates open runs 79 970 guest instructions and ends in the block at RVA `0xd6560`, which reads four fields of a structure through `r11` — `obj[+0x08]` into `rcx`, `obj[+0x10]` into `rdi`, `obj[+0x18]` into `edx`, `obj[+0x2c]` into `ebp` — and then compares `obj[+0x08]` against `obj[+0x10]` with `setne`, and a second pair with `setae`, folding the two into `rax`. That is a bounds and consistency test on an object, the same shape as the `unknownAdiCallFlags` check but one level down. What is new is that the object is not reached through the `0x19db98` slot: populating that slot's target, its `+0x08`, `+0x10`, `+0x18` and `+0x2c` in every combination leaves the return at `-45002`, so `r11` is loaded from a register that the flattened path derived rather than from the slot. The pointer the comparison needs is therefore produced inside the body, and the object it describes is whatever the library builds for itself on the way. That is why seeding four fields of a caller-supplied object does nothing: the value being validated is not the caller's. **The practical consequence is that `-45002` is a self-consistency check on library-internal state, not a missing argument**, and no input the caller controls reaches it. Static analysis agrees it is unreadable from outside: the `.data` globals in this image are addressed only through the obfuscation table, so neither `objdump` nor Ghidra's decompilation resolves them — Ghidra's own output warns it could not recover the jump table ("Could not recover jumptable ... Too many branches") and renders the body as a bare indirect call. |
| 2026-09-28 | **The walker's ring window was showing the oldest entries, not the newest (2026-09-28).** Two rounds of conclusions this project drew about a walk were drawn from a report that printed a window starting at the oldest stored entry rather than the one ending at the last, so the tail of every walk was missing and what was printed had already scrolled out of the ring by the time the run finished. With `n = STEP_IDX` and `slot = (idx + k)`, adding `k` to an index that already points past the newest entry walks forward into slots the ring never wrote. Fixed to end at `STEP_IDX - 1` and start at `STEP_IDX - count`, verified against a walk of 80 218 steps. Two consequences: the window is now the true tail, and in the `-45002` walk the final guest instructions end well before the call returns — the last 128 steps are host code in the epilogue, so the block at RVA `0xd6560` where the comparison happens is not adjacent to the return. This does not change the finding itself, which stands on the walk reaching that block and on the field-to-field comparison decoded there, but it does mean any earlier reading of "the last N steps" from this tool was a reading of the wrong window. |
| 2026-09-28 | **`iTunes.exe` and `CoreFP.dll` are the Windows callers, and CoreFP runs under the same runtime (2026-09-28).** Both `iTunes.exe` (38 MB) and `CoreFP.dll` (33 MB) contain the strings `vdfut768ig` and `cvu8io98wun`; so do the two ADI libraries themselves, which is the export table. `iTunes.exe` is the application, but the more useful caller is **`CoreFP.dll`**: its image base is `0x7c801000`, the same layout this project's runtime already maps and whose `vdfut768ig` path has been walked all along, and it is the module that owns the FairPlay signing path Anisette feeds. A caller that already runs under perun-shims, with no Bionic and no QEMU, is the shortest possible route to the real invocation shape. What could not be done in this round: Ghidra's headless analysis of a 38 MB binary does not finish inside the time budget here, and a static reference search for the string in `iTunes.exe` finds **no** `lea` and no pointer-table entry reaching it — the bytes immediately before the string are a high-entropy run, so that name is obfuscated in the application even though it is plain in the DLLs. The search therefore has to be done on the module where the name is not obfuscated, or inside the decompiler once a smaller module is the target. The interpretation offered for the `0xd6560` check -- `obj[+0x08]` and `obj[+0x10]` being an MSVC vector's `begin` and `end`, so the test is "are the provisioning keys non-empty" -- is consistent with the measurement and with the `-45002` position in the sequence, but it is an interpretation, not something decoded here: nothing in this project has shown what fills that vector. || 2026-09-28 | **The body consults exactly two globals, measured by sealing `.data` and unprotecting on each fault (`PERUN_SEAL_DATA`) (2026-09-28).** The walker could not say what the flattened body reads, only which instruction it was on, so a different instrument was built: mark the image's `.data` pages `PROT_NONE` before the call, let the first read of a global fault, report the address, unprotect that one page, and continue. Each fault names a global in the order the body consults it, with no decoding and no `ptrace`. Over the whole call on the `-45002` path there are exactly two reads: RVA `0x19dda0`, the state pointer, and RVA `0x19e9c8`, which holds a repeating arithmetic sequence and is the second-level indirection table, matching the double-dereference this file already recorded with its `0x4f7e9322` key. **That is the complete set of global inputs to the rejection.** Nothing else in `.data` is consulted, so the `-45002` decision is a function of those two values alone, and the second is an obfuscation artefact rather than state — the first is the object the call allocates and zeroes. This also confirms that the global sweep earlier in this file, which found `0x19db98` and `0x19d088`, was a real sweep: those two slots live in the same region the body actually reads. Building the instrument took two corrections, both recorded in the tooling: the handler must not rewrite `RIP` to the faulting address, since the instruction has not executed and returning re-runs it and faults again, and the ring window must end at the last store rather than start at the oldest. || 2026-09-28 | **`0xcfe0b46a`, not `0x3e58e7f9`, is the operation that returns success, and the priority was backwards (2026-09-28).** The eight-call Android dump this project captured is ordered, and the `=== SUCCESS ===` banner follows call 6, whose opcode is `0xcfe0b46a` with a 48-byte payload; calls 7 and 8 are `0x3e58e7f9` and run *after* the success, so they cannot be the operation being driven. Nearly all of this campaign's effort went into `0x3e58e7f9`. The frame is also read differently than assumed: `frame[+0x00]` is a **pointer to the payload**, `frame[+0x08]` is its length `0x30`, and the 48 bytes themselves live at the address that pointer holds, which the dumper never printed -- it dumped the envelope and called that the arguments. The call-6 envelope decodes as `+0x00` payload pointer, `+0x08` 48, `+0x0c` 4, `+0x18` 0x226564, `+0x20` 1, and three library-internal pointers. Replaying that whole shape on the Windows lane changes nothing: `0xcfe0b46a` and `0x3e58e7f9` both return `-45002` with the flags gate passed, the `0x19db98` gate passed, and the full envelope populated. So the correct opcode was the wrong lead, and `frame[+0x00]` is a payload pointer rather than an output buffer -- which also retires the output-buffer reading of the brief's layout. Both statements are recorded because the previous revision leaned on the opposite of each. |
| 2026-09-28 | **The Windows gate re-measured, and the shared-convention claim refuted (2026-09-28).** The Android `vdfut768ig` convention does **not** transfer to `CoreADI64.dll`, and the difference is not a register-order detail. Direct measurement on the shipped binary: the DLL's own init export `cvu8io98wun` returns 0, `vdfut768ig` in the same process then returns `0xffff5016` = **-45034**, and the check that produces it is `cmp qword ptr [rcx - 0x4f7e9322], 0` — a pure memory test evaluated before any file I/O, so no input reaches it. The object it tests is the 0x28-byte `HeapAlloc` behind the global at RVA `0x19dda0`, and that object is reallocated on every call, which is why writing it between calls changes nothing: seeding its first qword at allocation is overwritten by the guest before the gate runs. Placing the real `adi.pb` from the Android lane under `<CommonAppData>\Apple Computer\iTunes\adi` produces zero `CreateFile`/`ReadFile` calls, so the gate is not a file-presence test. **The decisive point: `rcx` is a pointer in the Windows build, not an opcode.** Passing `0x3e58e7f9` in `rcx` *crashes* by dereferencing it, while the opcodes above `2^31` are masked and all return -45034 unchanged — the opposite of a command dispatch. A `poke-ptr` verb was added to `perun seq` for this work: `call --poke-ptr` applies every write before the call loop, which cannot reach state the guest allocates during the call, and the gate object is exactly that. |
| 2026-09-28 | **§4.1 guest-heap arena: 64 MiB, not 1 GiB.** The previous row of this changelog reported the arena as 1 GiB ending at `0x7FF7_F000_0000`. That was wrong and had never been true: `HEAP_SIZE` in `crates/perun-shims/src/mach.rs` is `0x400_0000` and has read that way since the first implementation, so the arena is `[0x7FF7_B000_0000, 0x7FF7_B400_0000)`. The 1 GiB figure is the PE lane's `region_name` labelling range in `stub.rs`, a trap-report string rather than a mapping, and it was carried into the Mach-O section. Both the address table and invariant 2 are restored to the code. | **Uniformity of the gate behind it, measured the same way.** With the frame laid down, every input value tried — the real 347-byte spim prefix, all-ones, a byte ramp, the Android envelope words `5`/`0x10`/`4`, and a plain `0x02000000` — returns `0xffff5026` = `-45018` with no divergence. (An earlier pass of that sweep reported three patterns as differing; that was a defect in the harness, which matched the substring `core` inside `CoreADI64.dll` and announced a trap that never happened. The uniformity is the real result.) The two gates are therefore distinct: `-45034` is a caller-argument check that any well-formed frame satisfies, and `-45018` is a header validator that nothing tried satisfies. The wall is unchanged; what changed is that it is now reached for the first time and shown to be the only thing standing between here and the dispatcher. **The gdb route is closed by the sandbox, not by the project.** Installing GNU gdb 16.3 into a private prefix and running it against the shipped binary works up to the point of attaching: `ptrace` is denied, so gdb reports "Could not trace the inferior process", and the container also refuses hardware breakpoints ("No hardware breakpoint support in the target"). A software breakpoint is no better, because it needs the same ptrace. Any future plan to walk the flattened dispatcher instruction by instruction must either bring its own tracer (a `ptrace`-based in-process recorder in Rust, which needs no gdb) or accept the int3-probe coverage already used here, which is enough to prove which sites execute but not to read the state behind them. The installed prefix was removed again so the tree does not carry a tool that is present and unusable. **Ghidra on the same two sites, which is the strongest negative result here.** Ghidra 12.1.4 was brought up (it is unpacked on this host; it needs a JRE, and one installs into a private prefix from the Debian archive with no root). It decompiles the *entry* of `vdfut768ig` cleanly and independently confirms the dynamic findings: `param_1` is consumed arithmetically, `param_2` is dereferenced at `+0xc`, and a null `param_2` returns `0xffff5036`. It cannot read the gate itself. Both gate regions decompile to a bare `(*(code *)(param_1 + in_RAX))(...)` with the diagnostic **"Could not recover jumptable ... Too many branches"**, because the flattening indirects through a computed table that the decompiler will not reconstruct. That is the same wall the earlier P-code work hit, now confirmed on a different tool: a static decompiler cannot follow this control flow, and `ptrace` is refused by the sandbox, so neither static decompilation nor dynamic single-stepping is available for the body. The `int3` probe remains the only instrument that reaches these sites, and it proves execution without reading the state behind it. The tools are all in place and the block is real. **The `-45018` site only publishes the decision; it does not make it.** With `PERUN_TRAP_REGS=1` the signal handler now reports the full register file and the top of stack at an int3, which is the one instrument that reaches these sites. At the live `-45018` site (RVA `0xb5b4a`) the state is `rcx=0x7c85b0b1`, `rdx=0x6bd`, `r8=4`, `r9=0x4069d332`. `rcx` is the address `0x5b0b1`, and the bytes there are the function epilogue (`mov %edi,%eax` followed by six `movaps` restores of the callee-saved xmm registers); the block above it at `0x5b0a9` loads `edi` with `0xffff5036` and dispatches. So the guest is already on its way out when the trap fires, and `r9=0x4069d332` is the CFF state token this project's earlier work named. The consequence for the search is concrete: the branch that chooses `-45018` is upstream of `0xb5b4a`, and every probe aimed at that address was aimed at the messenger. **Uniformity explained.** The frame sweep could not move the result because the decision is taken before the frame is consulted in any way this project can influence from outside. **The flattened body is walkable, and an earlier claim that it was not was wrong.** A previous revision of this row said the x86 trap flag could not be used, and put the blame on the kernel: that Linux clears TF from the context restored into a signal handler. That is not what was happening, and the claim was a rationalisation of a bug in the code that was testing it. The priming handler was written as `eflags & !TF`, which removes the bit, when its only job was to install it; the trace stayed at zero and the zero was explained as kernel behaviour. **With the bit set it works.** `PERUN_STEPS=N` single-steps the call from inside the process: TF is installed once, the handler logs RIP, flags, rax and rdi and leaves TF set, and the walk is self-sustaining. Measured: the walk begins exactly at the export entry `0x5afc0`, visits 1 292 distinct basic blocks within 60 000 instructions, and reaches the live `-45034` gate at `0x66c2d` after 109 066 instructions in 1.3 s. So the whole of this analysis rested on an assumption about the kernel that was never true, and the assumption was made by the same process that had the bug in front of it. `PERUN_STEP_UNTIL=<rva>` stops the walk at an address of interest, which is what makes a body this size affordable at roughly ten thousand instructions a second. **This changes what is possible here, not only what is known:** the branch that selects the return code is reachable, and the next step is a walk to it. **How far the walk actually gets, measured.** It starts exactly at the export entry `0x5afc0` and reaches the live `-45034` gate at `0x66c2d` after 109 066 instructions in 1.3 s, so the flattened prologue is fully traversable. The `-45018` site at `0xb5b4a` is not reached within 3.9 million instructions in 400 s, and the bottleneck is the trap itself: single-stepping costs roughly ten thousand instructions a second, and a call that returns `-45018` visits far more of the body than the gate does. That is a throughput limit, not a reachability one -- an unfiltered run completes and returns `0xffff5026`, so the site is executed by the real call, the walk just does not arrive inside the budget. The next thing that would help is a cheaper instrument than a trap per instruction: an int3 planted on the *edges* of the flattened blocks would sample the path rather than trace it, and the block starts are recoverable statically even though the jump table is not. **The CFF jump table is readable, and inverting it finds the predecessors.** The flattened dispatch is `lea table; movslq (table,index,4); lea this_block; add; jmp *reg`, so a target is `block_base + table[index]` and the table at RVA `0x15fc90` is plain signed 32-bit data. Inverting it over every `lea` base in the function yields exactly **three** dispatch sites that can reach the `-45018` site at `0xb5b4a`: `0xb2e6f`, `0xb472d`, `0xb55a0`. Planting an int3 at each shows **none of them executes**. So the `-45018` site is not reached through that table from those bases, which means the edge into it is built some other way -- a second table, or a register moved across blocks, as the chain at the site itself does (`lea 0xaa17d(%rip),%r11` then `mov %r11,%rcx` in one place, and the register arriving pre-loaded in another). The cost of a static inversion is under a second against a walk that needs minutes, and it is the method to extend: the same inversion over every table in the image maps the flattened graph completely. **The decision is reached, and the path to it is now known.** The throughput problem was the handler, not the guest: it did a `write(2)` and a `format!` per instruction, and it kept TF set while the guest was inside a host shim, so one `HeapAlloc` cost tens of thousands of traps. With the handler reduced to two ring stores and the stop taken on a *register* rather than an address, the walk is cheap: **109 458 guest instructions in 1.2 s**, against 3.9 million in 400 s before. `edi == 0xffff5026` is the trigger, so the walk stops wherever the flattened body arrives at the code it is about to publish, independent of where this build stores it. **Stopping on the register is what made the address unnecessary**; the earlier difficulty was largely an artifact of trying to hit a fixed address by walking toward it. The last 256 instructions are the answer: the final edge is `0x7c866d8f -> 0x7c8b5b2b`, and immediately before it `0x7c866d5e: cmp $0x4069d333,%edx`. So `edx` is a selector compared for equality against a family of `0x4069d3xx` tokens -- a command chain, and a different one from the brief's opcodes. Two ways of resuming the walk into host code were tried and are both wrong: clearing TF for a shim means the shim never traps again, and planting an int3 on the shim's return address corrupts the guest, because that byte can be the second byte of an instruction and a return address can be re-entered. Leaving TF on and simply not recording the instructions that are not ours is what works.   **The size gate is on the caller's frame after all — the previous two rows on this are both wrong, and the measurement that settles it is a capacity threshold.** The size check at `0x66bfc` compares one frame field against another plus four. With the cursor field left at zero, sweeping the capacity gives a clean threshold: **capacity 1 and 2 return `-45034`; capacity 4 and above return `-45018`.** Four is exactly `cursor + 4`, so the fields being compared are the caller's own. The buffer pointer at `+0x00` must be readable or the call faults writing through it, and the *contents* of that buffer are irrelevant: zeroed, a byte ramp, and all-ones are indistinguishable. The cursor field at `+0x0c` does not affect the outcome at all. **So, superseding the two rows before it.** The `rbx` register at the stop, `0x74dd4cf41000`, is not the `ctx` that was passed, and that was taken to mean the check reads the library's own object. It does not: the library copies the caller's frame to a heap buffer and reads the copy, which is why the register differs while the semantics are the caller's. An earlier row in this series attributed the uniformity to the frame being consulted in a way this project could not reach, and then corrected itself in the other direction; both were inferences, and the threshold is the measurement that replaces them. What survives is the part that was always right: past the size gate the walk is byte-identical for every frame, the selector `edx = 0x6bb` is computed internally, and **no capacity, cursor, pointer or buffer content supplied by the caller changes the `-45018` result.** The brief's model, an opcode in a register with a frame in the next, still does not describe this entry point. **Correction to the claim of a byte-identical walk, and the full-order trace.** Two rows in this series assert that different frames produce identical walks. They do not. The ring was enlarged to hold the whole traversal -- 109 210 guest instructions in 1.4 s, printed in order -- and the step count *depends on the capacity field*: capacity 4 gives 109 458 steps, 0x10 gives 106 936, 0x100 gives 109 210. The earlier comparison used two values and treated the difference as noise. It was not noise, and the claim was wrong. What is uniform is the *outcome*: **fourteen capacities from 4 to 1 MiB, every combination of cursor, pointer and buffer content tried, and the init export called first or not, all return `-45018`.** The frame changes the path the library walks and does not change what it concludes. The full-order trace also locates where the selector is born: `edx` holds `0xa8d` and is reduced to `0x0a8a` by the `sub`/`add` pair at `0x66c11`/`0x66c13`, from which the `imul` at `0x66cf7` produces `0x4069d332` for the equality chain to consume. So the chain is not entered by the caller and is not adjustable by one; the caller's frame selects among paths *inside* the flattened body, and every path available to it ends in the same answer. **This is the honest state: the input space reachable from the outside has been swept and it is a single point.** **The whole traversal, and what it rules out.** Letting the walk run to the budget rather than stopping at the error gives the complete picture: **80 055 guest instructions**, then the function returns, and the output buffer is never written to. The `-45018` decision is taken at instruction about 59 000, and the remaining 21 000 instructions are 1 536 distinct blocks, **all of them in `.text`** -- rollback and cleanup, with no access to `.data` and no write to the caller's buffer. So the library does not decline to produce a token because it ran out of work: it decides early, then unwinds. The only state it consults on the way is its own, and the only state the caller supplies is the frame, which has been swept. **That closes the search over inputs.** The remaining requirement is not a better frame, a different argument, or a fuller call sequence -- all three are swept and all three converge on `-45018`. It is prior state: something the library must already hold before this entry point is entered, laid down by a code path this walk never reaches because the gate turns it away first. Finding it means finding what would have run *before* step 59 000 on a provisioned host, and this entry point will not show it. The Android lane reaches the same state through real Bionic libc underneath it; reproducing that here is the remaining work, and it is a different problem from the one this walk was solving.   **The header is a 4-byte field, and the published `AdiOtpPacket` layout is refuted by measurement.** An earlier row in this series called the switch a single byte at offset 3. That was a per-bit sweep of one little-endian word and it was not the whole field: the surrounding bytes matter too. Sweeping the packet a byte at a time finds **exactly one** offset in 48 that changes anything, and sweeping that byte over all 256 values gives **1 or 2 and nothing else**. Bytes 0..2 must be zero: with byte 0 set to 1, 0x12 or 0xff and byte 3 at 1, the call is back to `-45018`. So the packet begins with a **4-byte big-endian value equal to 1 or 2**, and the remainder of the buffer is irrelevant. **This corrects the brief.** Its `AdiOtpPacket` has `version: u64` at `+0x00` with the value 1. Read as a little-endian u64 that puts a 1 at byte 0 and a zero at byte 3, which is the configuration that returns `-45018`; only the big-endian reading of a 32-bit field puts the 1 at byte 3, and then the field is not a u64 and not a version. The rest of the published layout was tested against the measured header and does not advance anything: `+0x08` over six values including `-1`, and `+0x10` over three including real buffer addresses, all give `-45025`. The published layout may be right for the Android build, which is a different library; it is not what this one parses. **What is now known about the input is a 4-byte field, its two accepted values, and that no other byte of a 48-byte packet changes the outcome.** `-45025` is still not a token: the function dispatch is entered and the selector it dispatches on has not been found, and the walk cannot yet be aimed at that path.
| 2026-09-28 | **The published Anisette sources, reviewed, and what they do and do not settle (2026-09-28).** `Blackwood-4NT` and the 4PDA thread were read in full against the measurements in the rows above. **What they support.** The common `ADI` header — arguments pointer, input size, output size, flags — is the shape this project found independently: the size check at RVA `0x66bfc` is exactly `input_size >= output_size + 4` on the caller's block. The six exports, the `cvu8io98wun` (version and protocol) / `vdfut768ig` (worker) split, and the environment table (`IdMS` `-2` production, `IdMS1` `-3` UAT, `IdMS2` `-4` QA, `IdMS3` `-5` QA2) all match what is here. The source places a per-operation magic in the first argument, *ECX*, and describes the worker as `__fastcall` on x86 with `ECX:EDX` as inputs and the regular x64 ABI otherwise; that is consistent with the measured behaviour, where the first argument is consumed arithmetically and any small value in it faults. **What they do not settle.** `Blackwood-4NT` says `CoreADI` is heavily obfuscated with FairPlay DRM and that, because the protected material is commercially sensitive, *"no additional details on how FairPlay can be bypassed will be explained here"*. So the per-operation magics are named only for two non-provisioning calls (`0x632b8d6e` for `ADIGetIDMSRouting`, `0x85fe63b0` for `ADISetIDMSRouting`); the provisioning magics are not given, and neither source documents the 4-byte field measured in the previous row. That field is a property of the *arguments block*, is one of two values, and is not either named magic — so "the magic in ECX" and the measured argument-block field are two different things. Passing the documented magics as the first argument faults, which is what the entry does with every small value, and `0x632b8d6e` is above `2^31` so the entry masks it before use. **The packet layout supplied for this phase is refuted by measurement on this build.** It specifies `version: u64 = 1` at `+0x00`, which the library rejects: the first dword must have bytes 0..2 zero and byte 3 equal to 1 or 2, and `1` as a little-endian `u64` cannot satisfy that. The same layout's `dsid` and buffer pointers are irrelevant here — sweeping `+0x08` and `+0x10` over 9 and 3 values changes nothing once the 4-byte field is right. The sources are worth having in the tree for the structure they do confirm; they are not a specification of this entry point, and the field that gates it is in neither.
| 2026-09-28 | **The command selector is the first argument, matched exactly, so five of the reported magics are recognised (2026-09-28).** The brief for this phase and `Blackwood-4NT` both place a per-operation magic in the first argument (`ECX` on x86, `RCX` on x64) and describe the worker as `__fastcall` with `ECX:EDX` as inputs. A row in this file had read that as wrong, on the grounds that the first argument is consumed arithmetically and a small value in it faults. **The observation was right and the reading was wrong.** Those two facts are consistent with a magic: the entry computes `lea eax,[rcx+rcx]`, masks, and *indexes*, so a value below `2^31` is not a valid command and faults, while a value above it is preserved and compared. Testing settles it. With the version-1 header in the arguments block -- four bytes `00 00 00 01` -- the return code depends **entirely** on the first argument, and it is an exact-value match, not a mask: `0x632b8d6c`, `0x632b8d6d`, `0x632b8d6f` and `0x632b8d70` all return `0xffff5025`, while `0x632b8d6e` alone returns `0xffff5024`. Of the reported values, `0x632b8d6e` (`ADIGetIDMSRouting`), `0x85fe63b0` (`ADISetIDMSRouting`), `0x3e58e7f9`, `0xcfe0b46a` and `0xb0eda7af` give `-45020`; `0xc774d292`, `0xb23c691e` and the `0x4069d3xx` tokens give `-45019`; 24 uniformly random 32-bit values all give `-45019`. So the dispatcher recognises a small closed set of commands and answers `-45020` for them, which is a *further* stage than `-45019` (`unknownAdiFunction`): the command is accepted and the call then fails on its arguments. Both codes are new to this project -- the error table had `-45019` and `-45018` and nothing below. **The four-byte field and the first argument are two different things**, which is why sweeping the arguments block alone never moved the result past `-45025`: the version field is necessary to reach the dispatcher, and the command lives in the register. On a confound that cost a run: an earlier part of this work left a real `adi.pb` under the virtual `CommonAppData` tree, and its presence suppressed the `-45019` / `-45020` split entirely, so every sweep after it read `-45018`. The directory was removed and the split reproduced. Any future sweep of this entry point must start from a clean virtual appdata.
| 2026-09-28 | **The `-45020` body check does not read the argument block, and its publishing site is located (2026-09-28).** `-45020` (`invalidInputDataParamBody`) is in the canonical `ADIError` enum, so the code the dispatcher now reaches is a real one and not an artefact. Hypothesis tested and refuted: that the body validator wants an *Environment* field, the signed value `-2` (production), `-3` (UAT), `-4` or `-5` (QA) that `Blackwood-4NT` documents, placed immediately after the version header. Both byte orders were tried at `+0x04`, and every signed value was then swept at every qword from `+0x08` to `+0x38`: all 60 byte positions set to `0xff` one at a time, and `0, +1, +2, -2, -3, -4, -5` at each of seven qwords. **Every one of them returns `-45020` unchanged.** So the check does not read the argument block as a caller lays it out, and the documented Environment field is not where this build looks for it. The `-45020` publisher is nonetheless pinned: of the fourteen `mov $0xffff5024,%edi` sites in the function, an `int3` probe over the `call` harness — which does honour `--patch`, unlike `seq` — shows exactly one executes, RVA `0x8f69d`, and the bytes there are `bf 24 50 ff ff ff`, the same instruction. So the check is a branch immediately upstream of `0x8f69d`, in the same `cmp $imm32,%edi` chain the CFF uses, and the predicate it evaluates is not over the argument block. That is the next thing to read, and the walk is the tool for it: the harness now used cannot pass a magic in the first register, which is the one thing this path needs, so the harness has to grow before the walk can follow it.
| 2026-09-28 | **On the `-45020` path the library writes into the caller's block, and that write is the first observable output (2026-09-28).** The harness gap that blocked the walk is closed: `perun call` takes the command as a literal first argument and a literal or `scratch` / `ctx` second, and the `call` path — not `seq`, which silently ignores `--patch` — carries both `--poke` and `--patch`. With `rcx = 0x632b8d6e`, `rdx` = the frame, `ctx[0]` = a buffer whose first dword is `00 00 00 01`, the call **returns `0xffff5024`** and then faults in host code afterwards, on the magic value as an address. Three things follow. **The command is read from `rcx` and the argument block from `rdx`, which is the published shape**, and the earlier reading that a magic in the first register was refuted was wrong. **The fault is after the return**, not during the call: the return value is printed first, the library then walks its epilogue and touches a pointer it left behind, and `addr` equals the magic that was passed in. That is a defect in the runtime's call path on this branch, and it is why the walk could not follow the path. **And the library writes into the caller's argument block**: `scratch[0]` reads `0x01000000` afterwards, where the version header `00 00 00 01` was before, so the first dword was replaced. A recognised command therefore mutates the caller's buffer before the body check completes, which is why the body sweeps could not distinguish a well-formed argument from a malformed one: the body is validated against a block the library has already rewritten. That also means `-45020` is reported on a partially consumed block, and the correct shape of the request is whatever the library leaves in the block on the success path, not what a caller writes into it beforehand. Establishing that needs the post-return fault fixed, since it truncates the run.
| 2026-09-28 | **A harness defect fixed: `perun call` read through a literal argument, and two of this file's claims were wrong about it (2026-09-28).** Passing a command selector such as `0x632b8d6e` as the first argument made `perun call` fault *after* the guest had already returned, with `addr` equal to the selector. The post-call dump probed the argument for readability and then read it anyway: the probe is a `write(2)` to `/dev/null`, which returns `EFAULT` for a bad range rather than faulting, so it was never a guarantee, and the `from_raw_parts` that followed was unguarded. The dump is now restricted to the ranges `call` actually handed out — the scratch page, the context region, and the image — and anything else is reported as a literal. With that, the `-45020` call completes: `rc 0`, no fault. **Two claims in the previous row are withdrawn.** The library does *not* write into the caller's argument block: the header bytes `00 00 00 01` are what a little-endian `qword` read of that address displays as `0x01000000`, and the harness printed it in that form, so the apparent rewrite was a misreading of a correct value. And the fault was never inside the guest — the return value is printed before the fault line, and both are host-side. **The walk now runs the `-45020` path**, which it could not before: with the crash fixed it traces 83 927 guest instructions before the library leaves the image, at RVA `0xd731c`, through `jmp *%rdx` after `cmp $0x102` / `cmp $0x103` — Win32 error codes, and a dispatch through the import table. The walker does not follow the call, so the trace ends there. That is the next thing to read: the `-45020` decision is somewhere in those 83 927 steps, and the ring holds all of them, so it can be located the way the `-45034` publisher was.
| 2026-09-28 | **The `-45020` path's last guest block, and what the walk now records (2026-09-28).** The walk records `rip` and the low half of `edx`; `rdx` is added to the ring because the flattened dispatcher ends every import call with `movslq (%r10,%rcx,4),%rdx ; add %r12,%rdx ; jmp *%rdx`, so `rdx` at the step before the jump *is* the import address, and recording it names the API without needing the import table read. The `0xd731c` block that the previous row ended on decodes as: a carried value in `rdx` is range-checked against `0x102` and `0x103` (`cmp $0x102,%rdx ; seta %sil` and `cmp $0x103,%rdx ; setb %dil`), the two boolean results are folded into the next selector, the carried value is spilled to `0x15c(%rsp)`, and the block tail-jumps through `(%r10 + rcx*4) + r12`. **So `0x102` and `0x103` are not Win32 error codes and not return values** — they are bounds on a value the CFF carries between blocks, and nothing about them is a timeout or an enumeration error. That was worth separating: reading them as `WAIT_TIMEOUT` and `ERROR_NO_MORE_ITEMS` fits the constants and explains nothing, because the guest has not called anything at that point — the jump is what *makes* the call, from the block after the comparisons. With `rdx` in the ring the tail of the path is visible: the last guest blocks sit at RVA `0xe4c1b`..`0xe4c60` with `edx` stepping `0x14e39c01 -> 0x1a1 -> 0x0 -> 0xdace`, and the `rdx` values along it are the CFF's own state tokens (`0x32f88e9214e39c01`, `0x01fed4c698c3ba3a`), not host addresses. The guest is not sitting on a shim slot at the moment it leaves, so the import it is about to call is not yet determined by the ring — `r10` and `r12`, the table base, are set at entry and never change, and neither is recorded. That is the next field the walk needs.
| 2026-09-28 | **The `-45020` publisher is not any `mov` site, and one of my own negative results was an unvalidated tool failure (2026-09-28).** Fourteen `mov $0xffff5024,%edi` sites exist in the body and every one of them was probed with an int3 on the recognised-command path. None traps. The control site does trap at the same time, so the negative is real and not a mechanism failure: **the return code is computed, not loaded.** The same shape as the `-45034` case, where the live producer was a `sub`/`add` pair rather than any of the thirty-seven `mov $0xffff5016` sites. **A previous row's claim that a single `-45020` site was live is withdrawn.** It was measured with `--patch=6602d` — a bare hex string — which `parse_num` rejects; the run exited 2 before doing anything and the sweep read that as "no publisher". With the `0x` prefix the control traps as expected. Every such probe in this project needs a control before its negative is believed, and the lesson is the one the file already states: a negative from an instrument is evidence about the instrument until the instrument is shown to work on a case that must fire. Two harness facts also fell out. `perun call` needs `0x` on `--patch`; and the walker's ring report is emitted only from the handler's stop path, so a run where the guest returns before the budget prints nothing at all, which reads as "the ring is empty" when the ring is in fact full. The call on this path completes at roughly 110 000 steps, between a 105 000-step budget that fills the ring and a 120 000-step budget that reports nothing.
| 2026-09-28 | **The published OtpPayload layout is inert past the first word, on both recognised commands (2026-09-28).** A brief supplied an `OtpPayload` for the OTP command `0x3e58e7f9`: `version_be` as a `u64` whose byte 3 is 1, `dsid` as -1, then `ptr_mdm`, `size_mdm_ptr`, `ptr_md` and `size_md_ptr` as real pointers, with the envelope carrying an input size of 48 and an output size of 16. Built exactly and run: `-45020` (invalidInputDataParamBody), and the payload is byte-for-byte unchanged after the call, so nothing past the header is even written. A `dsid` sweep over -1, -2, 0, 1, 2 and 3 is uniform. Sweeping each qword of the 48-byte payload to `0xff` one at a time moves the result only for `+0x00` -- overwriting the version header gives `-45018` -- and leaves `+0x08` through `+0x28` completely inert. The same is true of the routing command: with `0x632b8d6e`, a sweep of `+0x0c` over 0 through 4096 and of every byte position 0..47 is uniform. **What these two codes have in common is that the body is validated from the first four bytes and then, whatever follows, is rejected on something the caller does not supply.** The environment id, the dsid, the output capacity and the output pointers are all inert in this build, so the shape the published layouts describe is not what this binary reads. Recorded also: a routing command cannot succeed on an unprovisioned machine by construction, so `0x632b8d6e` is the wrong probe for the happy path, and the OTP command is the right one -- both nevertheless stop at the same body check, which is now the single remaining obstacle and is known to be neither a size check nor a field of the supplied payload.
| 2026-09-28 | **The arguments do not start at +0x20 either, and the -45020 path never publishes the code in edi (2026-09-28).** A second published layout, from a different dissection of the OTP entry point, puts a 4-byte `global_header` at `+0x00` followed by 28 bytes of padding and the arguments at `+0x20` -- `dsid`, `ptr_MDM`, `size_MDM`, `ptr_MD`, `size_MD` -- on the reasoning that the caller's own test had put them at `+0x08` and `+0x10` and the library ignored everything between 4 and 32 as padding. Built and run: `-45020`, unchanged. The padding length is therefore not the discriminator, and the observation that drove it -- arguments at `+0x08` and `+0x10` being ignored -- is a property of the build, not of the format. **The OTP path does not publish its return code in `edi` at any sampled instruction.** The walker's stop trigger fires within 1.2 s of tracing on the `-45018` path, where `mov $0xffff5026,%edi` is what the trap catches. On the `-45020` path, with the OTP command and the same trigger, the walk runs the full traversal and the call returns without ever matching, even though the return value is `0xffff5024`. The two codes are therefore not published the same way: `-45018` is a constant loaded into `edi` on a path the walk visits, and `-45020` reaches `rax` by a route the register trigger does not sample. Locating it means following the value rather than the code, and the walker as built samples registers, not memory -- so the next instrument records writes to the guest-visible output range, which is where a computed code must pass through before it is returned.
| 2026-09-28 | **The register trigger is an unreliable instrument, and a control run is needed before any negative from it (2026-09-28).** The walker's stop condition tests the argument and result registers for the code being published, and it did fire on the `-45018` path in earlier runs. It no longer does. The mechanism is visible in the code: the value is published by an instruction, and TF traps *before* that instruction executes, so the register sampled at the trap still holds the previous instruction's result. Whether the trap observes the new value therefore depends on how many instructions follow the store before the walk leaves the image -- which is a property of the path, not of the instrument. On a path that publishes and returns immediately, the trap never sees it. This invalidates one claim in the preceding row. The statement that the OTP path never holds `0xffff5024` in `edi` was taken from sweeps with this trigger and is not evidence; the trigger could not have fired on that path for the reason above. `rax` is now sampled as well, and the same problem applies. **What survives is the part that did not depend on the trigger**: the fourteen `mov $0xffff5024,%edi` sites, each probed with an int3 against a control site that traps at the same time, none of them executes. That negative is sound because the control ran. **The rule this keeps restating has to be applied to the instrument, not only to the disassembly: a negative result needs a positive control in the same run, and a trigger that has not been seen to fire on the case under test proves nothing about that case.** The next instrument watches the guest-visible output range rather than a register, because a value on its way to `rax` must pass through memory.
| 2026-09-28 | **The packet header is exactly four bytes, confirmed in both directions (2026-09-28).** Sweeping the payload from an all-zero block with the version field set, one byte at a time, gives a clean split: a non-zero value at `+0x00`, `+0x01` or `+0x02` gives `-45018`, while a non-zero value anywhere from `+0x04` to `+0x2f` gives `-45020`. The header is therefore a four-byte field that must be `00 00 00 01` -- a version or a command count in network byte order -- and **nothing after it is examined**. The same split holds for the routing command. Two earlier claims in this file are narrower than this and are superseded by it. One said the switch is a single byte at offset 3; that was measured from a zeroed buffer and happened to be right, and it is right for a different reason than it looks: the three bytes before it must be zero, so the discriminator is the 32-bit field, not a byte. The other said every payload byte was inert, which is also wrong in the other direction -- bytes 0..2 are very much not inert, they must be zero, and a set byte there changes the result. The corrected statement is that the check reads four bytes and then stops, which is what makes every published layout that places arguments at `+0x08` or `+0x20` produce the same answer: there is nothing there for it to read.
| 2026-09-28 | **The init export does not populate the state object; the OTP call allocates it, and that is the -45020 subject (2026-09-28).** The body check reads four bytes of the packet and then rejects, and the two exports populate different things. Read at the gate global `0x19dda0` after each: after `cvu8io98wun` it is `0x0` -- the init export returns 0 and leaves no state object at all -- while after a single OTP call it holds a host pointer to a 0x28-byte block whose first qword is zero. So the object the body check consults is created by the operation itself, and the init export is not what fills it. That is consistent with the two exports' published roles: the init export yields version and protocol data, the operation export does the work, and neither is a substitute for the other in the same process. It also relocates the remaining question. The check is not over the caller's packet (four bytes, fully characterised) and not over a global the init export should have set (it is null after the init). It is over a field of the 0x28-byte object the call allocates, and the first qword of that object is the field the earlier walk named as the gate. **The next step is to fill that object**, which the runtime can do at the point of allocation the way the earlier seeding attempt did, and the earlier attempt failed for a reason now understood: it seeded the first qword, which is the flag, but the guest re-zeroes it immediately after allocation and before the check. Seeding a *different* field, or seeding after the zeroing, is the untried case.
| 2026-09-28 | **Filling the state object does not clear -45020, and the object is smaller than its allocation (2026-09-28).** The next step proposed in the previous row was to seed a field other than the first in the 0x28-byte object the operation allocates. `PERUN_GATE_SEED=<field>:<value>` now writes one qword of that block at allocation. Seeding each of its first four qwords with 1, and field 1 with 2, 0x11, 0x7fffffff, -1 and the image base, every run returns `-45020` -- no value, and no field, changes the outcome. The guest's own zeroing of the flag was therefore not what stood in the way; the block is simply not what the check reads. Incidental and worth recording because it sizes the object: seeding the fifth qword aborts inside glibc with a sysmalloc assertion. The allocation is 0x28 bytes but the object is **four** qwords, 32 bytes, so the fifth qword lands past it. The earlier `--peek-ptr` dump showed 0x28-byte allocations and the walker's register dumps showed a 0x28-sized request; the block itself is 32 bytes and the difference is tail padding. Consequence for the goal: `-45020` is not a state flag in this object and not a field of the caller's packet -- the packet contributes four bytes and the object contributes nothing that a caller can set. What remains is a check over something neither the frame nor this object holds, which is the same place the -45018 wall turned out to be before the version header was found.
| 2026-09-28 | **The session sequence was never replayed: the opcodes split cleanly, and the body check is what refuses (2026-09-28).** Every probe so far issued a single opcode in a cold process -- the equivalent of stepping straight to step 7 of the eight the Android run performs. Replaying all eight in one process through `perun seq` is possible and was done, and it changes the picture in one respect and not in another. With the version header laid down, five of the ten opcodes reach the body check and five do not: `0xb0eda7af`, `0xcfe0b46a`, `0x3e58e7f9`, `0x632b8d6e` and `0x85fe63b0` return `-45020`, while `0xb23c691e`, `0xc774d292`, `0x4069d332`, `0x4069d333` and `0` return `-45019`. The two session-init opcodes the Android dump shows first, `0xb0eda7af` and `0xb23c691e`, are **not a matching pair here**: the first is recognised, the second is not, and `0xc774d292` -- the opcode the Android dump attributes to SetMachineID -- is not recognised either. The opcode table of `CoreADI64.dll` and of the Android `libstoreservicescore.so` are therefore not the same set, and the Android call order does not transfer as a sequence. What the replay does confirm is that the body check is a per-call gate on a session that is still empty: the order does not change any outcome, and seeding the state object does not either. The three recognised opcodes that matter -- the OTP request `0x3e58e7f9`, provisioning `0xcfe0b46a` and `0xb0eda7af` -- all reach it and all are refused.
| 2026-09-28 | **What the call writes into the image, which is where the -45020 subject is (2026-09-28).** `PERUN_DIFF=1` snapshots the image before a call and reports every qword it changes. One `0xb0eda7af` call changes 47 qwords, in three groups: `0x19d020..0x19d058` (eight qwords replaced with what look like encoded values, and `0x19d050` loses the CFF token `0x4069d332`), a lone `0x19d088` that goes from `0x13284975` to `0x13284976`, and a block at `0x19dba0..0x19ddb0` that goes from all-zero to a run of distinct 32-bit-looking values, immediately followed by the state pointer `0x19dda0` being set from zero to a host heap address. The `0x19dba0` group is the finding: a 48-byte structure of per-call data the library builds for itself, written *after* the packet is rejected. It is not an input the caller supplies and it is not the 0x28-byte object the earlier seeding attempt filled -- different address, different size, written by the call rather than allocated by it. That is consistent with everything measured so far: the body check refuses because the state it consults is not yet populated, and the population happens later in the same call, in a structure the caller has no handle on. Also recorded because it invalidates a step: the counter at `0x19ddb8` goes from `0x0000000100000000` to `...003f` in a single call, so it is not a call count and the earlier plan to replay a longer sequence is not expected to change on its own. The five recognised opcodes remain refused, and this is the first account of what the library writes when it refuses.
| 2026-09-28 | **The diff structure is not per-call state, and the packet is read past the header only as input to it (2026-09-28).** The previous row read the group at `0x19dba0` as state the library builds for itself. Tested, that reading is wrong in a way worth recording: across three different recognised opcodes the group is written identically, 47 qwords each time, and its values differ between runs of the same input, so it is derived per run and not per call. It does change when a single packet byte changes, so the library reads the packet beyond the four-byte header -- but the return code does not, and a non-zero byte at `+0x00` alone still gives `-45018` while every other offset in the 48-byte packet gives `-45020`. So the header is still the only thing the decision depends on, and the group is a downstream product of the whole packet, not its subject. The five recognised opcodes all change the same 47 qwords and are all refused identically, which is the cleanest statement yet of the remaining barrier: a recognised command with a correct header is refused on something that is the same for every command, and the caller's packet does not reach it.
| 2026-09-28 | **Two corrections: the diff group is command-specific, and the callback-vtable hypothesis is refuted (2026-09-28).** The previous two rows read the 47 qwords at `0x19dba0` in opposite and both wrong ways. It is not a per-run constant: the set of changed addresses is the same for all five recognised opcodes, but **38 of the 47 values differ between them**, so it is a fixed scratch area the library fills with command-specific data. It is also not the subject of the decision -- it is written during the teardown that follows the refusal, and reading it explains nothing about why the call was refused. That remains the honest description and the earlier framing is withdrawn. The Android frame's `+0x18` and `+0x20` hold code pointers, and the hypothesis that they are host callbacks whose absence is what the body validator rejects is refuted by measurement, not by argument. Setting either or both to 1, to the image base, or to the address of the export's own entry -- three distinct kinds of value, non-null and pointed at code -- changes nothing: every combination returns `-45020`. A null check would have moved on the first, and a call through the slot would have crashed on the third. Neither happened, so the frame is not read past the header at all, which is what the byte sweep had already said.
| 2026-09-28 | **Every caller-reachable input is measured and inert; the barrier is not a payload (2026-09-28).** Closing out the input search. `r8` and `r9` were the last two arguments never given a real test: the cookie in `r9` was tried as zero, as the `vdfut768ig` entry, as the `cvu8io98wun` entry, and as a mid-`.text` address, with `r8` at zero as the Android dump shows, and all four give `-45020`. A real 347-byte SPIM from the Android run was then placed in the packet after the four-byte header and offered to the provisioning opcode `0xcfe0b46a`, the initialiser `0xb0eda7af` and the OTP opcode `0x3e58e7f9`; all three still return `-45020`. So the barrier is not a missing payload and not a missing cookie. The full measured set, every item with a control: the opcode in `rcx` (five values recognised, four not); the four-byte version header (byte 3 must be 1 or 2, bytes 0..2 must be zero); the size pair at `+0x08`/`+0x0c` (threshold exactly cursor+4); the buffer pointer at `+0x00`; the packet body past the header; `r8`; `r9`; the caller's own memory, into which the library writes nothing; the call order, replayed through `perun seq`; the state object, seeded in all four of its qwords across six values; the virtual filesystem, walked by the loader with and without a real `adi.pb`; and the two exports the library has, which are the only entry points that exist. None of them changes `-45020` once the opcode and version byte are right. What remains is a condition inside the flattened body of `vdfut768ig` that is satisfied on a real Windows host by something this environment does not reproduce — the state a provisioned machine carries, since `ADIGetLoginCode` is documented as reporting whether provisioning information was cached on the machine. Two independent oracles agree that the caller does not supply it: the un-obfuscated `libstoreservicescore.so` stamps only the version byte and never assembles a body, and `CoreADI64.dll` exports no wrapper that could. **The `-45020` barrier is therefore characterised but not passed, and `perun adi headers` is not implemented, because shipping the Android engine under that name would be a substitution and not the Windows path the acceptance criterion names.** |
| 2026-09-28 | **The packet packer is `0x1dbfd0`, and it reads the frame's five argument slots at `+0x20`..`+0x40` (2026-09-28).** `qi864985u0` is a five-line wrapper: it copies its five register arguments to `-0x38`..`-0x18(%rbp)`, points `-0x10(%rbp)` at the struct at `-0x58(%rbp)`, and tail-calls the packer. The packer at `0x1dbfd0` reserves `0x1278` bytes of stack, takes that struct pointer in `rcx`, and loads `+0x20`, `+0x28`, `+0x30`, `+0x38`, `+0x40` into `r11`, `rdi`, `rsi`, `rdx`, `r8` — which are exactly the five arguments in order: `dsid`, `out_mdm`, `out_mdm_len`, `out_md`, `out_md_len`. It then dispatches on `ebx = 0xfffff8d2 + *(frame+0x00)`, so the pointer at `+0x00` selects the path. **These five slots are past `+0x10`, where the frame built for the Windows lane was empty**, and the Android frame dump confirms they are populated there — `+0x28` and `+0x30` are a heap pointer and a matching length, `+0x38` and `+0x40` likewise. Filling all five in the Windows lane as a plausible OTP request, together and one at a time, does not move the return from `-45020`; a big-endian body length in bytes 4..7 of the packet does not move it either. The TLV hypothesis is refuted by measurement, as is the reading that the packet is four bytes and nothing more: the caller stamps the version and the packer serialises the five arguments, but where it puts them is in the later blocks of the packer, which the dispatcher reaches only after the `0x19db98` NULL check passes. |
| 2026-09-29 | **The front was at the wrong address, and the walker's stop code is why it stayed there (2026-09-29).** The canonical `-45002` front had been recorded as RVA `0xd6560`, an `obj[+0x08] == obj[+0x10]` emptiness test. It is not. The block at `0xd6560` publishes no error code, has no rejection branch, and ends in a bare `ret`; it decodes an obfuscated value and writes `[r11+0x28]`. `PERUN_STOP_CODE` now selects which ADI code the walk halts on, because it had been pinned to `0xffff5026` and no other code could be searched for: with it set to `0xffff5036` the walk stops at **instruction 57, RVA `0x5b0ae`, with `edi = 0xffff5036`**, 238 bytes past the export's prologue. By instruction 104 (`0x5b20f`) the register has been overwritten again, so the value is a reused CFF constant rather than the publication path, and the statement is narrowed accordingly. The dispatcher proper is `0x5b094`–`0x5b7xx`: it loads the CFF block table at `0x15fc90` — 84 signed dword offsets, 1 324 rip-relative references — and reads the gate global at `0x5b20f`, `0x5b517` and `0x5b720`. The recorded front and the recorded publication site were never the same place, and neither is at `0xd6560`. |
| 2026-09-29 | **`PERUN_SEAL_DATA` reported one access per page, not per address; the re-seal withdraws the "two globals" result (2026-09-29).** The seal un-protected a page on its first fault and left it open, so a page already opened by an earlier address reported nothing further. Since `0x19dba0`, `0x19dda0` and `0x19db98` all sit on the page at `0x19d000`, the long-standing conclusion that the body "consults exactly two globals" was a page census wearing the costume of an address log, and it is **withdrawn**. The seal now re-protects the page on the trap that follows the retried instruction — the walker is already armed, so that trap exists — and prints the faulting `RIP` beside the address, which also retires the "read" wording: `mprotect` cannot distinguish a load from a store, so the instruction should decide that, not the log. Corrected, the call makes **42 accesses over 36 distinct addresses**: `0x19d088` once at `0x5bcaf`; `0x19db98` once, so the slot the project has been poking is itself read back; `0x19dba0`…`0x19dd90` in 32 consecutive touches from the single instruction at `0x70d51`, a `memcpy` of 0x100 bytes; `0x19dda0` three times; `0x19dda8` twice; `0x19e9c8` twice. This is the fifth instrument defect this project has produced, and the most expensive, because the conclusion it supported survived a line-by-line read. The general rule is added to §5.8: **a sealing instrument that un-protects a page must re-seal it, or its output is not an address log.** |
| 2026-09-29 | **The library allocates the gate object itself: `lock cmpxchg` from null into its own heap block (2026-09-29).** A hardware write watchpoint on `0x19dda0` fires at RVA `0x5b51c`, and there the code is aligned and readable: `0x5b510 mov 0x710(%rsp),%rbx` / `0x5b517 lock cmpxchg %rcx,(%rbx)` / `0x5b51c sete %dl` / `0x5b51f imul $0x5ce7ce98,%edx,%eax`. The old value is 0 and the new value is `0x56202830`, a **host** heap address and therefore the product of this project's own `HeapAlloc` shim. So the object is created by the library during the call and installed with an atomic install-if-null; it is not a host-provided object, and no host is expected to provide one. `FINDINGS.md`'s standing statement that `0x19dda0` holds a host-provided pointer that perun never supplies is **withdrawn**. The address of the global is itself computed into a stack slot rather than appearing as a literal, which is why every rip-relative search for it returns zero and why the static scanners read as "no writer" — an instance of the obfuscation this project keeps meeting, and the first time it has produced a false negative in a scanner rather than in a runtime. Consequence for the goal: the remaining question is not a missing object but **what a freshly allocated object must contain** for the prologue to accept the call. |
| 2026-09-29 | **`-45002` is a precondition of the export, not a per-operation or per-frame check (2026-09-29).** Three measurements, each against the same baseline and each with the `-45002` return as the control. **The opcode does not matter:** `0xcfe0b46a` and the init opcode `0xb0eda7af` both return `0xffff5036`. **The frame does not matter:** seven shapes — cursor 0 and 4, seven pointer slots filled with real addresses, the recorded Android caller's 16-byte payload at `+0x50`, length `0x58`, length 0, length 4 — all return `0xffff5036`. **And the version export does not matter:** `cvu8io98wun` returns 0 on the Windows build, called first on the same frame, and changes nothing that follows, which refutes the hypothesis from the 2026-09-28 log that the missing step was a `cvu8io98wun` call before the operation. At the 57th instruction, where the code first appears, `rdx` points at `ctx + 1`, so the value is formed while the body is walking the caller's frame. Together with the row above, the caller-supplied input space is now closed on this path: opcode, frame shape, payload, `r8`/`r9`, call order, the state slot and the version export have all been measured, each with a control, and none moves the result. What is left is a condition inside the prologue that a correctly allocated object must satisfy. `perun seq`'s script syntax is corrected in the same pass: it is `call EXPORT A0 A1 A2 A3`, not `call A0 A1 A2 A3` as the docstring said, and naming the export is what allows one session to drive both exports in the order the real host uses. |
| 2026-09-29 | **Two more corrections: `%r11` at `0xd6560` is a stack local with no vector in it, and the opcode list is a sweep sample (2026-09-29).** The register the front was built on is the incoming argument — the disassembly is `mov r11, rcx` as the sixth instruction — and a hardware breakpoint at `0xd6583` shows it holding **`0x7fffffffcd70`, a guest stack address at `rsp + 0x370`**, not a heap block, not the poked scratch and not a global. There is no vtable at `[r11+0x00]`. The two fields read as `_Myfirst` and `_Mylast` are **byte-for-byte equal and non-zero** (`0x3b334ef6f339c6bb`), `[r11+0x20]` is a copy of the derived key `rax = (rax ^ r11) * 0x49255e13`, and the low dword of `[r11+0x00]` differs from `rax` by exactly one — so the block decodes an obfuscated value rather than testing a container, and the emptiness test that anchored seven independent accounts of this code is an interpretation, not a measurement. Separately, a byte scan of the whole image finds **none of the five recognised opcodes as a raw dword anywhere in `CoreADI64.dll`**, so the comparison is computed; the five came from a sweep and nothing bounds the set from above, while the four rejected values do appear, `0x4069d333` seventeen times and at least sometimes as a genuine `cmp ecx,imm32`. So the dispatcher explicitly knows what it refuses and computes what it accepts, and every name attached to an opcode — "init", "provisioning" — is an inference. Finally, the reference caller in `iTunes.exe` is unreachable by string search **for a structural reason now identified -- and corrected by the 2026-10-23 forensic PE audit**: `DataDirectory[14]` (the CLR header) is **zero** in `iTunes.exe`, `CoreFP.dll` and `CoreADI64.dll`, so all three are 100% native MSVC x86_64 images; the `RT_CODE` section is a ~2 KB block of runtime `cpuid` feature probes ("RT" = runtime CPU dispatch, not ReadyToRun), and the zero xref count is the guest's own encrypted-table dynamic resolution (`CoreFP` resolver at RVA 0x195695a), not managed metadata. The route to the call site is the dynamic trace. |

| 2026-09-29 | **The gate object is `HeapAlloc(flags=0, size=0x28)`, unzeroed, and nothing writes it after publication (2026-09-29).** With `HeapAlloc` in the trace, the pointer the `lock cmpxchg` at `0x5b517` publishes matches one logged allocation by address in the same process: a 40-byte block. `flags=0x0` is not `HEAP_ZERO_MEMORY`, so the two zero qwords the object is seen holding are what a fresh glibc arena returns rather than something the library wrote — and they are the two an emptiness test would compare, so on this host that reading can be an artefact of the allocator. A 40-byte block is five qwords, so there is **no qword at `+0x28`**; an earlier note that named one had walked past the allocation. Four hardware write watchpoints on the first four qwords, armed at `0x5b51c`, stay live to the end of the call and never fire: the object is assembled before publication and its fields are final when the `cmpxchg` retires. The remaining question is what assembles it. |
| 2026-09-29 | **`0x19e9c8` is the heap handle, `cvu8io98wun` is not on the path, and `HeapSize` is never called (2026-09-29).** gdb's own decoder at `0x1353ae` — not objdump's linear sweep, which is not instruction-aligned in this body and whose operand annotations had already produced one wrong conclusion this phase — shows `mov rcx, [0x19e9c8]` feeding `call HeapAlloc`, and the observed `rbx=0x228` matches the logged `HeapAlloc(flags=0x0, size=0x228)` exactly. The imports are reached by direct `call [rip+disp]`, not a thunk chain, and that route covers only a fraction of the allocations: the static CRT allocates largely without going through the IAT, so static IAT analysis does not find the site for a given allocation and a trace does. A GOT hook on the `cvu8io98wun` slot captured **zero calls** across a complete successful Android provisioning run — eight `vdfut768ig` calls, the `SUCCESS` banner, both headers — so the "missing initialisation step" account is refuted from both builds. And `HeapSize` turned out to be called zero times on this path, which means the constant 16 it returned for the length of this project was load-bearing for nothing that was ever measured. |
| 2026-10-07 | **Filesystem guardrails: a root guard in the CLI and a host-path jail in the file shims.** `perun` now refuses to start with `euid 0` unless `PERUN_ALLOW_ROOT` is set in the environment, because every shim runs on the caller's credentials and a `sudo` run turns guest path bugs into host filesystem changes (the ptrace runbook in § 5.8b carries the new `sudo env PERUN_ALLOW_ROOT=1` form). The shims gain `sanitize_guest_path`: an empty path is `ERROR_INVALID_PARAMETER`, and any path that normalises into `/`, `/etc`, `/var`, `/home`, `/run`, `/tmp`, `/nix`, `/boot`, `/usr` or `/bin` is `ERROR_ACCESS_DENIED`. The jail is lexical — `.` is dropped and `..` is folded before the comparison — so `/home/../../` collapses to `/` and is rejected, while the perun-owned appdata root passes untouched. Enforced in `CreateDirectoryW`, `CreateDirectoryExW`, `SetFileAttributesA/W` (ahead of `chmod`) and `SHGetFolderPathW` (which validates its `PERUN_APPDATA`-derived root, since that value is an environment variable); `SetFileSecurityW` is not in the guest's import table and has no shim. Nine jail tests cover the empty path, every listed root, paths inside them, the `..` traversals, the collapse-above-root case, relative-path normalisation, the allowed appdata root, and prefix words like `etcetera` that must not match `/etc`. Behaviour verified live: the CLI refuses under `sudo` (exit 1) and runs with the override; `SHGetFolderPathW` logs the jail refusal when `PERUN_APPDATA=/etc`. |
| 2026-10-07 | **Single-root migration: `PERUN_DIR`.** One directory now holds everything perun writes — `appdata/` (the Win32 jail root), `state/` (cookie jar, v4 account vault, pinned MAC, storefront sidecar), `cache/sap/` (SAP assets + cert), `adi/` (ADI cache redirect) — default `$HOME/.perun`, resolved and validated once at startup (`perun_core::paths::preflight`), refused with exit 1 before any lane builds a path if the configured root names or lives inside a host system tree (`/`, `/etc`, `/usr`, `/var`, `/run`, `/boot`, `/dev`, `/proc`, `/sys`, `/lib*`, `/bin`, `/sbin`, `/root`). The four per-lane variables (`PERUN_APPDATA`, `PERUN_SAP_DIR`, `PERUN_STORE_DIR`, `PERUN_ADI_DIR`) are removed outright — the clean break — and the two XDG defaults (`~/.cache/perun/sap`, `~/.local/state/perun`) with them; a clean tree greps to zero outside history rows. `PERUN_TRACE_FILE` stays: it is the operator's explicit diagnostic path, not a perun-owned root. Verified live: default run lands the whole tree under `~/.perun`; `PERUN_DIR=/etc` and `PERUN_DIR=/` refuse at startup; `PERUN_DIR=/opt/data/pj-test` puts appdata under it and the call proceeds unharmed. Tests: 341 passed workspace-wide (+6: paths validation, bad-root refusal, per-lane derivation). |
| 2026-10-08 | **The transform barrier is solved end to end, and the CPIM return path is measured.** The third fold pass reads three consecutive bytes of the library-rewritten packet at indices chosen by r8d (measured fully linear: r8d=K reads K+1, K+2, K+3), and PASS is exactly the triple (0, 0, 1) at those indices — the v1-era "scratch+6=0/+7=1" was this law seen from the outside, and the v1 header was a fold bypass, not a working envelope. `PERUN_FORCE_AT` (now resolving loaded-buffer names, and armed from `perun seq` too) with a header+triple packet takes the transform past the fold and the header gate to `rc=0`, the first clean return of the transform opcode; the status encoder at `0xb593e` then publishes the run's end status big-endian into the packet in place (`ff ff 50 37` = -45001 `kADIInvalidParams`), which corrects the earlier -45019 reading. The Android `rsegvyrt87` disassembly closes the CPIM question: the DLL writes the CPIM pointer into `ctx+0x80` and the length into `ctx+0x50` itself (after-diff: `0x7680aeca17c0` / `0x114`), so the envelope slots our probes poke were the right ones all along; the xform wire form for every observed pointer is just BE(p) (the XOR and mask terms cancel), and rsegvyrt87's own encoder writes into the 4 KiB packet buffer. With the fold forced the mill route reaches the worker call `*0x548(%rsp)` (= `0x7c900050`, a second big-frame worker) 4/4, and the worker returns `rdi=r15=0` → -45001: its inputs `[rsp+0xce0]`/`[rsp+0xbd0]` are guest-frame slots the real init (long route, 40 s under force vs a passive 3 s) populates. Instruments shipped: fold-packet sniffer (4 096 bytes at the fold site, PASS-candidate scan inline), `PERUN_DEREF` (stack-slot deref dumps at stop), seq-side `PERUN_FORCE_AT` with lazy buffer names and walk arming, the STEP_UNTIL-reachability probe idiom, and the finding that the probe value itself shifts the stack musor (bimodal mill: ~218 s with fold vs ~3 s passive). |
| 2026-10-13 | **The Windows lane is mapped end to end; the envelope algebra is closed and the remaining arc is the network round-trip (§ 5.10).** The barrier's fold collapses to `r9d = E + 0x4069D332` with `E = byte | edi_term | ebp_term`, the byte arithmetic an identity — so the gate is `E == 1`: a `00 00 00 01` packet word AND zero terms, and the 256-value byte sweep is closed analytically. The algebra is opcode-universal (transform and finish pass on V1 words, finish dies at -45018 on a V2 digest, OTP has no fold gate and its -45020 IS the session-body check — it even generates the packet's nonce content natively). `pkt_pass2` is the canonical transform envelope; the mini-envelope at `[rsp+0x340]` decodes its own stack address; the worker publishes its verdict in place into the packet (our -45001, the live run's rc=0). All three worker inputs are traced to exact skipped instructions — the dispatcher jumps past the demask at `0x91115`, the flags at `[gate+0x8]/[+0xc]` are set by no canon opcode, and the esi chain's success continuation indexes past the t2 table into UTF-16 strings. Configuration mints the objects and event pair but never the flags; the DLL imports no CreateThread (the producer-consumer host thread is the CALLER's contract; `PERUN_SESSION_DIRECTOR` stands in). The dispatcher-state register `0x161324` never moves across the 8-call canon — the null-session biomarker. The live 11-call canon is fully decoded including Call 7 (finish), and `pipeline.rs` runs GSA start → cvu → init → Configuration → transform → finish → init3 → transform3 → OTP force-free in one process: init 0, finish 0 (V1), transform 0 with the worker's -45001 published, OTP -45020 having generated its nonce. The one unbuildable arc — CPIM → digest → GSA finish → PTM/TK → flags → worker inputs → CPIM — is owned by the network round-trip, exactly the Phase-1 DoD. |
| 2026-10-13b | **The identity round: one string everywhere, and the SetID/SetPath envelopes.** The full live identity architecture decoded from the dump: the wrapper LOADED a persisted id ("[id] loaded existing device identifier"), the dashed uuid36 is the X-Mme form (`net.rs` now sends it and derives the LU from the id's own hex span [4..20], the live MD-LU formula), init `+0x48` carries the full dashed string, SetID's envelope carries the identity span at `+0xa0..+0xb8`, and the net lane runs the whole chain under one string (`PERUN_GUEST_ID=live`). The SetID/SetPath envelopes decoded slot for slot (the live packets extracted byte-exact: SetPath `000000026ba248ee…`, SetID#1 `00000002aa1117f1…`, SetID#2 `000000022d54c6df…`); with them every selector passes the fold gate and runs its body (SetPath `-45019`, SetID×2 `-45019`, both 114k-instruction bodies). Identity-string coherence killed by measurement: the whole chain under the live string changes nothing anywhere. |
| 2026-10-13c | **The tail-gate cascade decoded; PERUN_STEP_UNTIL armed in seq.** SetID's tail: gate A `cmp $0xef08c407` (the CFG term), gate B `cmp $0xb691a4d8` — solved to its unique opcode preimage `0x9679d4b5` (bit-DP over the MBA), so no canon opcode can pass it and the live route never visits our fork. The cfg zone's `-45028` publishers (14 sites) share `cmp $0x4069d333,%r9d` — `PERUN_FORCE_CFG_R9` seeds it at every gate; with the init-term seed at `0x8feaa` **SetPath answers rc=0**, the first non-init selector success. New tools: `PERUN_FORCE2_AT` in seq, the `EXPORT` script token, frame-slot reads (`[rsp+0xe0]` = the allocator callback, `[rsp+0x6f8]/[rsp+0x700]` = the fold-table bases). The seeded transform dives past `-45001` into the session-object branch (dies on a NULL `[r15+rbp+0x10]`). |
| 2026-10-14 | **The fold recorder closes the loop; the SEED scare; CoreFP closed as FairPlay; the exclusion theorem.** `PERUN_FOLD_REC` dumps ebx/ebp/edx/r9d at every CFF dispatch (1561 rows in one SetID run): the verdict term's complete lineage — cycle 1 (256 rounds, page A) → the r15 output block (32 crypto words) → cycle 2 (256 rounds, page B) → final words → term birth `0x70a` → fork → publisher. The `TE_SEED` string was a pseudorandom coincidence (the cycle's last movd output), killed by the page scanner. CoreFP.dll is FairPlay (the embedded certificate-authority strings), not the ADI wrapper — zero GSA strings in the whole iTunes extraction; fdjk is a rolling 46-byte packet journal (ROT4 verified synthetically); Track B closed with a clean negative. The verdict chain disassembled end to end (E-validation → fold series → segment cascade → fork), the E-cursor decoded (`movzbl (%r12,(r9d|8),1)` — E is a packet-reading cursor; the MSB flip-matrix moves it everywhere), and the **zero-packet verdict** lands the theorem: the packet, the envelope (live-vs-live), the identity, the LU slots (the measured formula `+0x48=LU[7]`), the call order, the inheritance, arg3, the object interiors (`objdump RVA FILE` — the change matrix across the canon is empty), the deep-init rewrite, the rbp entry and TLS are all measured non-causal. `-45019/-45028` is a stable characteristic of the release DLL in this environment; the remaining Windows-native path is reproducing the fold cascade in Rust with the measured constants. The Android stand re-armed cold as the measurement instrument: the full cold canon captured (CPIM 276 B, live headers), the warm canon is `C1→SetPath→SetID×2→C5→cfg→OTP×2`. |
| 2026-10-21a→v | **The late-October marathon: the unified self-check and the instrument traps.** The tail-gate solved algebraically (`(x^K)+2(x&K)=x+K` collapses it to the packet word); the memory-seed stations (show-only and seed forms) read each body's published WORD (`init 0x4145a051`, SetPath `0x3884e34c`, SetID per-call digests) and proved the word non-affine; the int3 station circuit (re-arm cycle, mid-instruction pollution) and the PE-stack guard (`[rsp+0x6d0]` above the entry rsp — every want-mapped stack died at `0x7ff7d0000000`) were built; the caller hunt (iCloudSetup/AAS64 dissected) found NO Windows caller module in any classic distribution — the dumprun4 caller is the Android x86 wrapper. |
| 2026-10-22a→u | **The corrections arc, ending in the fundamental one.** The E=2 story was an instrument artifact (the gate kind printed r9d while cmp reads edx); the s222 "rc=0 on the live nonce" was a one-load-line diff (a V1-header packet — the phantom exorcised); the honest SetPath route mapped (0x8feaa is NOT on it); the no-injection doctrine adopted (a call counts at rc=0 on a clean run — the clean baseline re-measured); the sequence error fixed (the honest init contract IS the V1 form: rc=0 with the -45061 not-provisioned verdict in the packet, exactly the live Call-1); and the FUNDAMENTAL correction: table 24 (2026-09-28!) already proved SetPath/SetID are Android-only opcodes — unknownAdiFunction on the Windows build — and the Android opcodes (with 0x716bd86c transform and 0x0b2b3196 finish) are PURGED behind `PERUN_LEGACY_ANDROID`. **The pipeline now runs the honest Windows canon: net (GSA start) → cvu8io98wun → init 0 → Configuration 0xcfe0b46a (-45020, the body runs) → OTP 0; the remaining barrier is ONE call (Configuration), with GetIDMSRouting/SetIDMSRouting (recognised, never tried) the adjacent unexplored surface.** |
| 2026-10-23 | **The forensic PE audit: the host binaries are 100% native MSVC C++, and the ".NET ReadyToRun" story is dead.** `tools/audit_pe.py` parses `OptionalHeader.DataDirectory[14]` (`IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`, the CLR header) across `iTunes.exe`, `CoreFP.dll`, `CoreADI64.dll`, `AOSKit.dll`, `iCloud.exe` and `iCloudServices.exe`: **`VirtualAddress == 0` in every one** -- no CLR metadata, no CIL, no managed entry anywhere; `iCloud.exe`/`iCloudServices.exe`/`AOSKit.dll` are additionally 32-bit x86. Every audited image carries a **Rich Header with 125 MSVC toolchain products** (x86/x64/ARM64 linker entries, builds consistent with VS2015-2019), and `iTunes.exe` imports `MSVCP140`/`VCRUNTIME140`/UCRT -- the native CRT, not CoreCLR. The `RT_CODE` section in `iTunes.exe` is demystified: a ~2 KB block of **runtime CPUID feature probes** (`mov rax,leaf; cpuid; test; sete; ret`, plus a leaf-2 cache-descriptor walk) -- "RT" = runtime CPU dispatch, Intel-compiler style, nothing to do with .NET Native/ReadyToRun (an R2R image would carry the CLR header the audit disproves). The caller hunt closes with the real mechanism: **`vdfut768ig`/`cvu8io98wun` strings live in `iTunes.exe`, `CoreFP.dll` and `AOSKit.dll` but have zero static xrefs** -- `CoreFP.dll` imports `LoadLibraryA` + `GetProcAddress` (IAT slot RVA 0x196b118) and its resolver (the loop at RVA 0x195695a) takes module names from a runtime table, loads them, calls `GetProcAddress(handle, r13)`, and stores the pointers **ror/xor-obfuscated** into its resolution cache -- so the plain strings are data of the encrypted tables and no static scan can reach the call site. The honest status, fixed in the docs: **native MSVC x86_64 C++ binaries using dynamic `LoadLibrary`/`GetProcAddress` resolution with an encrypted-table anti-static layer**; the route to the ADI call site is the dynamic trace (the shim's `GetProcAddress` spy lane), not any metadata. |
| 2026-10-23b | **The spy-lane hunt: two guests, one process, the caller's resolution anatomy mapped.** The two-guest stand is live: `PERUN_COREFP_ADI=1` loads CoreFP.dll and CoreADI64.dll together, registers `vdfut768ig`/`cvu8io98wun` under the same stable handle the LoadLibraryA shim mints (the `0xAD00001*31` name hash), and arms the GetProcAddress spy trampoline (the logger that dumps args/ctx/packet/rc plus the caller's return address). Re-running all six CoreFP exports under the armed spy with live fdjk data: `fdjkDSAFjklaf2s` and `lxpgvVMLd0S7uRl` answer rc=0 (the fdjk one writing its 46-byte dialog journal), `dku592fbFAj` crashes buffered, and the rest keep the `-42023`/`-42408` argument guards -- **none asks GetProcAddress("vdfut768ig") and LoadLibraryA is never called**: the exports sit in front of the resolver, not on it. The resolver itself is now anatomised: the function at RVA 0x19568e8, called by five delay-load thunks (0x1956ae0..0x1956c1d), each a `lea r8={0,id,"name"}` record + `lea rdx=name` + call + a resolved-pointer/fail-stub jmp pair -- the first four resolve the MSVC FLS quartet (FlsAlloc/FlsFree/FlsGetValue/FlsSetValue), proving the compiler delay-load pattern under Apple's spin. The `vdfut768ig` string sits OUTSIDE any thunk record -- in the encrypted-table zone -- with the registry string `SOFTWARE\Apple Inc.\CoreADI` nearby: **CoreFP locates the ADI DLL through the registry**. AOSKit.dll (32-bit, with an `.objc_im` Objective-C shim section) carries exactly one LoadLibraryA/GetProcAddress pair (0x51f3/0x5203), resolving `GetProductInfo` and calling it as `f(6,0,0,0,&out)` -- the same six-arg shape; its vdfut string sits in a segment-metadata table outside that block. The next instrument point: the shim's registry lane logging the `SOFTWARE\Apple Inc.\CoreADI` reads, and the same thunk-table treatment for iTunes.exe's 109-site cluster. |
| 2026-10-23c | **The registry lane answered -- and the caller branch closed with a clean negative.** The registry shim now answers the hosts' own contract honestly: `RegOpenKeyExA` seeds `HKLM\\SOFTWARE\\Apple Inc.\\CoreADI` and `...\\Apple Application Support` with `InstallDir` pointing at the real iTunes directory (the value name measured in CoreFP's own .rdata, where `InstallDir\\0` and `cvu8io98wun\\0` share one open island at 0x1ff2d90 -- the registry value and the path-export are data of the same initialisation block), mints real token->path open-key handles, and logs every Apple-branch open unconditionally; `RegQueryValueExA` resolves the handle back to the full path. Two unit tests pin the instrument (the seeded key, the handle round-trip). The final six-export run under the armed two-guest spy with live fdjk data: **zero registry opens, zero GetProcAddress calls, zero spy fires -- every export, every mode**. Per the round's rules (no workarounds, no int3 crutches): the vdfut768ig caller is not reachable through CoreFP's exported surface in this stand; the branch is closed as a clean negative, and the map of how a real caller would resolve (the registry route, the InstallDir island, the delay-load resolver anatomy) stands for the two remaining candidates outside this iteration: the registry-walking host process and AOSKit's objc_im machinery. |
| 2026-10-23d | **iTunes.exe discharged: the 109-site GetProcAddress cluster dissected, no ADI anywhere.** AOSKit stands down structurally (32-bit i386 cannot load the 64-bit CoreADI64.dll in-process). `tools/scan_itunes_gpa.py` (the capstone-windowed auditor with the full PE/IAT machinery) finds all 109 `call [GetProcAddress]` sites (IAT RVA 0x195c858) and tracks every RDX producer: **105 are DIRECT-LEA onto plain .rdata strings, all 105 names read** -- DirectX/DXGI, the sixteen Bonjour DNSService* and five TXTRecord*, five WER WerReport*, the Vista+ KERNEL32 set (condition variables, mitigation policy, package queries, RtlGetVersion/RtlCaptureContext), the transactional-registry quartet, themes/IME/UIA, the three ATL thunks, WMV DRM, Apple's own twenty VVViTSL speech exports plus iTunesPluginMain and the HE-AAC encoder factory, WLD, typelib registration, MiniDumpWriteDump. The remaining four sites are register-carried plugin resolvers (0xc1522f: LoadLibraryW(arg) then GetProcAddress(handle, rbx); 0xc5cde1/0xc5ced1: GetProcAddress(handle, rdi) on cached modules; 0x180b000: a dispatcher with the name in rax) -- parameter-driven plugin binding with no ADI-adjacent data flow. **No site references vdfut768ig, cvu8io98wun or CoreADI*, directly or through any windowed deobfuscator call.** With this, every 64-bit candidate in the corpus is examined and excluded: iTunes.exe (109 sites, this row), CoreFP.dll (the six exports' clean negative, 2026-10-23c), AOSKit (32-bit, structural). The wild vdfut768ig caller is none of the binaries we hold; the resolution anatomy (the registry route, the InstallDir island, the delay-load resolver at 0x19568e8) stands as the measured map for whatever process Apple ships the caller in, and the campaign's ADI lane runs on its own honest caller (pipeline.rs), where the word and the CPIM quest live. |
| 2026-10-24 | **The white-box core assembled: perun-adi-core carries the whole mathematics, and the CPIM contour is wired end to end.** The standalone workspace crate joins `simd_cycles`/`fold_zone`/`word_channels` (moved from perun-adi-win32, which now re-exports) with three new modules: `conveyor` (the r9 conveyor of the writer-cluster prologue, transcribed), `cpim` (the 276-byte anatomy) and `chain` (the end-to-end run). The conveyor's missing operands were captured by extending the 0x6f869 probe with the round's own indexes (the TIDX line, ww_tidx.log): T8[0x8e]=0xaf9ea051, T14[0xbb]=0xb7aa8ad2, T12[0xc9]=0xc440a9e3, Tdx[0x34]=0xf75cebac -- and the full algebra closes: tape ^ frame5c0 ^ the four words == 0x73dc77fa, the measured cluster-entry r9d, with every channel seed thereafter pure derivation (frame140=0x73dc, mixer input 0xdc^0xe5=0x39, r13d=0x73dc77, r13b=0x77, r9b=0xfa -- all four match the ww logs), so `Entry::measured -> fold_round -> word_channels` reproduces [0x90,0x58,0xb9,0xad] with nothing hardcoded. The CPIM reference decodes arithmetically: ver5 | session16 | lenA 0xa0 | bodyA 160 | digest 32 | lenB 0x34 | ver4 | bodyB 52 (0xe0+0x34 == 0x114), parse/to_bytes byte-exact; the digest is measured NOT to be sha256(hdr||A) nor md5/sha1 -- the session relation stays the fold's work. The ordered integration test parity_cpim (three env-gated links) is green: the fresh 347-byte SPIM parses, the chain over the real image yields the measured r9d and word, generate_cpim emits a container the validator accepts as a fixed point with the explicit boundary that it must NOT smuggle the SPIM into body A, and PERUN_CPIM_REF round-trips through the same machinery. Workspace 359/0, clippy 0. The contour's one remaining link: body A -- producing the 160-byte crypto body from a fresh SPIM is the session fold's job (fold_zone + the tape producers), and that is the next rung. |
| 2026-10-24b | **The SPIM ingress mapped: the last link's anatomy measured at both ends.** The SPIM read-watch (PROT_NONE over the dedicated SPIM page, `PERUN_SPIM_TRACE`) answers ZERO faults on the full honest call -- the guest never touches the SPIM page: **SPIM travels inside the packet** (the cfg form lays the 347 bytes into pkt[0x10..0x15b]) and the generator reads them through an **arithmetic access**: `0x67639: mov r15,[rsp+0x48]` (r15 = pkt) then `0x6763e: add al, byte [r15+rdx-0x45a3f7f]` -- the offset masked by the constant 0x45a3f7f, which is why every rip-relative scan for the SPIM surface was empty; the byte feeds the early series' generation loop (0x67883 xor dl,0x3e ... 0x67891 mov [rax+r9],dl, the 368-write series), with the image-side neighbors 0x67646 `[r8+2]^0x49` and 0x6764f `[r11+rdx-0x786f0193]`. The four-SPIM delta battery proves the output IS SPIM-dependent: spim_null answers word 872b88b6 and a different body; the real SPIMs answer 9058b9ad with bodies diverging from pkt+0x14 -- the word keys on the SPIM's header class, the body on the SPIM bytes. The body-A egress is measured gated: the OUT buffer (ctx+0x80) stays empty on every -45020 run -- the 276-byte CPIM unloads only on the success verdict, so the chain is SPIM -> pkt[0x10..] -> the 0x6763e read -> the 368-byte early-series generation -> the packager's tail -> (rc=0) the CPIM into OUT. fold_zone stays the TRANSFORM cascade's (off the cfg path, 2026-10-23b); the cfg generator is the early series + the prologue tables. The remaining rungs to a byte-parity body A: transcribe the 0x67639..0x67891 block (the same collapse-and-pin method the word channels used), then solve the word's success condition or drive the packager directly -- the container already round-trips. |
| 2026-10-24c | **The early series transcribed: the cfg cascade's 368-byte packet generator now runs in pure Rust.** The body decomposed: 0x67015..0x67891 is a 647-instruction LINEAR cascade with ONE byte store, hopping through the cursor table (0x67a70..0x67a94) back to its head -- 368 passes, r9 = 0..0x16f verified continuous; its 32 guest reads classify into the planter-row loads, the three masked image-read families, the 14-byte image window at 0x148300, the SPIM ingress (0x6763e), one frame-object read, and the cursor/planter dwords. `tools/transpile_simd.py` gained rol/movabs/mul/baseless-lea/nopw handlers and the body transcribed instruction-for-instruction into `early_zone.rs` (618 lines, clippy-clean); the `early_series.rs` driver wraps the 368-iteration loop and the ZERO-ENTRY SMOKE TEST PASSES -- the transcribed cascade's own algebra generates a nonzero 368-byte buffer, live mathematics. `generate_cpim_with_early` closes the contour: with an early drive supplied, the tape fills body A and the digest slot of the CPIM container; without it the documented no-invent boundary holds. The honest boundary to byte parity: the iteration-0 ENTRY STATE -- the int3 probes break the hop chain (all four probe addresses zero-hit) and the WRITE dumps capture exit states only; the next rung is a hop-safe snapshot instrument or the prologue transcribed above 0x67000. Workspace 360/0, clippy 0. |
| 2026-10-24d | **The iter0 snapshot: the measured first meal served, and the remaining boundary named by the measurement itself.** The write-watch's own SEGV handler (no int3, zero code-path change) captures WRITE#0's sixteen registers plus the full frame [rsp-0x100..rsp+0x2000) -- iter0_stack.bin, 8592 bytes, registers byte-identical to the live dump; the same run saves the post-call packet. The snapshot drives the transcribed cascade in tests/iter0_parity.rs and the white box runs on the measured input -- 4/368 bytes match the measured early tape, LIVE BYTES on the honestest state ever captured. The boundary is named precisely: (a) the snapshot is the iteration-0 EXIT state (dl 0x63 IS tape[0]; a body replay from exit re-derives iteration-1's material); (b) the HOP LABYRINTH -- after the cursor hop at 0x67a70..0x67a94, 0x67b00 opens a SECOND hop table and every iteration travels its own CFF block chain (0x67b1c+ is a fresh mixer chain), so the tape's rdi reseed lives outside the transcribed body; (c) THE TWO-LAYER TAPES -- the early series' 368 dl-bytes (63 4a 32 73..., captured by the write-watch itself, early_tape_guest.bin) are the packet's FIRST layer, overwritten by the cluster's 45 rounds (measured 2/368 overlap) -- and that early tape is the SPIM-dependent material, now a saved reference. The white generator owns the container, the anatomy, the word chain, the conveyor, and the transcribed 647-instruction cascade; between it and a 368/368 tape stands one named structure -- the CFF labyrinth's rdi-reseed blocks, a bounded transcription task with early_tape_guest.bin as the parity target. Workspace 361/0, clippy 0. |
| 2026-10-24e | **The two quick checks: the tape-CPIM correlation and the hop-table verdict.** Check 1: early_tape_guest vs cpim276 -- every hypothesis NEGATIVE (direct substring for body A/digest/whole tail, sliding XOR-constant, additive-constant, reverse, word-XOR masks: zero hits), and for the fundamental reason that the two artifacts are from DIFFERENT SESSIONS (the Oct-11 Android cold canon vs the Oct-20 Windows run) -- cross-session byte correlation is cryptographically unexpected; the binding same-session check requires an rc=0 OUT dump (the verdict gate again). The early tape stands as the measured SPIM-dependent LAYER ONE. Check 2: the 0x67b00 lea resolves to RVA 0x15fc90 -- a STATIC .rdata array of signed dword offsets from the labyrinth base 0x67a96; 1400 consecutive entries verified valid, targets densely clustered in the CFF block swarm, entry[2]=0x8e -> the confirmed 0x67b24 mixer chain; it is the GLOBAL vdfut hop table (not a 368-per-iteration array -- the direct-dump shortcut does not close parity alone), indexed by the session's rsi/r13 tape, while the FIRST hop (0x67a84 -> 0x67820 back into the body) rides the RUNTIME cursor page 0x7c95fc90. The strategic gain: the labyrinth's block map is static and fully dumpable -- only the route is dynamic, and it is reconstructible from the 368 WRITE snapshots' register tape; the next rung is concrete: dump the table as a Rust array, derive the 368-entry route, replay the route's blocks through the transcriber. |
| 2026-10-24f | **The live oracle answers: the Android stand reborn, the complete provisioning cycle green, and the transform envelope measured identical to ours.** The stand's launch recipe recovered and recorded (the bind-mount namespace over /opt/data/adi-mnt/stage -- the Bionic loader demands absolute /system paths; adi_native + libs + CA bundle + ADI_RESOLVE), and with the engine's adi.pb temporarily set aside the stand ran a COMPLETE fresh provisioning against Apple: lookup -> start (SPIM) -> transform -> finish (ptm/tk) -> PROVISIONING COMPLETE, the OTP check green. **The first same-second live pair captured**: live_prov_in.bin (347B) + live_prov_out.bin (276B) -- the SPIM->CPIM input/output of a successful transform as file artifacts. The dump proxy caught the live transform (716bd86c) with its full envelope -- BYTE-FOR-BYTE OUR WINDOWS FORM: +0x30 the SPIM pointer (content-proven), +0x38 0x15b, +0x70 0x1d0, +0x80 the OUT slot; after the call +0x50 = 0x114 (the CPIM length) and +0x80 = the CPIM heap pointer, the packet carrying {00000001, ff..fe} -- the success word live. The CPIM egress is DIRECT (the body writes the 276 bytes into the heap buffer on the successful verdict); the Windows -45020 is therefore THE VERDICT GATE, not a difference of machinery. The fresh pair's derivation facts: the session block is f(the machine state) (not in the SPIM), body A the cascade's ciphertext over the SPIM (no trivial slice or mask) -- the ALGORITHM is the vdfut cascade itself, the machinery perun-adi-core transcribes, and the live pair is now the binding parity target. |
| 2026-10-20g | **The live-oracle strike: headless decompilation through the new arsenal, and the one-engine theorem.** `re gh`/pyghidra imported and analyzed libstoreservicescore.so (analyzeHeadless, 126s); /opt/data/il/prov_start_decomp.c carries all eight obfuscated exports in clean Clang pseudo-C -- rsegvyrt87 (ProvisioningStart) @ 0x2deec0 is a THIN TRANSCEIVER: null-guard -45001, an argument-aligning MBA fold ((x-(2x&0x62e1fd4f2b034634))+0x3170fea79581a31a; SiMBA/z3: not the canonical (x^K)+C form), and ONE indirect call -- vdfut(0x10, ctx, 1, &cpim, &cpim_len, &session): NO crypto in the wrapper. libCoreADI.so's vdfut768ig @ VMA 0x87550 measures 0xb8ba3 bytes -- the same CFF mega-dispatcher as CoreADI64.dll, with the same opcode-mask family ((op-(2op&0xdeb10b0e))+0x6f588587 vs the Windows (op+(-(2op&0x41d0e0da))+0x20e8706d)), a 512-entry cursor table @ 0x48c0 (STATIC in .rodata, 262 valid hop targets -- unlike the Windows runtime table), the rip-0x29 hop glue, and the -45002 guard. Capstone walked the cursor targets: TWELVE SSE-hop blocks (0x8892f..0x8ccb9), and hop_445/483 @ 0x8b5d8 show the DERIVATION ENGINE: `movdqu xmm3,[rdi+rcx]` reads the input buffer (rdi = the SPIM packet), pmovzxbd lifts bytes to dwords, pmulld applies rip-relative round keys, paddd/psubd/pxor fold -- the campaign's fold pattern processing the SPIM directly. The same-second live pair kills the textbook crypto hypotheses at once: body A is not AES-GCM, not a XOR-masked SPIM, not sha256/HMAC of the SPIM/bodyA/session; THE ALGORITHM IS THE FOLD CASCADE ITSELF -- the machinery perun-adi-core transcribes -- and the fresh live pair is its ground truth. |
| 2026-10-24h | **The documentation round: the full record consolidated, the platforms kept strictly separate.** §5.11 written (a: the Windows white box -- the verdict word's four channels with their collapsed MBA forms and parity, the r9 conveyor algebra with the TIDX-pinned tables, the SPIM ingress/egress gating, the early series, the white box itself; b: the Windows caller hunt closed across the whole corpus; c: the Android live oracle -- the same-second pair, the envelope identity, the headless decompilation, the one-engine theorem). The **-45028 label on 0xffff5024 corrected to -45020** everywhere it stood in the active prose (RESEARCH §5.10, HANDOVER §4.5a -- the old label was an arithmetic slip; -45028 itself is 0xffff501c, a different code); the revision-table rows keep their dated history. HANDOVER §4.5c written (the white box + the oracle, the corrected code taxonomy). README gains the ADI research lane (perun-adi-core, the white-box goal) and the updated documentation map. Workspace 361 passed / 0 failed, clippy clean. |
| 2026-10-24i | **The live-oracle assault: the depot theorem, the mixer cascade closed on live bytes, and the selector/four-zone map.** The second campaign against the Android oracle, driven by the new RE arsenal, cracked the CPIM derivation open (chronicle: FINDINGS 2026-10-22a..h). §5.11d records it all: the DEPOT THEOREM -- CPIM[0x18..0xd8) is a contiguous slice of one runtime table (four same-run verifications, 192/192), the 28-instruction unloader cycle transcribed into cpim_engine.rs with a live-parity test green; the DETERMINISM LAWS -- same identity + SPIM ⇒ byte-identical CPIM, Apple's ~3h SPIM cache, the never-baked depot address; the DEPOT MAP -- 18 pre-init bytes, SIXTEEN mixer stores (the sixteenth at +0xe6eaa recovered, the census automated in tools/extract_mixers.py) over eleven cycles on the measured position ladder, and a stage-2 node (+0xfbf67..0xfc07d) that owns the digest rows; the MIXER ARITHMETIC -- all four families closed on live bytes 24/24 (fam1 additionally 16/16 cross-session), every mixer with its own masks; the SELECTOR GRAPH (176-row tape; the +0xe6b41 key-xor proven non-executing on live cycles) and the FOUR-ZONE THEOREM -- the block reads only four masked pointers, one per family, so the four dumped load-stable zones cover every read; the KEY CHAIN caught at +0xe6c4d/+0xe6c84; and the measured ladder that remains to a white generator (the selector weave of mixers 5-16, generate_body_a, the stage-2 digest node, the key genesis, the session/bodyB writers). The capture channel verdict: gdb alone -- frida-gum refuses the Bionic process off-Android. New tooling in the repo: tools/extract_mixers.py, tools/solve_delta.py, examples/cpim_anatomy.rs, cpim_engine.rs; workspace 363 passed / 0 failed, clippy clean; commits 0d1a6da, d4cb74e, 420d072. |
| 2026-10-24j | **The Rust landing: body A live-green 122/122, the digest node transcribed with an honest gate.** §5.11e records the closing round of the assault. body_a.rs (c72e0fd) transcribes the sixteen-mixer four-lane block -- per-mixer final xors, the four zone read offsets (sign-fixed by machine recomputation), the three tails -- and the live parity test drives it on the run-26 tape against the same run's CPIM: 122/122, every checkable mixer of every round byte-exact in pure Rust, the defective tape rows skipped by name; the cross-session law is kept (a run-25 tape against the run-26 CPIM scores 0/114 -- the planter is per-session and the SPIM cache lapsed). digest.rs (b0ade15) transcribes the stage-two writer decoded from 136 disassembled instructions: shift arithmetic packing six session words into 21 of the 32 depot digest positions through the masked base whose low 12 bits are the depot offset; the eleven untranscribed positions are the listed boundary; the six words are captured live (run 29) but that run died at the writer stage, so the live parity test is gated on the one missing same-session pair -- no verification claimed that was not taken. A CFF lesson banked: the node's "head" BP traps a mid-instruction SIGILL on the live route; the capture point is the first store. The white generator stands at three Rust modules (unloader live-green, body A live-green, digest gated) with the remaining ladder enumerated. Workspace 367 passed / 0 failed, clippy clean. |
| 2026-10-24k | **The autonomous generator assembled: 276/276 and the public API.** The closure rungs: the digest law's synchronous pair armed at the transform entry (the prologue writes depot[0xA0] before the first node store — late arming was the miss), the 32/32 live parity with zero gates (754bf75, workspace 368/0); the selector braid decoded from the full block disassembly — the rbx-quartet with m4's planter indirection, the three term-mask cascades (the Windows opcode-mask family, one engine), live 16/16 × 11/11; the 0xA0 channel's own imul/lea/shr chain, the rcx field restored after pair-34 proved the "unresolvable" block was a self-inflicted amputation, live_digest_parity 32/32 gate-free (6d116df, 369/0); the zone c₁ law (index=(v−c₁)+0x100, c1d=the fam4 selector) with the zones baked into zone_data/ cross-session 160/160 and the m15 exception measured as v=selector (dd5722b, 369/0); the e2e container test and the tape-driven generators (0e0e14d, 370/0). The finale: body A closed 160/160 → depot 192/192 → **container 276/276** — `generate_cpim(&SessionInputs)` packs the whole container with zero I/O, the header written by the crate, the zones baked, session16+bodyB52 the named carried boundary, `tests/autonomous_cpim.rs` green end to end (8da1232, **workspace 371/0**). |
| 2026-10-24m | **The network runner and the SPIM rotation law.** `examples/live_provision.rs` — ureq+rustls, the Apple chain pinned as an explicit root store, the akd UA, the x-mme headers, plist bodies — speaks lookup → start → finish directly and answers 200 on every leg. The measured law: the server rotates the SPIM after every COMPLETED provisioning (a stand pair and a runner minutes later: sha fc81be59… ≠ 15d7cad0…); the cache is per-attempt (~3h), not per-identity — the crate's CPIM is bound to its session's own SPIM, and the planter expand is named the one missing input before a live ec=0 (2d706aa, 371/0). |
| 2026-10-24n | **The planter: four S-box permutations, session-dynamic, genesis mandatory.** The 0x2700 table decomposes into four 256-byte windows (+0xD60/+0x1A00/+0x2460/+0x1390), each a complete bijective permutation — a key schedule's signature; the head carries eight 8-byte constants; the offline three-session comparison (planter_2500/33/34) measures 254/256 differences per window per pair, the 2 coincidences exactly the birthday-paradox expectation for independent random permutations — no xor mask, no shift, no constant relation. Baking is impossible; expand_planter is the mandatory next structure (dbc4ebf). |
| 2026-10-25a | **The stepi KDF probe and the offline SPIM path.** stepi_main/stepi_kdf: the transform breakpoint returns control to a stepping loop that polls fam1 every step, 200k steps, full register and disassembly dump on the first write. ADI_OFFLINE_SPIM: adi_test.c reads the 347-byte SPIM from a file and enters the transform directly — the network leaves the debug loop entirely (5cc6861, 67a67b1). The runs hit the known container loader deadlock (the Bionic netdInit chain under the held linker mutex — environmentally fatal, restart-cured); nsrun.sh now recreates the interpreter symlink and carries the instant deadlock indicator. |
| 2026-10-25b | **The prologue fix and the false candidate removed.** Six stepi instructions past the entry execute the 5-push+sub-rsp prologue correctly (rsp 0x7fffffff85c0 → 0x7fffffff40f0, the full 0x44a8 frame) — the earlier poll read the caller's rsp. The slot-anchored kdf2 probe then caught [rbp−0x30] transitioning to a stack address at step 133300 (rip rva 0x9b6f9) — but the 17-value transition tape and the window dump exposed the target as a CFF dispatcher table (67/256 unique, the repeating 21-84-VAR-af pattern), NOT the planter: an honest self-falsification, the real offline-binary planter remains to be located by the signature scan (a1b322c, b0e09cd). |
| 2026-10-25c | **The reliable capture placement and the rsp-float lesson.** The mixer_bt2 retest: sixteen breakpoints on ALL the planter-read addresses catch whichever the CFF route fires first — planter = the stack slot [rbp−0x30] → 0x7fffffff4af0, fam1 = 3b3c43445a5d2225696e1116080f7077, a fresh live permutation; the gdb fatal (rc=139) lands AFTER the dump, the data always survives (a single-BP placement dies on a rerouted lane — the 16-BP placement is the canonical one). The online stepi-poll at a hardcoded rsp+0xD90 then measured 200k steps of zero: rsp itself floats ~0x100 between runs — the SLOT [rbp−0x30] is the only transferable anchor; the next probe is the slot-anchored poll with fam1 verification at the slot's own target (078ee9d, e9395e9). tools/planter_scan.py (the four-permutation signature scan across all rw memory) ships ready for the first-mixer breakpoint. |
| 2026-10-31a | **The live planter base is anchored; the four-window theorem is no longer universal.** The GDB 12.1 hosted-runner harness fetched the x86_64 Apple libraries with the repository's `fetch_libs496.py` and executed the real live provisioning-start path (Apple HTTP 200; SPIM 347 bytes; `ProvisioningStart rc=0`, CPIM 276 bytes). Full run `41203625495`: the mutable `[RBP-0x30]` slot pointed to the same mapped `0x2700`-byte object at all 160 mixer-read stops; it equaled both `source+0x20` and the independent writer-base candidate, with zero pointer transitions. The slot-anchored capture is preserved locally as `planter.slot_anchored.bin` on the ephemeral runner; no raw memory, SPIM, CPIM, register dump, or identity is committed. Fresh-session window counts: fam1 +0xD60 = 256/256 unique, fam2 +0x1A00 = 53/256, fam3 +0x2460 = 256/256, fam4 +0x1390 = 196/256, and +0x1F30 = 256/256. Writer `0xE24C9` covered all 256 indices at +0x1F30, producing a permutation-shaped fifth window; its semantic role is not yet proved. Thus the old four-bijection model remains a valid historical observation (2026-10-24n) but is not a universal predicate for this live route. The base-location question is closed for the mixer phase; the next task is to explain the sparse fam2/fam4 windows and the +0x1F30 writer's role, then derive their SPIM-dependent genesis. Tooling commits: `83fcc7d` (continue after slot capture), `2739e97` (v22 index-topology probes), `0d1965a` (report parser regex fix). Full trace: `research-runs/planter-trace-41203625495.md`. |
| 2026-11-02a | **The fam2/fam4 writers are resolved; all four canonical windows reappear in a fresh capture.** Hardware-tail probes first isolated the actual stores; run `41378982858` matched their effective addresses and instruction boundaries. Final v30 run `41379301060` recorded 256/256 indices at fam2 `0xE2508` (`[rdi+rcx+0x1A00],r14b`), fam3 `0xE25C2`, fam4 `0xE26AA` (`[r8+rax+0x1390],r13b`), and fifth `0xE24C9`; every base was `source+0x20`, with zero callback errors. The slot-anchored final object had all four canonical windows and `+0x1F30` at 256/256 unique; full byte-aligned object census found seven permutation windows (`+0x0C50,+0x0D60,+0x1280,+0x1390,+0x1A00,+0x1F30,+0x2460`). This complements rather than erases sparse fam2/fam4 captures from `41203625495` and `41363826141`: the signature varies by capture and is not an identity predicate. Limit: one mixer-read sample only; GDB-side ProvisioningStart result not observed; native control rc=0/CPIM 276. Rust library tests 20 passed, 4 ignored; no live CPIM parity claimed. Tracer v30, commit `6d55659`, run `41379301060`, report `research-runs/planter-trace-41379301060.md`. |

*Apple, macOS, OS X, StoreKit, FairPlay, iTunes and related marks are trademarks of Apple Inc. This independent research project is not affiliated with, endorsed by, or sponsored by Apple Inc. All binary images referenced are obtained by users directly from Apple's public distribution servers and are never redistributed with this project.**`f` is a full-avalanching block transform.** Sixteen runs, base packet from
the Android engine, one input byte raised by one each time:

```
base  c1 1c 64 57 95 fd 65 59 17 c2 7f 21 e2 48 14 cd
+byte4   db 20 5d 0d dc 43 15 9e ee dd c7 a4 84 f9 35 81
+byte5   fe 56 a0 32 94 71 ea 0e 34 b4 65 9c fe 46 02 78
+byte6   8d 35 10 0c 9b b9 18 55 6d 78 cd 6b a0 d4 a2 49
+byte7   4c 4c 10 b3 0d d5 c7 16 be 12 ee d8 b5 3e a5 a3
+byte8   75 b0 8a 49 f5 36 ff 22 80 47 03 04 c8 5b 59 8a
```

One input byte moved, **all sixteen outputs changed.** So `f` avalanches in
every byte and cannot be inverted per byte; the packet has to be searched as a
whole. What does move independently is `out[+3]` -- the byte the dispatcher
reads -- which took `57, 0d, 32, 0c, b3, 49` across these runs.

**Every one of those still returned `-45020`,** which is itself the finding: a
wildly varying dispatch input lands on the same publisher. The dispatcher's
table at RVA `0x9055d` is 256 signed dwords with **196 distinct targets**, and
those targets are *not* publisher blocks -- they are further dispatcher stages.
The chain is multi-stage, so the index-to-code map cannot be resolved by
decoding alone; it has to be observed.

**The decisive negative result: the payload cannot move the barrier.** Twelve
packets, deterministic configuration, only the supplied bytes differing:

```
header byte 3 = 0        -45018  (header check, ~107,000 instructions)
header byte 3 = 3        -45018
header byte 3 = 4        -45018
header byte 3 = 1        -45020  (105,151 instructions, short path)
header byte 3 = 2        -45020  (221,694 instructions, full path)
```

and with a valid header, eight payloads that share nothing:

```
9d b6 cf e9 14 f2 ae 3f 98 49 66 ca   -45020
01 1a 33 4c 00 ... (zeros)             -45020
ff ff ... ff (all ones)                -45020
de ad be ef 01 23 45 67 89 ab cd fe 02  -45020
three further random payloads          -45020
```

**Bytes 4..15 did not influence the return code in any of the runs tried.**
Stated precisely, because it was stated too strongly first: twelve packets
proves those twelve fail, not that no packet can pass. The systematic part is
that in the fmap runs each of bytes 4..15 was raised by one in turn and every
one still ended at `-45020`, while raising any of bytes 0..3 changed only
whether the `-45018` check passed. That makes the payload the wrong place to
look -- but it does not make the barrier unreachable.

**It is not unreachable. The library publishes success.** The earlier count of
113 sites was for the `0xffff50xx` error codes only. Sweeping every
`mov edi, IMM` in `.text` gives **3,099 publisher sites over 2,448 distinct
codes**, and among them **99 sites publish `0x00000000`** -- success. The
alphabet contains the answer; the barrier is a question of which of those
blocks this opcode's path can be steered onto, not of whether a success code
exists.

The useful consequence is that the problem stops being a search over packets.
It becomes: locate the zero-publishing block that belongs to this opcode's
success path, and work backwards from it through the dispatcher to find what
selects it. That is a graph question with a bounded answer, and the
deterministic oracle makes each step of it exact.

**What that leaves.** The barrier is not a packet check. The only caller-supplied
value that moves the outcome is header byte 3, and only in the direction of
passing or failing the `-45018` check. Everything after that -- the 400
instruction region, the 16-byte avalanche, the byte the dispatcher reads -- is
reached identically for every valid packet, and always lands on `0x905c2`.

So the question is no longer "which packet". It is **what the dispatcher reads
that we cannot supply**, and the candidates are now few and concrete: the
`[rsp+0x70]` word (read, never written, and shown not to change the result), the
heap address of the buffer (pinned by ASLR, and it does change the result), and
whatever a genuine caller puts in the frame. `CoreFP.dll` is the only candidate
for the last, and it runs under this runtime.

**The success block is located, and it is a single site.** Restricting the sweep
to the region the walk actually runs through, `0x8e000..0x91000`, gives 71
publishers over 33 codes:

```
-45034  0xffff5016   x14
-45002  0xffff5036   x14
-45020  0xffff5024   x13
  0     0x00000000   x1   at RVA 0x8f064     <-- SUCCESS
```

Exactly one block in the whole flattened region publishes zero. It is a sibling
of the `-45020` block we land on, in the same dispatcher, which is the
strongest statement available about the shape of the problem: the success path
is not elsewhere in the library, it is **the same CFF choosing differently**.

**What the dispatch table does and does not give.** The table at `0x9055d` is
256 signed dwords resolving to 196 distinct targets, and no first-stage entry
lands on `0x8f064` or on `0x905c2` -- it leads to further dispatcher stages, so
the chain is multi-stage and the index-to-code map cannot be read off one
table. Index aliasing is heavy at the first stage: the most-referenced block
takes 8 of the 256 indices, and 37 blocks take 2 each. So the index space is
small and highly redundant, which is why so many different packets land on the
same publisher.

**The dispatch is a general CFG, not a chain of tables -- and that closes the
static route.** Resolving the 196 first-stage targets shows they are ordinary
MBA-laden blocks (`sar edi,0xe1; sbb dword ptr [rax-0x75],ecx; ...`), not
further dispatchers. So the CFF is one control-flow graph, and reading an
index-to-code map out of it is not a bounded walk. It has to be observed.

**The guest is provisioning, and the shim is dropping one of the seven
ingredients.** With the provisioned directory absent, the guest's own sequence
is:

```
PathIsDirectoryW(.../iTunes/adi)  -> false
  ... it creates the directory itself ...
GetFileAttributesW(.../iTunes/adi) -> 0x90
returned 0xffff5024
```

The directory appeared with mode `drwxr-xr-x` (0755), which is what this
runtime's `CreateDirectoryW` shim passes to `mkdir`. So the guest **is** taking
the provisioning path, creating where it expects data, and then stopping without
writing anything. The two path APIs appeared to contradict each other; they did
not -- the guest created the directory between the two calls.

**Correction to the previous entry: the shims do not lie.** `GetFileAttributesW`
stats the path and returns `INVALID_FILE_ATTRIBUTES` on failure, as Windows does.
What looked like a shim answering "yes" unconditionally was the guest having
created the directory one call earlier.

**No network is involved.** `CoreADI64.dll` imports only `KERNEL32`, `ADVAPI32`,
`SHLWAPI` and `SHELL32` -- no `winhttp`, `wininet` or `ws2_32`. Anisette is
generated locally, so the failure is a local computation.

**And a real shim defect sat in the fingerprint path -- and fixing it did not
move the barrier.** The device fingerprint is an MD5 over seven components, one
of them the volume serial. This runtime's `GetVolumeInformationW` took the
serial as `_serial: *mut DWORD` and never wrote to it, so the guest received
whatever was on its own stack. The parameter is now `serial` and is filled with
a stable non-zero value derived from the volume label the shim already
reports.

With that fixed, the call still returns `-45020`, and the guest still creates
the provisioning directory and still writes no file. **So the dropped serial
was a genuine fidelity bug but it is not the barrier**, and the record says so
rather than leaving the fix looking like progress towards the goal.

That also means the remaining fingerprint components deserve the same
treatment rather than this one being special: the registry values read through
`ADVAPI32` (`RegQueryValueExA` on `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
for `ProductId` and `ProcessorNameString`, `SystemBiosVersion`), the machine name
and the hardware profile GUID. `Blackwood-4NT` documents all seven and how they
are combined, which is the specification to work from.

**A contract fact, verified twice: `cvu8io98wun` takes a buffer, not a magic.**
It has been called with the opcode in `arg0` in the belief that it takes the
same selector `vdfut768ig` does. It does not. Called that way it faults
dereferencing the opcode itself (`addr=0xcfe0b46a`, `rip=0x8e4b4d`); called
with a guest pointer in `arg0` it returns **0**. So its signature is a buffer to
be filled with the initial version and protocol data, and the selector belongs
elsewhere. This also means the init export has never actually been run
successfully in this project, and every conclusion drawn from "init then
provision" runs rests on a call that faulted.

**Not established, and deliberately not written down as fact:** whether calling
it properly changes the `-45020` outcome. The `perun seq` script grammar takes
arguments in a different order from `perun call`, and the two orders were not
reconciled before the context ran out, so a before/after could not be measured
cleanly. What is solid is the ABI itself -- buffer in, 0 out -- and the fault
on the old calling convention.

**And the fingerprint question is answered, negatively.** `PERUN_TRACE=1` on
this path shows the guest calls **no data-gathering API at all**: no
`RegQueryValueExA`, no `GetVolumeInformationW`, no `GetComputerNameW`, no
`GetCurrentHwProfileW`, no `GetAdaptersAddresses`, no `CreateFileW` or
`WriteFile`. What it does call is TLS and FLS setup, a dozen `HeapAlloc`s, and
the path probe. So the volume-serial fix was in a code path the guest never
reaches, which is a second, independent reason it could not have moved the
barrier -- and the earlier guess that the fingerprint was being assembled and
came out wrong is **withdrawn**: no fingerprint is being assembled here.

That places the `-45020` **before** any data collection, which is new and
narrows the field to the part of the body that runs from argument validation to
the first filesystem probe.



**What `edi` is before the index folds it in.** Probed at `0xb15b3` with the walk
off: `edi = 0xff57eb`, and `(edi << 8) + 0xa8d100 = 0xbc00`, exactly the value
read at the dispatcher three instructions later -- so the two observations are
consistent and the chain is confirmed rather than assumed. `edi` is a 20-bit
value that is not packet-derived, and `rbp` at the same point is `0x51cfdef`,
updated by `lea ebp,[rbp+rbx*2+0x1600211]`. Neither is a function of anything
the caller has been shown to supply. Linear disassembly backwards through the
body does not decode -- CFF has no instruction boundary there -- so this had to
come from breakpoints rather than from the reader.
**A trace cannot be taken in the configuration that matters.** `PERUN_TRACE_FILE`
writes the ring, but the ring is only filled by the walk and the dump sits inside
the branch guarded by `STEP_ARMED` -- so with the walk off, which is exactly the
configuration `perun call` runs in and the one that returns `-45020`, no trace file
is produced at all. Every trace this project has examined was therefore taken with
the walk armed, and the walk demonstrably changes the state: it alters the number of
instructions to the return and, with it, the transform's own output. **There has
never been an observation of the production path's register file.**

Hardware breakpoints supply the missing one, because they do not single-step. Armed
at `0xb15c8` through the `mprotect` hook, on the isolated stack and with the walk
off, the three inputs to the dispatch index read:

| input | value |
|---|---|
| `eax` before the load (the byte offset) | `0x3` -- buffer byte `+3`, as before |
| `edi` | `0xbc00` |
| `rbp` | `0xfb830000` |

The last two are the ones the packet cannot reach directly: `edi` is produced by
`shl edi,8; add edi,0xa8d100` and `rbp` by `lea ebp,[rbp+rbx*2+0x1600211]`, both
from state the caller has not been shown to supply. That is the next thing to
attack, and it is finally observable.

**The predicate steers the publisher, and it was forced.** `0x9059a`
`cmp r9d, 0x4069d333` is executed once, at step 222 902, and the value in `r9d`
there is **`0xf0c5d587`** -- not `0x4069d332`; that value belongs to a different
site. Its ZF feeds `setne cl` and `sete bpl`, and `bpl` goes into
`lea eax,[rdx + rbp]` at `0x905a8`, so this comparison does move the dispatch
index.

A hardware breakpoint that rewrites the register on the stop and continues
(`/opt/data/adi-re/force_probe.py`) gives the result directly:

```
r9 at the predicate, measured            0xf0c5d587
r9 forced to                             0x4069d333
call returns                             0xffff5016   (-45034, not -45020)
```

**So the answer to the question that was put to this section is no.** The
difference between `-45020` and success is not one bit at that comparison:
flipping it moves the call to `unknownAdiCallFlags`, the *first* gate, which is
earlier in the body than the publisher we were on. What the experiment does
prove is more useful than what it refutes: **a register written at the predicate
selects which publisher runs, and this runtime can now steer that choice.**
Whether any value of `r9` reaches `0x8f064` is now a question with an instrument
that can answer it.

**`DllMain` really runs, so the library is initialised.** The obvious remaining
explanation -- that the loader fakes `DLL_PROCESS_ATTACH` and the globals are
never set -- is false: `cmd_call` resolves `entry_dll_main()` and calls it with the
image base and `DLL_PROCESS_ATTACH`, and the returned value is checked. Both
`perun call` and `perun seq` do this. So the state the CFF reads is post-init,
and "the loader skipped initialisation" is withdrawn before anyone spends a
round on it.

**The three remaining exports fault whatever they are given.** `WIn9UJ86JKdV4dM`,
`YlCJ3lg` and `dku592fbFAj` were tried with `arg0` as the buffer, as the context,
both in each order, and the same pointer twice. All six combinations fault in all
three. They need a caller's frame, not an argument we can synthesise, so the
caller side is exhausted from this side too.

**Where that leaves the goal, stated plainly.** Every input reachable from a
caller has been varied and measured: the packet, the opcode, every context field,
the stack word, the filesystem, the volume serial, both `CoreADI64` exports, and
all six `CoreFP` exports run first in the same process. None moves `-45020`.
What is left is state the library expects to already hold -- set by a real Windows
process before the first call, or by host state this runtime does not reproduce.
That is a larger piece of work than anything attempted here, and it is where the
next round should start.

**A real caller, run first, does not move it either.** `PERUN_AUX_IMAGE` loads a
second image into the same process, so a `CoreFP.dll` export can be executed and
then `CoreADI64.dll`'s `vdfut768ig` in one process -- the experiment that had been
unrunnable because every command loaded exactly one image. All six exports, each
followed by the real call:

```
caller export      result            then vdfut768ig
WIn9UJ86JKdV4dM    crash              -
X46O5IeS           0xffff5bd9        0xffff5024
YlCJ3lg            crash              -
dku592fbFAj        crash              -
fdjkDSAFjklaf2s    0x0               0xffff5024
lxpgvVMLd0S7uRl    0xffff5bd9        0xffff5024
```

So the one export that succeeds, and the two that run to a code, change nothing.
Combined with the packet, the context, the stack word, the filesystem and both
exports: **no caller-reachable input has been found that moves `-45020`.**

**A `CoreFP.dll` export succeeds, and the guard was ours.** Six obfuscated exports
return `-42023` uniformly when called with a literal argument -- which is how they
were always called. Given a real guest pointer they behave differently:

```
WIn9UJ86JKdV4dM   crash
X46O5IeS          0xffff5bd9
YlCJ3lg           crash
dku592fbFAj       crash
fdjkDSAFjklaf2s   0x0      <- success, reproducible over three runs
lxpgvVMLd0S7uRl   0xffff5bd9
```

With `arg0` a literal `0` the same export returns `0xffff5bd9`, so the guard is
on the argument being a real pointer, and **the earlier statement that all six
return `-42023` is withdrawn: it described the arguments we passed, not the
functions.** This is the only execution of the real caller we have that does not
fault.

It cannot yet be used, because `perun call` and `perun seq` each load exactly one
image, so there is no way to run a `CoreFP.dll` export and then call
`CoreADI64.dll`'s `vdfut768ig` in the same process. Until that exists, the
experiment that matters -- does a successful caller export move `-45020` -- cannot
be run.

**The dispatch state is not caller-seeded at all, and there is no entry we missed.**

Probing `0xb15b3` again with the context filled the way the Android engine fills
it -- `+0x10`, `+0x18`, `+0x20`, `+0x28`, `+0x30`, `+0x40`, `+0x48` all set, and
version 4 at `+0x0c` -- gives values identical to the plain context:

```
context      edi        rbp       rbx
plain        0xff57eb   0x51cfdef 0x7a830000
full         0xff57eb   0x51cfdef 0x7a830000
```

So the CFF state is invariant to the packet *and* to the context. And the export
table has **exactly two entries**, `cvu8io98wun` and `vdfut768ig`, and both are
called. There is no initialiser we skipped.

**What that leaves.** Everything a caller can supply has been varied and measured:
payload, opcode, every context field, the stack word, the filesystem, the volume
serial, both exports. The dispatch index does not move. The success block
`0x8f064` is real and is this same graph choosing differently, and nothing we can
reach from outside the guest chooses it. The remaining candidates are a real
caller's frame and host state this runtime does not reproduce -- `CoreFP.dll`
runs here but its six obfuscated exports all return `-42023` -- and that is no
longer a packet problem, which is the only thing that changed in eleven rounds.

**And those inputs do not move with the packet either.** Probing `0xb15b3` on three
radically different packets -- the Android one, all zeros, all `0xff` -- gives
byte-identical values every time:

```
payload   edi        rbp       r9
base      0xff57eb   0x51cfdef  0x1
zeros     0xff57eb   0x51cfdef  0x1
ones      0xff57eb   0x51cfdef  0x1
```

The literal `0xff57eb` does not occur anywhere in the image, so it is computed by
the dispatcher's own mixing rather than loaded. And the computed value is the same
for every packet. **Taken with the rest, this closes the packet direction:** the
index that selects the success block is built from a packet byte that does change
and two components that do not, and the result is `-45020` for every packet tried.
Searching the packet space is therefore not merely unproductive, it is provably
so.

### The engine lane, and the block that stops it (2026-10-01)

The Android engine is the only place the real caller executes, so the SPIM
packing can only be read from the code that actually does it. Four separate
things had the lane blocked, all now pinned, all of them mine:

1. `ANDROID_NDK` must be the **parent** (`/opt/data/ndk`), because
   `run-native.sh` globs `$ANDROID_NDK/android-ndk-*/…`. Pointing it at the NDK
   itself leaves `CC` empty and the script exits before building, silently.
2. A stale `adi_native` must be killed first: the repoint fails with
   `Text file busy`, the binary then runs on its original
   `/system/bin/linker64`, and it hangs with no diagnostic at all.
3. With both fixed the engine builds, repoints `PT_INTERP -> /tmp/pa.so` and
   starts, and then **emits nothing and never exits**.
4. `LD_PRELOAD` is not an alternative: `libc.so` carries 67 Bionic markers and
   `linker64` 8, and `LD_PRELOAD` is read only by glibc.

**The block, established and then narrowed three times.** Attaching
`sudo gdb -p` to the live engine and unwinding gives frame 0 in `syscall` and
frame 1 in `__futex_wait_ex`, both in `libc.so`. `libc.so` carries 2 666 FUNC
symbols, so the rest was decided statically: only two direct calls to
`__futex_wait_ex` (`0x282e0`) exist in the whole image, at `0x28563` inside
`pthread_mutex_lock` and `0x289a8` inside `pthread_mutex_timedlock`. So it is a
mutex, not a condition variable and not a barrier.

And the wait is **unsatisfiable by construction**:

    rdi = uaddr   0x70d29f3bdd18
    rsi = op      0x80            128 = FUTEX_WAIT_PRIVATE
    rdx = val     0xd93f4002
    *uaddr        0xd93f4002      <- already equal to val
    *(uaddr+4)    0               owner
    *(uaddr+8)    0               queued

`FUTEX_WAIT` blocks until the word differs from `val`. It already equals
`val`, so nothing can ever wake it. The low 16 bits are `0x4002` in every
process measured (`0xd1274002`, then `0xd93f4002`) while the upper half varies
per run: a non-zero `__lock` with `__owner == 0`, which is not a state a
correct `pthread_mutex_init` produces. The Apple code is waiting on a mutex
nobody initialised.

Three earlier diagnoses were wrong and are withdrawn: crypto seeding, the
Bionic loader, and "waiting on the network" — `gsa.apple.com:443` is reachable,
and no socket is ever opened. Two of the three came from reading `wchan` and an
fd list as if they identified the block; only the unwind did.

**What remains.** The block is a `pthread_mutex_lock` stub at `0x154e0` with
265 callers, so which one is on this path cannot be answered by picking. It
needs the executed path, and this lane does not record one. Root cannot exec
these binaries at all — a byte-identical copy at `/tmp` with mode 0755 fails
under `sudo` while `hermes` runs the original — so launching under a debugger,
which would settle it, is unavailable. Attaching works precisely because it
needs no new exec.

**What step 1 did yield.** At RVA `0x1dbbf3` the caller writes
`00 00 00 <version>` into the output pointer at `+0x00` of a cursor block, then
adds 4 to the offset at `+0x0c` — the header our own runs measure. The SPIM
body and its length are not there: only two instructions in
`0x1db800..0x1dd000` touch `r9`, and that window does not linear-disassemble
at all. `aslgmuibau` and `0x1ddeb0` are CFF trampolines and pack nothing.


### 5.10 The Windows lane, consolidated (2026-10-03 → 2026-10-13)

This supersedes §5.8l/§5.8n for the Windows lane. The Android engine lane of §5.8f is untouched. Everything below is measured on `CoreADI64.dll` through the PE32+ runtime; nothing from the Android lane is used as input.

#### The envelope algebra is closed

The barrier's last instruction collapses, by `(X^Y) + 2*(X&Y) == X + Y` with `M = 0x527df37e`, to:

    r9d = E + 0x4069D332,   E = byte | edi_term | ebp_term

and the byte arithmetic is the identity (`eax_fold(b) == b` for every byte), so the gate `r9d == 0x4069D333` holds **iff `E == 1`** — the packet word must be `00 00 00 01` AND both accumulator terms zero. No byte in 0..255 compensates a non-zero term: the 256-value sweep closed analytically. The series walks the packet word by word (`[pkt+3]`, `[pkt+7]`, `[pkt+0xb]`…), a zero word terminating, and the PASS transition (`0x7c866c7b`) advances the envelope cursor `[ctx+0xc] += 4` and zeroes `edi`.

The algebra is **opcode-universal**: transform with a V1-word packet passes (its fold series runs with all-zero terms — the first fully legitimate, force-free barrier pass of the campaign), finish behaves the same (V1 52-byte packet → `rc = 0`; V2 36-byte digest → `-45018`), and OTP has **no** fold gate: both word shapes reach the same `-45020` body check. `pkt_pass2` (`00 00 00 01 | 00 00 00 01 | zeros`) is the canonical Windows transform envelope; the V2 "live" packet cannot pass this fold at all, which retro-explains every `-45018/-45020` on V2 shapes.

#### The worker, mapped end to end

The transform cluster invokes `call *0x548(%rsp) -> 0x7c900050` with an eight-byte **mini-envelope** at `[rsp+0x340]` whose key is the low 32 bits of its own stack address (`dword2 = state ^ mix(addr_lo)`, `dword1 = 0x5de11c2 - mix`), decoded by the worker to the state delta (`edi = 2` for state `0x586`). The worker then loads its gate object through `[0x19dda8]` (a different object from the `[0x19ddb0]` one) and checks three things: `cmp [r14+0x8],0`, `cmp [r14+0xc],0` (the session flags) and a post-check at `0x9154e` (`rdi!=0 && r15!=0 && r14!=0`), whose verdict it **publishes in place into the packet** — our transform writes `ff ff 50 37 00 00 00 01` (kADIInvalidParams), the live run wrote its `rc = 0` status the same way. The packet is the verdict channel; no sniffers needed.

All three inputs the worker needs are neutralised the same way: the dispatcher jumps **directly to `0x9111b`**, skipping the demask block at `0x91113/0x91115` (`xor edi,[rbp+0x59d]`) that would build its `rdi`; the flags at `[gate+0x8]/[+0xc]` are set by **no** opcode of the canon (measured by peek after init, the 233k-step Configuration, finish, and the whole 8-call canon); and the `esi` chain, measured across the legitimate fold series (`0xa318316b -> 0x86617580 -> 0x6fb -> 0x86617580 -> 0x7c866cde -> 0x0`), ends at the cluster value `0x586` whose success-branch continuation lives behind a table (`t2[esi+1]`) whose tail is UTF-16 API-set strings — a `0x586`-indexed jump lands outside the image (the measured SIGSEGV that was first misread as int3).

The demask block is a decoy entry: forcing the table value that routes into `0x91113` crashes at `[rbp+0x59d]` (a low absolute address; the `0x910xx` family has no instruction that can load `rbp` with a pointer), so the live flow does not enter it from this dispatcher family — the worker's `rdi` arrives by another road.

#### The session machinery

`Configuration` (`0xcfe0b46a`, envelope decoded in full) mints the state objects — `[0x19dda0]`, `[0x19dda8]` (the worker's gate object, event pair at `[+0x10]/[+0x18]`), `[0x19ddb0]` — but never the flags; the guest's event pair is created through the shim layer (`CreateEventA` pairs), and the whole synchronisation is Mutex wait/release plus one `SignalObjectAndWait` whose producer-consumer contract the **caller** owns (the DLL imports no `CreateThread` at all). Two host assists exist behind env switches: `PERUN_SESSION_DIRECTOR` (a one-shot stand-in thread: wait the ready-event, set the done-event) and `PERUN_EVENT_NOBLOCK`/`PERUN_ADOPT_EVENT` (event waits answer at once; unknown-but-plausible handles are adopted onto fresh host events).

The **dispatcher-state register** (RVA `0x161324`, family `0x16131c..0x161334`, index of the `0x90exx` cursor family) never moves across the entire 8-call canon — measured after every opcode. It is the binary biomarker of the null session: a legitimate finish round-trip must move it.

#### The live canon, the pipeline, and what remains

The live wrapper cycle is eleven calls (`rc` 0/0/-45001/0/0/0/0/0/0/0/0) with Call 7 (finish) decoded in full: its input is the 36-byte transform digest (hdr `00 00 00 02` + 32 B) — constructible only after a working transform — plus PTM/TK pointers, `276<<32`, five callbacks and the identity string. `crates/perun-adi-win32/src/bin/pipeline.rs` assembles the five proven nodes into one force-free process (GSA start → cvu → init with the live Call-1 envelope shape, our identity/path at `+0x48/+0x68` → Configuration → transform → finish → init3 → transform3 → OTP) and adds three readouts: the packet publication, the gate-object dump, and the state register.

Measured on that pipeline: `init = 0` (events mint, the adi.pb lookup resolves through the shim redirect to the canonical appdata tree), `Configuration = -45020` natively (only the walk-driven variant runs the 233k body), `transform = 0` with the worker's `-45001` published in the packet, `finish = 0` with a V1-worded envelope (the opcode exists on the Windows dispatcher — not `-45019`), and **OTP is alive**: it generates the packet body in place (nonce content) when V2-headed, and refuses only at the session-dependent body check (`-45020`).

**The one unbuildable arc.** CPIM (276 B, to the wrapper's session structure) → digest (36 B) → GSA finish → PTM/TK → finish envelope → flags/pairs → dispatcher routes through the demask entries → worker inputs → CPIM. Every arc is instrumented; two arcs are only owned by the network round-trip (the digest needs the CPIM, the flags need the PTM/TK). Single-slot fixes are measured to fail: forced flags die on a garbage event handle, an adopted handle dies on a garbage CFF index, a forced `esi` cannot be applied at all (the walker does not single-step the worker's body — measured three ways). The lane's completion point is the provisioning round-trip, exactly as the Phase-1 DoD draws it.

#### The October campaign (2026-10-13 → 2026-10-14): the live packets, the verdict chain, and the exclusion theorem

The second half of October ran the pipeline against **live session material** and closed the input space of the `-45019/-45020` verdict family. Everything below is measured; the working logs are `/opt/data/il/` (`FINDINGS.md` carries the round-by-round chronicle).

**The code taxonomy, corrected.** `0xffff5026 = -45018` (fold-gate reject), `0xffff5025 = -45019` (unknown-function family), `0xffff5024 = -45020` (the cfg-zone verdict; the earlier `-45028` label on this code was an arithmetic slip, corrected 2026-10-24 — `-45028` itself is `0xffff501c`, a different, genuinely-mapped code), `0xffff5037 = -45001` (the worker's post-check verdict, published into the packet). The earlier "state family -45024/25/26" naming was a hex-reading error, withdrawn.

**The live packets are fold coefficients.** The live Call-6 transform packet (52 B, byte-exact from the wrapper's before-diffs: `00 00 00 02 | ab d8 56 03 …`) breaks the `-45018` reject and starts the real body — two back-to-back **256-round SIMD cycles** (`0x6c45b`, counter `0xf0..0x100`, heap page A; then `0x6c830`, counter `0x700..0x702`, page B) whose final words (`0x2fdbd1e3/0x4b97c940/0x652cbc21` at `0x6ca04`) bridge through `0x70088 → 0x70156` into the term birth (`ebp = 0x70a`) and the verdict cascade. With live packets SetPath answers `-45019` and transform `-45020` (0xffff5024; then mislabeled -45028); with a **zero packet body** (V2 header only) the verdicts are **identical** — the packet moves E (the packet-reading cursor at `0x7c86cab4`, `movzbl (%r12,(r9d|8),1)`, MSB-flip matrix: `0x7f/0x71/0xf1/0xee/0xc/0x42/0x1/0x33/0xed/0x21…`) but not the verdict.

**The verdict chain, disassembled end to end.** Envelope E-validation (`0x870134..0x870170`, `r9d=0x9f`) publishes `edi := 0xffff5016` and re-arms `r9d := 0x4069d332`; the fold series (`0x8b1517`) masks the verdict into the selector term; the segment cascade (`0x88f5-6`) computes `ebx=0x615 → edx=0x633`; the fork (`0x88fa9e..0x88fb0d`) computes `ebp = 26·[term<otp] + 7·[setg] + edx` → `0x64d`, index `0x64e` → the `-45019` publisher `0x7c8b5b21`. The fork's preimage algebra is solved: gate B (`cmp $0xb691a4d8`) has the unique opcode preimage `0x9679d4b5`, which no canon opcode masks to — the live route provably never visits our fork.

**The exclusion theorem.** Two live `rc=0` sessions (the Android dump and the re-armed cold-stand capture) cross-compared: the transform envelopes differ **only** in pointers, time tag, and identity span — every structural slot byte-identical, so the envelope is not the key (proven live-vs-live). Then, each with a control: the packet (zero-packet verdict), the identity string (the whole chain under the live identity's exact form), the **LU-slot formula** (a measured law of the envelope: `+0x48 = LU[7]`, `+0x58 = LU[4]`, `+0x60 = LU[6]`, `+0x68 = LU[1]`, where LU = identity bytes 2..10 — verified on two independent sessions), the call order (the full live sequence, every live packet), the envelope inheritance (the `{20,4}→{20,20}` arg1 rewrite, ctx reused verbatim), arg3 (a light host callback vs the recursive vdfut hazard), the object interiors (a new `objdump RVA FILE` seq verb snapshots all three objects' buffers after every canon call — the change matrix is **empty**, the objects are frozen after init), the deep init's table rewrite (the masked blob in `tbl6f8[0..0x40]` — the fork is deaf to it), the rbp entry (four probes through the prologue's magic fold), and TLS (absent from the IAT).

**The verdict, stated plainly.** The `-45019/-45020` family is a stable characteristic of the release Windows DLL in the perun environment: every stage of the cascade that computes it is disassembled, and every external input is either equalized or proven non-causal. The DLL mints `rc=0` under its real host wrapper (AuthKit — which ships with iCloud for Windows, not the iTunes installer, and is absent from every available extraction). The remaining Windows-native engineering path is to reproduce the fold cascade in Rust — both SIMD cycles' round functions, the `0x6caXX` mixers, the term arithmetic, all measured — and emit the CPIM directly; every constant needed is on the table.

#### The late-October rounds: the unified self-check, the traps, and the honest Windows canon (2026-10-20 → 2026-10-22)

The campaign's third week dismantled the previous picture layer by layer and
rebuilt it into the shape the code runs today. The chronicle below is the
short form; the round-by-round detail lives in `FINDINGS.md` (2026-10-21a
through 2026-10-22u).

**The unified self-check.** Every selector's body writes a verdict WORD into
its own packet at `[PKT+4..8]` and the shared term block `0x8b1517` (entered
via the `0x7019d` dispatch, offsets 4/5/7/8 under `rax=0x16ca8af7`) folds it:
the four page bytes OR-ed through MBA chains collapse by `(x^K)+2(x&K)=x+K`
to `r9d = BE32(pkt[4..8]) + 0x4069d332`, and the gate family checks for
`00000001`. The bodies publish DIGESTS (init: `0x4145a051`, SetPath:
`0x3884e34c`, SetID: `0xeb34db27`/`0xe600f69e` — per-call, not constant);
the live machines publish `00000001` (the live init's and SetPath's
post-packets both show `{hdr=0, word=1, tail}`). The word is measured
NOT bitwise-affine (a 32-probe GF(2) model inverts consistently to a
verification failure) and its tail-dependent — no [4..8]-only inverse exists.

**The instrument traps, all caught by measurement.** (1) The digit trap,
FIVE catches: RVAs only ever by subtraction — `0x7c8b05c7-0x7c800000` is
`0xb05c7`, `0x7c88fee2-0x7c800000` is `0x8fee2`; the VMA-truncation
"RVAs" put stations in dead space and half the R9_SITES list was wrong.
(2) int3 in a mid-instruction byte corrupts the decoder SILENTLY (the
station never fires and the fold term shifts — two runs polluted). (3) An
int3 over a multi-byte instruction needs the re-arm cycle (restore byte,
rewind RIP, TF step, re-patch; match by pending flag, never by address).
(4) The PE-stack guard: the guest prologue writes `[rsp+0x6d0]` ABOVE its
entry rsp; every want-mapped stack died at exactly `0x7ff7d0000000` —
`alloc_pe_stack` now maps a 0x10000 overflow guard. (5) The
`PERUN_EVENT_NOBLOCK` spin: the looping session director hammered SetEvent —
the director now does real waits.

**The extractions that mattered.** The live transform's whole post-packet
is a RESULT ENVELOPE (hdr=0, word=1, `-2`, stack pointers — the before-image
IS our captured `live_tr_pkt52.bin`, cross-validating the capture). The
second export `cvu8io98wun` takes the provisioning PATH (the initializer the
Android library never had). The official iCloudSetup bootstrapper was pulled
and dissected: AAS64 carries a CoreADI64.dll of the SAME 2018-02-20 build as
our iTunes copy, ASL.dll is Apple System Logging (not a caller), and NOTHING
in any classic distribution imports CoreADI64 — the Windows host's wrapper
ships only in the MSIX/Store packages. The dumprun4 caller is the Android
x86 wrapper's own frame; its `arg3` values and address-space tags are
**Android stand residue, not Windows semantics** (the arg3-trampoline myth
is dead by user ruling).

**THE FUNDAMENTAL CORRECTION (the one that matters most).** Table 24 —
measured on 2026-09-28, a month before — already proved that
`0xb23c691e` (SetPath) and `0xc774d292` (SetID, literally ADISetAndroidID)
answer **-45019 unknownAdiFunction on the Windows build**, that the Android
and Windows opcode sets differ, and that "the Android call order does not
transfer as a sequence". The late-October rounds ignored that proof and
dissected "sorters" and "tail-gates" of bodies that never ran. The same
taint covers `0x716bd86c` (the "transform") and `0x0b2b3196` (the "finish")
— Android opcodes outside the Windows-recognised set. All of it is now
purged from the default chain and kept behind `PERUN_LEGACY_ANDROID=1` for
instrument comparisons only. The lesson is recorded in the skill in caps:
**the old measurements in this file are the highest-authority data in the
project; re-read them before any new dissection.**

**The honest init contract.** The live Call-1's post-packet is
`{ffff4ffb, 00000001, ff..fe}` — and `0xffff4ffb` IS the -45061
"not provisioned" VERDICT WRITTEN INTO THE PACKET: the packet is the
verdict channel, and the live init's honest answer is "call succeeded,
session not provisioned — go provision". The V1-header init reproduces
exactly that (rc=0, `{ffff4ffb, 1, 0, 0}`); the V2-live-nonce runs were
a deeper route the live wrapper never took as Call-1. The honest Windows
chain therefore runs the V1 init.

**The honest Windows canon (the pipeline's default today).** With the
Android opcodes gone, the chain is:

    [net]      GSA lookup + start (a fresh SPIM for THIS machine;
               PERUN_NET=0 disables)
    -> cvu8io98wun (the path export — the Windows way to set the path)
    -> init (0xb0eda7af)          rc=0  (the honest 'not provisioned')
    -> Configuration (0xcfe0b46a) -45020 (the body runs; the gate)
    -> OTP (0x3e58e7f9)           rc=0

measured clean on the first run (`pipe_canon3.log`: net 347 B spim, cvu 0,
init 0, cfg -45020, otp 0). The remaining honest barrier is ONE call —
Configuration at -45020 — and the adjacent unexplored surface is the
recognised-but-never-tried pair `0x632b8d6e` (GetIDMSRouting) and
`0x85fe63b0` (SetIDMSRouting): the Windows SetID-analog likely lives there.

#### The Android lane as an instrument (2026-10-14)

The x86_64 stand was re-armed cold (fresh identity, fresh cache) with the pointer-swap dumper attached: **the full cold canon captured** (`init → SetPath → SetID#1 (4-hex fail) → SetID#2 (16-hex accept) → init → transform → finish → init → cfg → OTP×2`; CPIM 276 B; PROVISIONING COMPLETE; live `X-Apple-I-MD/I-MD-M`), with the new identity `1AB52B7E-…` generated in-run. A warm `adi.pb` answers without transform and without the network — the warm canon is `C1 → SetPath → SetID×2 → C5 → cfg → OTP×2`. The CPIM output contract held on the second session (`0x114` at `arg1+0x54`, the pointer at `arg1+0x80`, blob `{hdr=5,…}`; `X-Apple-I-MD` = the `{hdr=5, 0x10, 16 B random}` family). The lane stays a **measurement instrument** — the deliverable remains Windows-native, and no Android artifact feeds the final headers.
 

#### Planter trace lifecycle fix verified (2026-11-04)

The first trace after commit `76f6d1aa6cfedcf0552f306019b2acf50e5c8520` empirically confirms that the v31 lifecycle correction no longer terminates the inferior at the first valid mixer-read. The redacted report is `research-runs/planter-trace-41865454992.md`; source revision `76f6d1a`.

**Coverage and slot identity.** All 16 mixer-read breakpoints were installed and reached. The report contains 160 samples (10 operand observations at each of 16 sites), with zero breakpoint-installation or callback errors. During the mixer-read phase, the `[RBP-0x30]` slot pointed to the same 0x2700-byte mapped object on every sample: pointer transitions = 0; slot = `source+0x20` = writer-base candidate on the first and last sample. The earlier source-slot store snapshot did *not* yet equal `source+0x20`; the equality is established by the first mixer-read and remains stable through the last. Do not collapse those two phases into a claim that the slot was correct from its initial store.

**Permutation regions.** The five measured windows at `0x0D60`, `0x1A00`, `0x2460`, `0x1390`, and `0x1F30` are all 256/256 permutations in the slot-anchored final object. The byte-aligned census of the full 0x2700-byte object finds seven permutation windows: `0x0C50`, `0x0D60`, `0x1280`, `0x1390`, `0x1A00`, `0x1F30`, and `0x2460`. This is an observed census for this run, not proof that every region is a semantic lookup table or that its construction is independent of session input.

**External zone lookup.** Four mixer-read sites access `libCoreADI.so+0x24070` through the masked module-relative operand `r14+rax-0x6da8b117`; the other twelve sites read the planter object. The runtime region is 0x300 bytes. Its first 256-byte lookup table matches exactly the 256-byte window at offset `0x8e` in the baked `fam4_zone.bin` (`256/256` equal bytes); the complete 0x300-byte regions do not match. Runtime-region SHA-256: `61f0336ab04a61f1f80a207ee98981cef7cad042231cc3fc1bdf27d6ef0d0f8c`; table SHA-256: `2c7288c1e94fa04ff724ae26eb3cd3bb7950df9b8701cf1bf3be12559625d457`.

**Writer evidence and harness.** Direct writer callbacks recorded 256/256 distinct indices for each of fam2 (`+0x1A00`), fam3 (`+0x2460`), fam4 (`+0x1390`), and fifth (`+0x1F30`), with writer base consistently `source+0x20`; sample errors were zero. The three sparse-tail hardware probes each observed one write. Both the non-GDB control and GDB harness exited 0; the non-GDB control and trace-only `ProvisioningStart` returned `rc=0, cpim_len=276`. No signal-stop location was captured. These results validate the instrumentation path, not autonomous CPIM generation.

**Remaining boundary.** The report establishes stable object identity and complete mixer-read coverage, but it does not derive the session-dependent initialization of the 0x2700-byte object from raw SPIM plus identity. The full-memory signature scan was not recorded. The Rust implementation still cannot be called autonomous on the strength of this run.

**Metadata correction.** The run's manifest labelled the tracer `v30` even though the lifecycle change is the documented v31 behavior. The manifest version is corrected to `v31` in the follow-up source commit; historical run 41865454992 remains labelled as originally emitted.


#### Frame-slot pointer transition evidence (2026-11-04, run 41871439693)

Tracer v33 successfully installed the dedicated hardware write watchpoint on the 8-byte `[RBP-0x30]` qword. The live GDB harness recorded **six writes** to this slot. Those writes produced **five distinct post-write instruction-pointer RVAs**: `0x9159c`, `0x91c4d`, `0xa1510`, `0xa4737`, and `0xdd659` (one of the RVAs was observed more than once).

Across those six events, exactly one new slot value equalled `source+0x20`; exactly one new value also passed the readable-RW-span check for `0x2700` bytes. The initial value sampled at the source-slot breakpoint did not equal `source+0x20`. At all 160 subsequent mixer-read samples, the slot equalled `source+0x20` and remained unchanged. This bridges the mutable frame-slot phase to the stable planter object with direct hardware write observation.

The reported RVAs are **post-write stop PCs**, not yet asserted to be the store instructions themselves. The v33 public report retained only the event count and distinct RVAs; the per-event CSV stayed on the ephemeral runner and was not published. Consequently, the order and old/new source-relative deltas for the six writes cannot be reconstructed from the public report. The next report-builder revision adds a redacted per-event table containing only post-write RVA, old/new source-relative offsets, equality with `source+0x20`, mapped-span status, and value-change status. Absolute pointers and raw memory remain excluded.

The same run completed successfully: 160 mixer-read samples, no breakpoint or callback errors, all five tracked windows were 256/256 permutations, the native control exited 0, and trace-only `ProvisioningStart` returned `rc=0, cpim_len=276`. No signal-stop location or autonomous Rust CPIM generation was demonstrated.


#### Planter trace run 41873098972 — event-level slot capture and object structure (2026-11-04)

Run 41873098972 completed successfully on source revision `4a5ff9b2a84d4b5505943ca380b96cf45a046029`. The workflow validated the tracer and Rust core, installed the Android x86_64 system image and NDK, completed the GDB trace, built the redacted report, and committed it as `e4c85dc3069cd15d234b091942ec64a1ab52ab63`. Harness/GDB exit code was 0; no breakpoint installation, watchpoint setup, or callback errors were reported.

**Frame-slot event interpretation.** The hardware watchpoint observed six writes to the same absolute stack address. The first observed write (PC-after RVA `0xdd659`) changed its qword to exactly `source+0x20`; that value also passed the mapped 0x2700-byte span check. This is the one event that establishes the wanted planter anchor. The five later writes at PC-after RVAs `0x9159c`, `0xa1510`, `0xa4737`, `0x91c4d`, and `0xa1510` changed the same watched address to values that did not map as a 0x2700-byte span. Their enormous arithmetic differences from source must not be interpreted as valid pointer transitions. The watchpoint monitors a fixed stack address, not the lifetime of a C local; the later hits are consistent with that stack slot being reused after the original frame-local value ceased to be live. This reuse explanation is plausible but is not yet proven by a frame-lifetime trace. The recorded PC values are post-write stop PCs, not necessarily the store instruction RVAs.

The initial qword at the source-slot breakpoint did not equal `source+0x20`. At all 160 later mixer-read samples, the live slot did equal `source+0x20` and remained stable; the 0x2700-byte span remained mapped. The next tracer revision therefore disables this watchpoint immediately after the first successful `source+0x20` observation and suppresses source-relative values farther than 1 MiB from the source. This prevents later stack reuse and arbitrary qword contents from being presented as pointer transitions.

**Object structure.** The run captured 33 mapped candidate snapshots (each 9984 bytes) and 64 independent writer-window snapshots. The early base-load snapshot did not contain the final lookup permutations (unique-byte counts for fam1/fam2/fam4 were 1/256 and fam3 was 9/256), while snapshots anchored at the mixer slot contained complete 256/256 permutations for the tracked windows. The full-object census found seven byte-aligned 256-byte permutation windows at offsets `0x0c50`, `0x0d60`, `0x1280`, `0x1390`, `0x1a00`, `0x1f30`, and `0x2460`.

Direct writer callbacks covered 256 distinct indices each for fam2 (`+0x1a00`), fam3 (`+0x2460`), fam4 (`+0x1390`), and fifth (`+0x1f30`); callback samples had zero errors. The two fam1 writer sites together recorded only eight hits, so fam1 writer coverage is still incomplete. Across 16 mixer read sites, 12 sites read from planter offsets `+0x0d60`, `+0x1a00`, and `+0x2460`; four sites read a separate mapped table at `libCoreADI.so+0x24070` (10 samples per site). Its first 256 bytes match `fam4_zone.bin` exactly at file offset `+0x8e`; no exact 256-byte match was found for fam1/fam2/fam3 zone data.

**Provisioning boundary.** Live Apple SPIM decoded to 347 bytes. The native non-GDB control and trace-only `ProvisioningStart` both exited successfully, with `rc=0` and `cpim_len=276`; HTTP responses were 200/200. These are useful harness and reference observations, not proof that Rust can derive the complete planter or CPIM from fresh SPIM plus identity. Autonomous generation remains unresolved.


#### Planter trace run 41884513773 and deterministic-input probes (2026-11-04)

Run 41884513773 (trace #77) and the parallel lean CI gate both completed successfully. The source changes added five GDB probe scripts: planter-input pinning, clock/random API observation, time freezing, time/RDTSC freezing, and slot-origin tracing. At that point CI had only syntax-checked those scripts with `py_compile`; it had **not** executed them, so their hypotheses were unverified.

The trace report again found seven byte-aligned 256-byte permutation windows and 160 stable mixer-read samples. However, permutation cycle topology differed from run 41875845927 across multiple windows (for example, `0x0C50` changed from eight cycles to six, and `0x2460` from fourteen cycles to two). This confirms that the table contents are not invariant across the two observed runs. The public reports do not expose SPIM bytes or a cryptographic equality check for SPIM/identity, so this difference alone cannot identify the varying input or prove that those two runs had identical inputs. The runtime family-4 zone table remained byte-identical to the baked `fam4_zone.bin` window at `+0x8e`.

**Probe-script audit.** The original `time_freeze_gdb.py` and `rdtsc_freeze_gdb.py` wrote a constant `timeval` at the entry breakpoint but then returned `False` without advancing the stack or program counter. That allowed the real Bionic `gettimeofday` implementation to execute and overwrite the supposedly frozen value. Such a run did not actually freeze `gettimeofday`. The scripts now emulate a successful function return: write the fixed `timeval`, set `RAX=0`, pop the return address from `[RSP]`, and resume at that address. The RDTSC handler now sets the architectural `EAX/EDX` result and advances past the two-byte instruction. A duplicate `open` probe that treated `RSI` (the flags argument) as a pathname pointer was also removed.

**Next causal test.** The harness now has opt-in `ADI_SPIM_OUT` and `ADI_CPIM_OUT` captures using mode-0600 files. The workflow will take one live SPIM plus identity/state seed, restore that same seed before every offline run, compare two ordinary CPIM outputs, then compare two outputs with `gettimeofday` and three confirmed RDTSC sites frozen. Only byte lengths, equality booleans, hit counts, and process exit codes will be committed; SPIM, CPIM, identity, hashes, memory dumps, and raw logs remain private to the ephemeral runner. This isolates the time/counter hypothesis from online SPIM variability while deliberately leaving other entropy channels unmodified.


#### Fixed-input determinism probe and trace-launch correction (2026-11-04; run 41888837019)

Run 41888837019 (trace workflow run #78) completed with workflow conclusion `success`; the parallel workspace CI run 41888837092 also passed `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`. The trace job's Python validation passed 32 tests, and its `perun-adi-core` compile/tests passed.

**Fixed-input CPIM comparison.** The workflow saved one live SPIM input (347 bytes) and replayed it offline four times while restoring the same 16-byte `adi_identifier` and `adi-data` directory seed before each process. All four harness processes exited 0 and returned CPIM buffers of 276 bytes. However, the two ordinary CPIM outputs were not byte-identical, and the two nominally frozen outputs were also not byte-identical. The frozen run log recorded one intercepted `gettimeofday` call but **zero RDTSC breakpoint hits**. Therefore this experiment demonstrates output variation under a fixed SPIM/identity/state seed, but it does **not** establish that time or RDTSC causes that variation. Other entropy inputs, hidden mutable state outside the restored directory, or incomplete interception remain possible.

**Important test limitation.** The original frozen probe wrote a fixed timeval but then allowed Bionic's real `gettimeofday` body to run, overwriting the value. That was corrected in the source commit preceding this run by emulating a successful return (write the timeval, set `RAX=0`, pop the return address, resume at the caller). That implementation received syntax/static regression coverage, but runtime interception is only partially evidenced: the one observed call hit the new return path, while no RDTSC site was reached. The RDTSC part remains unverified.

**Why the regular trace was absent.** The report for run 41888837019 says `Trace directory created: no`. The frozen offline probe changed `GDB_SCRIPT` to `rdtsc_freeze_gdb.py`; after those probes the workflow restored the input/state variables but forgot to restore `GDB_SCRIPT`. Consequently, the subsequent command labelled as the standard GDB trace still ran the deterministic-input probe script, not `planter_trace_gdb.py`. Its exit code 0 is not a successful planter trace and must not be counted as one. The workflow now explicitly restores `GDB_SCRIPT=tools/planter_trace_gdb.py` before the standard trace invocation, with a regression test enforcing the ordering. A follow-up run is required to regain full planter-trace coverage.

Raw SPIM, CPIM, identity, `adi-data`, hashes, and private GDB logs were not committed; the public report contains only input/output lengths, equality booleans, hit counts, and exit codes.

#### Restored planter trace and slot-anchored object observations (2026-11-04; run 41890586602)

The follow-up trace workflow (#79) completed successfully after the prior `GDB_SCRIPT` restoration fix. The report confirms that the full planter trace directory was created (tracer v33), the GDB harness exited 0, and no breakpoint-installation, watchpoint-setup, or watchpoint-callback errors were recorded. The trace job's Python validation passed 33 tests, including `test_standard_trace_restores_full_planter_gdb_script`; the `perun-adi-core` compile and library tests passed. The parallel lean CI gate (#3) also passed workspace Clippy and tests. The workflow log explicitly shows `planter_trace_gdb.py` restored before the regular trace invocation. The run's redacted report is `research-runs/planter-trace-41890586602.md`.

**Slot lifecycle.** The source+0x20 span was mapped before the transform, but the first source-slot-store sample did not yet equal source+0x20. The frame-slot hardware watchpoint subsequently observed one write whose new value was exactly source+0x20 (post-write stop RVA `0xdd659`; this is a post-write PC, not a claim about the store instruction's own RVA). At all 160 later mixer-read samples, the slot remained equal to source+0x20, and the 0x2700-byte span remained mapped. This establishes a later pointer transition and stable use at mixer-read time; it does not establish that the pointer was already installed at the earlier source-slot-store breakpoint.

**Permutation observations.** Across 160 mixer-read samples, all five tracked windows (fam1, fam2, fam3, fam4, fifth_1f30) ended with 256/256 unique bytes and passed the permutation check. The full 0x2700-byte object census identified eight byte-aligned 256-byte permutation windows at offsets `0x0c50`, `0x0d60`, `0x1280`, `0x1390`, `0x19ff`, `0x1a00`, `0x1f30`, and `0x2460`. **Counting caveat:** the windows at `0x19ff` and `0x1a00` overlap by 255 of their 256 bytes. They are two windows satisfying the permutation predicate, not evidence for two independent 256-byte tables. The early base-load snapshot did not yet contain the final lookup permutations (fam1/fam2/fam4 had 1/256 unique values and fam3 had 9/256); the later mixer-slot snapshots did.

**Writer coverage.** Direct writer callbacks covered all 256 distinct indices for fam2 (`+0x1a00`), fam3 (`+0x2460`), fam4 (`+0x1390`), and fifth (`+0x1f30`), with zero callback sample errors. The two fam1 writer sites recorded only four hits each (eight total), so fam1's direct writer coverage remains incomplete. The report also records independently confirmed byte stores to the fam3 window at RVA `0xe25c2` and fam4 window at `0xe26aa`; watchpoint post-write PCs must not be conflated with store instruction addresses.

**Mixer reads and zone data.** Sixteen mixer-read sites were sampled (10 operands per site). Twelve sites read planter-resident lookup windows at offsets `+0x0d60`, `+0x1a00`, and `+0x2460`; four sites read an external mapped table at `libCoreADI.so+0x24070`. The first 256 bytes of that runtime table match `fam4_zone.bin` exactly at file offset `+0x8e`; no exact 256-byte match was found for the corresponding fam1/fam2/fam3 zone data. The final 0x2700-byte snapshot passed the existing four-permutation signature check. The full-memory signature scan did not run or did not record a result, and no signal-stop location was captured.

**Provisioning and fixed-input comparison.** The live Apple response again yielded a 347-byte decoded SPIM. The native control exited 0; trace-only `ProvisioningStart` returned `rc=0` with `cpim_len=276`; observed HTTP responses were 200/200 and no fatal provisioning classification was recorded. These remain native reference/harness results, not autonomous Rust parity.

The repeated offline probe restored the same saved SPIM, device identity, and `adi-data` seed before two baseline and two nominally frozen processes. All four exited 0 and produced 276-byte CPIM buffers, but neither baseline pair nor frozen pair was byte-identical. The measured frozen run recorded one `gettimeofday` interception and **zero RDTSC bypasses**. Thus the output variation persists under the stated fixed-input/state replay, but the run did not establish a complete time/counter freeze and does not identify the source of nondeterminism. In particular, it does not support attributing the difference to RDTSC; the relevant instruction sites were not reached. Other entropy channels, un-restored state, or inputs not represented by the seed remain possible.

Raw SPIM/CPIM, identity, state directories, hashes, memory bytes, register snapshots, and private GDB logs remain uncommitted. None of these observations proves that Rust can yet derive fresh SPIM plus identity into a matching CPIM.

#### Fam1 candidate-site probe (2026-11-04; trace run 41899617876 / #82)

The earlier reports exposed only eight direct hits across the two known fam1-adjacent sites `0xFB05B` and `0xFB075` (four each), leaving the 256-byte `+0x0D60` window's generation path unexplained. A stale exploratory script had nominated `vdfut768ig+0xE2441` as another fam1 writer, but that script was not part of the live workflow and its breakpoint-installation lifecycle was unsafe to reuse unchanged.

A bounded, read-only observer was added to the normal v33 tracer. It is installed only if GDB's two-instruction decode beginning at the known `+0xE243D` boundary confirms that the next instruction begins exactly at `+0xE2441`. The callback does not change registers or memory, does not single-step or resume the inferior itself, and is capped at 1024 hits. It writes a private per-run CSV; the committed report exposes only per-opcode counts and source-relative offsets. No absolute process addresses, raw bytes, identity, SPIM/CPIM, or private trace logs are published.

**Trace #80 limitation.** The first run with the observer source (#80, source revision `736c3dce`) completed the ordinary planter trace successfully, but its report says the candidate boundary was not verified and no candidate events were captured. Post-run inspection found that the new disassembly regexes were double-escaped, so they did not parse GDB's normal output. This is a tooling defect, not evidence that the candidate instruction was unreachable.

**Trace #81 limitation.** The first regex correction was followed by a regression test whose own ordinary-string escaping was wrong; it rejected the corrected single-backslash pattern. Trace #81 failed in the validation step before GDB or the native harness ran. The test was corrected using raw Python strings. No trace result is attributed to #81.

**Trace #82 result.** The corrected run completed successfully: the full trace directory was created, the harness/GDB exit code was 0, the candidate instruction boundary was verified, and the candidate breakpoint recorded 256 callbacks under target opcode `0x716bd86c`. All 256 callbacks had a memory destination operand, and its resolved source-anchored offset fell within fam1 window `+0x0D60..+0x0E5F`; distinct calculated indices covered `0x00..0xFF` with zero callback errors. The existing direct writer sites `0xFB05B`/`0xFB075` still reported only four hits each. The parallel CI #7 passed workspace Clippy and tests; trace validation passed all 36 Python tests and `perun-adi-core` compile/library tests.

**Interpretation boundary.** The report's “memory destination” metric means the parser saw a memory operand in the destination position; it is not, by itself, a decoded write-semantics classification. The observer also recorded instruction mnemonics in its private CSV, but the redacted public report does not include a mnemonic histogram or whitelist of store operations. Therefore this run establishes a target-opcode instruction site that executes across all 256 fam1-relative indices with a memory destination; it strongly identifies the missing fam1 path, but the public evidence is not yet sufficient to certify that every callback is an actual byte store. The next bounded step should expose a safe mnemonic/operation-class histogram (and, where possible, validate operand width) without publishing raw instructions, addresses, or bytes. Do not yet claim fam1's writer algorithm is fully reverse-engineered.

Native reference behavior remains unchanged: the live control produced a 347-byte SPIM and trace-only `ProvisioningStart` returned `rc=0`, `cpim_len=276`. The four-run fixed-input replay again showed unequal baseline and frozen CPIM pairs, one `gettimeofday` interception, and zero RDTSC bypasses. Thus the source of CPIM variation remains unknown and these native results are not Rust parity.

The redacted run report is `research-runs/planter-trace-41899617876.md`. Autonomous fresh-SPIM/identity-to-CPIM generation and finishProvisioning/OTP parity remain unproven.

#### Fam1 byte-writer semantic confirmation (2026-11-06; trace run 42211855394 / #84)

Trace #83 (run 42211390701) did not reach GDB: the Python validation stage rejected a stale test assertion that still expected the former report column `Distinct fam1 indices` after the report schema had been changed to `Distinct byte-write indices`. The trace report correctly records `Harness/GDB exit code: not-started` and no trace directory. This was a test-contract failure, not a CoreADI/runtime result. The parallel CI run #9 completed successfully; the trace workflow did not execute its native harness.

The follow-up patch removed regular-expression parsing of instruction prefixes and added `parse_intel_mnemonic_operands()` in `tools/planter_access.py`. It strips `lock`/`rep`-family prefixes via tokenization, with unit coverage for a plain `mov`, `lock cmpxchg`, and a prefix-only input. The stale report expectation was updated. A conservative explicit-memory-destination classifier now distinguishes known destination-writing mnemonics, known source/compare-only mnemonics, and unknown semantics. It deliberately does not turn an unknown instruction into a presumed write.

**Trace #84 result.** Run 42211855394 completed successfully with the full v33 trace directory, harness/GDB exit code 0, and an automatically committed redacted report. The `0xE2441` instruction boundary was again verified by decoding from the known `0xE243D` boundary. For target opcode `0x716bd86c`, the candidate site produced:

| Evidence | Result |
|---|---:|
| Instruction callbacks | 256 |
| Mnemonic | `mov` |
| Explicit destination width | 1 byte |
| Destination semantics | writes-memory-destination |
| Source-anchored fam1 byte-write hits | 256 |
| Distinct fam1 indices | 256 |
| Index range | `0x00..0xFF` |
| Callback errors | 0 |

All 256 callbacks therefore correspond to the same decoded `mov` instruction form with a one-byte memory destination, and the resolved destination offsets cover the entire fam1 window `+0x0D60..+0x0E5F`. This closes the previous ambiguity: `0xE2441` is a confirmed byte-writer site for fam1, not merely an instruction with an incidental memory operand. The old direct sites `0xFB05B`/`0xFB075` remain only four hits apiece and are not the complete path.

**What is and is not solved.** The fam1 write site and full index coverage are now established. The byte-generation formula is not yet reconstructed: the redacted report does not expose source-register values, intermediate arithmetic inputs, or written bytes, and none of those values should be added to the public report. The next technical step should capture the candidate instruction's source operand and relevant register/dataflow state privately on the ephemeral runner, then publish only validated formula/coverage conclusions and non-sensitive aggregates. Do not infer the output-byte formula from the index coverage alone.

**Validation.** Trace #84 passed Python tooling validation, `perun-adi-core` compile/library tests, GDB/native execution, and redacted report generation. Parallel CI #10 passed workspace Clippy and the full workspace test suite. The report is `research-runs/planter-trace-42211855394.md`.

Native reference behavior again produced a 347-byte decoded SPIM; trace-only `ProvisioningStart` returned `rc=0` and `cpim_len=276`. The fixed-input CPIM probe remains inconclusive: baseline outputs differ, nominally frozen outputs also differ, the frozen run recorded one `gettimeofday` interception and zero RDTSC bypasses. This does not identify the source of CPIM variation and does not prove autonomous Rust parity. Fresh-SPIM/identity-to-CPIM derivation and finishProvisioning/OTP parity remain open.

#### Fam1 source-operand/dataflow probe design (2026-11-06)

Following the confirmed `mov r/m8, r8` writer at `vdfut768ig+0xE2441`, the next probe extends the private candidate CSV with the source operand/register value, the full GPR snapshot, and selected frame-state words at each fam1 byte write. The values remain only on the ephemeral Actions runner and are not committed or printed in callback logs. The redacted report may publish source-register identity, cardinality/permutation statistics, and exact byte identities only if they hold over every captured row. No raw source bytes, register values, pointers, memory dumps, or identity material are emitted.

The relation scan is intentionally narrow and falsifiable: exact affine relations over a byte and exact pairwise xor/add/sub/reverse-subtract/multiply identities across all captured rows. Failure to find one does not prove the transformation is more complex; it only bounds this first candidate scan. The next run is required before any formula conclusion is recorded.

#### Fam1 source-byte capture and first dataflow scan (2026-11-06; trace run 42229838856 / #87)

The first source-dataflow instrumentation was added after #84 had established `mov [fam1+index], r10b` for all 256 indices. Trace #85 (run 42228671376, source revision `d08808de`) reached report generation but failed because the embedded report script had not imported `infer_byte_relations`. Trace #86 (run 42229283959, source revision `53d67809`) also reached report generation and failed with `NameError: byte_write_rows is not defined`: the report assumed at least one candidate row existed and initialized the collection only inside a group loop. A code audit before #87 also found that the optional frame-slot reader had been scoped to a different watchpoint callback; it was moved into `Fam1CandidateBP.stop()` so each slot read is independently guarded and cannot discard the candidate event.

**Trace #87 result.** The corrected observer captured 256 candidate events under target opcode `0x716bd86c`, with `mov`, one-byte destination, source operand `r10b`, source GPR `r10`, and zero candidate callback errors. The captured source-byte values have 256 unique values across 256 writes (a byte permutation). The public report also records that the first exact-relation scan found no affine or pairwise `xor/add/sub/reverse-subtract/multiply` relation across the low bytes of the captured index, GPRs, and selected frame-state words. Raw values, GPR snapshots, state words, and CSV data remain private and were not committed.

**Interpretation.** `r10b` is a full 256-value permutation at the write point, but the tested low-byte relation family does not expose its derivation. This does not imply that the operation has no simple formula: upper byte lanes of registers, memory-loaded operands, carry/flag dependencies, nonlinear instruction chains, or state held outside the sampled registers remain untested. The next scan expands to all captured GPR/frame-state byte lanes and excludes address-base/index registers from the candidate value predictors, so it does not mistake address calculation for value generation.

Trace #87 completed successfully; the parallel CI #14 passed. The redacted report is `research-runs/planter-trace-42229838856.md`. The full native reference still produced 347-byte SPIM and a 276-byte CPIM result; fixed-input CPIM determinism remains inconclusive as previously recorded.

#### Trace #88 validation-only failure (2026-11-06; run 42231522493)

Trace #88 did not reach the native/GDB stage. One newly added source-text regression assertion expected the literal substring `reg_ + name`, while the actual workflow builds register field names using the Python expression `"reg_" + name for name in ...`. All other 46 tests passed. This is a test expectation mismatch, not a failure of the byte-lane relation scan or a CoreADI/runtime observation. The assertion is corrected to match the actual source expression; no result is attributed to #88.

#### Trace #89 report-generation failure (2026-11-06; run 42232193004)

The native control and GDB capture stage completed with recorded harness/GDB exit code 0, but the workflow failed while building the redacted report. The expanded byte-lane predictor expression attempted `source_registers | address_registers`, where `source_registers` was a list and `address_registers` was a set, producing `TypeError: unsupported operand type(s) for |: 'list' and 'set'`. The report was not committed, and the ephemeral per-run register capture was not retained as a usable result. No source-byte relation conclusion is attributed to #89. The parallel CI #16 passed.

The fix moves predictor selection into the typed helper `select_byte_lane_predictor_keys()`. It excludes every byte lane of address base/index registers, excludes only byte lane zero of the source GPR (to avoid the tautology `target == source_gpr_b0`), and retains the source GPR's higher byte lanes as potential predictors. This is materially important: excluding the entire source GPR would also discard its upper lanes, one of the plausible inputs the expanded scan is meant to test. Unit tests cover address-register exclusion, source low-lane exclusion, retention of source upper lanes, and the report's use of the helper. Trace #89's native/GDB run is not used as algorithm evidence because its report-generation failure prevented a trustworthy published summary.


#### Fam1 full-byte-lane predictor scan (2026-11-07; trace run 42354037493 / #90)

Trace #90 ran against source revision `2a2cb4557ef5a35718d52684f82273d9d077fa1f` and completed successfully. Its redacted report was committed automatically as `research-runs/planter-trace-42354037493.md`; the parallel workspace CI #17 also passed. The candidate instruction boundary at `+0xE2441` was verified. Under target opcode `0x716bd86c`, the observer recorded 256 successful one-byte `mov` writes, covering all 256 fam1 indices (`0x00..0xFF)); the source operand was `r10b`, and its 256 observed source-byte values were all unique.

The predictor scan was corrected after #89's report-generation failure. `select_byte_lane_predictor_keys()` excludes all byte lanes of address base/index registers, excludes only the source register's low byte (which would trivially equal the target), and retains the source register's upper byte lanes. It scans all eight byte lanes of captured GPRs, four available lanes of `state_38`, and the selected frame-state/counter values. Across the complete 256-row sample, it found no exact affine single-byte relation and no exact pairwise `xor`, `add`, `sub`, reverse-subtract, or multiply identity among the eligible byte lanes and index.

This is a negative result with a sharply bounded scope, not evidence that `r10b` has no simple derivation. The observer samples the machine state at the store, after upstream computation has already occurred; it does not identify the last instruction that defined `r10b`, memory-loaded operands that fed it, or earlier flag/carry dependencies. The next probe should trace the producer/dataflow of `r10b` before `+0xE2441` and preserve raw traces only in ephemeral runner storage. Public output should remain limited to instruction-relative locations, verified dependency summaries, and aggregate validation; no raw register/source bytes, pointers, identity, SPIM/CPIM, or private GDB log should be published.

The native reference still decoded a 347-byte SPIM and reached trace-only `ProvisioningStart` with `rc=0` and `cpim_len=276`. That validates the reference path only. Autonomous Rust derivation from fresh SPIM plus identity, successful Rust-side finishProvisioning/OTP, and cross-session parity remain unproven.


#### Fam1 producer reverse-execution probe (2026-11-07; implementation)

The next diagnostic is a bounded GDB Process Record & Replay probe for the source byte at the confirmed `mov [fam1+index], r10b` site. The workflow opts in through `PERUN_RECORD_FAM1=1`. Recording starts at the already established source-slot breakpoint (`+0xDD511`), after source/planter anchors are captured and the existing probes are armed. The history is capped at 500,000 instructions with oldest entries discarded when the cap is reached. At the first verified fam1 write under the target transform opcode, the observer stops, disables other breakpoints, and reverse-steps at most 8,192 instructions until the low byte of `r10` differs from its value at the store. It then forward-steps the candidate producer once to verify that the byte returns to the observed value. The inferior is killed after the diagnostic rather than detached or resumed from a partially reversed state.

Only producer RVA, mnemonic, reverse-step count, status, and the forward-check result are eligible for the redacted report. Raw register values, pointers, source bytes, instruction operands, memory snapshots, SPIM/CPIM, identity material, and GDB logs stay on the ephemeral runner. The recorder may fail on unsupported instructions or incomplete execution history; such failures must be reported as unavailable/error, never as a discovered producer. The probe is deliberately first-hit-only and terminal so that it does not silently change the semantics of the ordinary full trace. No producer result is claimed until the new workflow run completes.


Trace #91 (run 42371934767) and #92 (run 42372025227) did not reach the native/GDB stage. Both failed during Python validation of `tools/planter_trace_gdb.py`: after converting the reverse-probe breakpoint command list to real multiline text, a literal escaped newline remained after the closing triple quote. Python reported `SyntaxError: unexpected character after line continuation character`. No CoreADI execution or record/replay observation occurred in either run. The follow-up correction removes that trailing literal escape and adds a regression assertion that the GDB breakpoint command string contains actual newline boundaries. These runs are tooling-only failures and are not algorithm evidence.


Trace #93 (run 42372190363; source revision `aa4d2b81`) passed syntax compilation but failed two tooling regression tests before the native/GDB stage. The candidate observer test still prohibited any `return True`, although the new reverse-recording path deliberately returns `True` only for the first confirmed fam1 write when recording is active; this is a controlled breakpoint stop, not a register/memory mutation. The workflow restoration test also still expected the old 4-minute harness timeout after the trace budget had been raised to 10 minutes (job cap 15 minutes) to accommodate software recording. Tests are updated to assert the gated first-hit condition and new timeout. The callback now initializes its resolution marker before the guarded sampling block, so an observer exception cannot cause an unbound-local error during dispatch evaluation. #93 produced no native or GDB evidence.


## 2026-11-10 — Explicit Android CPIM provenance boundary

The focused source audit now records the exact inputs consumed by the
Android CPIM assembly in
`research-runs/anisette-input-provenance-audit-2026-11-10.md`.
The previous `SessionInputs` name overstated the role of its fields:
`planter`, `feeds`, and the hard-coded `identity` were not read by
`generate_cpim`; SPIM was used only for a 347-byte length assertion.
The session block and Body B were copied from the reference CPIM, the
depot came from capture tapes, and digest candidate selection was
anchored to the reference CPIM's sums.

The public capture path is now named
`OracleCaptureInputs::from_capture_dir` /
`assemble_cpim_from_oracle_capture`. Deprecated `SessionInputs`,
`from_tapes`, and `generate_cpim` compatibility entry points remain
for downstream source compatibility. This is a provenance/API correction,
not a new autonomous algorithm and not a new live-parity claim.

The separate Windows `chain.rs` path is documented independently:
its measured entry vector is not derived from SPIM, and its default CPIM
uses a reference session constant, zero Body A/digest placeholders (unless
an early drive is supplied), and zero Body B. It must not be counted as
Android SPIM-to-CPIM autonomy.


#### Per-run capture manifest and process-boundary enforcement (2026-11-10)

Added `tools/capture_manifest.py` and its standard-library unit tests. The
planter trace workflow now generates a per-run JSON manifest alongside the
redacted Markdown report. The manifest records SHA-256 fingerprints and
sizes, not raw SPIM/CPIM, device identity, state contents, absolute paths,
or state filenames. Directory fingerprints are deterministic aggregates
over sorted relative paths, file sizes and per-file hashes; symlinks are
counted but not followed.

The manifest keeps three execution groups separate:

1. **Native control:** `fixed-input.spim` and `native-live.cpim` are outputs
   of the same initial non-GDB harness process. The persistent identity and
   post-control state are fingerprinted separately.
2. **Offline fixed-input replays:** four distinct processes consume the
   saved native-control SPIM and restore the captured identity/state seed
   before each run. Their CPIM outputs are fingerprinted individually.
3. **GDB trace:** after the replay stage the workflow unsets
   `ADI_OFFLINE_SPIM`, `ADI_SPIM_OUT` and `ADI_CPIM_OUT`; the GDB harness
   therefore performs a separate live provisioning request. Its source and
   planter snapshots are fingerprinted as GDB-run artifacts and are
   explicitly not paired to the native-control SPIM/CPIM.

This is a provenance ledger, not cryptographic authentication. Matching
hashes prove byte equality only; they do not prove that every tape, state
file and snapshot belongs to a single provisioning session. The manifest
is intended to prevent accidental cross-process pairing and make missing
artifacts explicit. The workflow validates the generator with unit tests
before execution and commits only the redacted manifest, never raw captures.


#### Trace #95: separate-process provenance manifest and first fam1 producer hit (2026-11-10; run 42871602839)

The new per-run manifest and the existing GDB trace workflow both completed successfully. The manifest is committed as
`research-runs/capture-manifest-42871602839.json`; the redacted trace report is
`research-runs/planter-trace-42871602839.md`.

The initial non-GDB control exited 0 and captured a 347-byte SPIM and a 276-byte CPIM in the same process. The four offline replays each exited 0 and emitted a 276-byte CPIM. Baseline outputs were unequal; frozen outputs were also unequal. The frozen run recorded one `gettimeofday` interception and zero RDTSC bypasses, so the replay does not identify the source of CPIM variation.

The later GDB run is explicitly a separate provisioning process: the workflow unsets `ADI_OFFLINE_SPIM`, `ADI_SPIM_OUT` and `ADI_CPIM_OUT` before launching it, so it obtains a new network SPIM. Its report records HTTP 200 for lookup and start, SPIM length 347, and no fatal provisioning classification. It does not record the trace-process `ProvisioningStart` return and does not reach the first mixer-read breakpoint. Its only planter image is the early `planter.at_base_load.bin` candidate; it is not a validated final planter.

**Fam1 producer result.** The reverse-recording probe reached the first confirmed fam1 byte-write event. It located the immediately preceding instruction that changed `r10b` at RVA `0xE2432`, mnemonic `add`, after five reverse steps; executing that instruction once restored the byte observed at the writer (`forward_check=yes`). This is a single-hit producer confirmation only. The report does not contain the instruction operands or the upstream input lineage, and it does not establish the formula for all 256 fam1 bytes. The next probe must capture the static operand form and then trace the operand's producer/dataflow; do not promote this to a completed fam1 algorithm.

The run's Python tooling validation, the perun-adi-core compile/library tests, the native control, GDB harness, manifest generation, redacted report generation and report/manifest commit all completed successfully. This does not establish autonomous SPIM-to-CPIM generation or fresh-session acceptance.

#### Fam1 producer probe extension (2026-11-11; instrumentation)

Trace #95 identified the immediate instruction that changed r10b, but
reported only RVA and mnemonic. The next trace now records the static Intel
disassembly token and its destination/source operand spellings, plus canonical
GPR names when either operand is a simple register. These are instruction
metadata, not runtime register contents or effective addresses. The workflow
report carries only those static fields forward.

This is a narrow follow-up: it distinguishes an immediate add from a
register-fed or memory-fed add. It does not yet trace the source operand's
previous writer, prove the complete arithmetic chain, or establish the
256-byte fam1 table. The reverse probe remains one-hit, bounded to 8,192
reverse steps, terminal, and forward-checked. A new trace must complete before
any operand/dataflow conclusion is recorded.

#### Fam1 two-hop reverse lineage probe (2026-11-11; instrumentation)

Trace #96 captured one concrete producer: `add r10b, 0x3b` at RVA
`0xE2432`, confirmed by reverse execution and a successful forward check.
The next tracer revision now verifies the reverse transition back to the
pre-add byte, then continues backwards to find the preceding instruction
that changed `r10b`. It records static instruction/operand metadata for both
stages and separately forward-checks the upstream producer.

The combined reverse budget is capped at 8,192 instructions, including the
rewind. The process still terminates after the first confirmed fam1 store;
the probe does not log runtime register values, pointers or memory contents.
A successful two-hop result would establish only one observed byte's local
dataflow, not the generation formula for all fam1 indices.
#### Trace #97: confirmed two-step fam1 byte transform (2026-11-11; run 42967942135)

The new static-operand probe confirmed two successive instructions for the
single fam1 byte store captured at index 0:

- `xor r10b, 0x6d` at RVA `0xE23C4` (previous producer);
- `add r10b, 0x3b` at RVA `0xE2432` (immediate producer before the store).

Both transitions were reverse-stepped and forward-checked successfully.
For this observed path, the byte passed to the fam1 store is therefore
`((x ^ 0x6d) + 0x3b) mod 256`, where `x` is the byte in r10b before the XOR.
This is a local instruction-chain identity for one captured store, not a
claim that all 256 fam1 entries use the same construction. The trace still
did not reach the first mixer read or produce a final four-window planter.

Trace #97 completed its tooling tests, perun-adi-core tests, native control,
GDB trace, manifest generation, and report commit. The matching CI run also
passed both `cargo clippy` and `cargo test`.

#### Fam1 third-hop producer probe (2026-11-11; instrumentation)

The next probe follows the byte one instruction producer further upstream:
after each producer is forward-checked, it rewinds to the pre-instruction
value and searches for the previous r10b-changing instruction. The chain is
capped at three producer instructions and one shared 8,192 reverse-step
budget. Only static instruction/operand metadata and per-hop checks are
reported; runtime register values and addresses remain excluded.
#### Trace #98: preflight regression failure (2026-11-11; run 42968477574)

Trace #98 did not enter the native-control or GDB stage. The Python tooling
validation stopped on a stale unit-test assertion that expected the old
literal `producer_rva=` log field after the trace output had been generalized
to prefixed per-hop fields (`producer_rva`, `upstream_rva`, `upstream2_rva`).
No reverse-execution, CoreADI or provisioning evidence was generated.

The test is being updated to assert the structured per-hop output and the
fail-closed rewind invariant. A failed rewind must terminate lineage tracing
rather than continuing from an unverified register state.
#### Trace #99: third fam1 producer and report-parser correction (2026-11-11; run 42968754198)

The three-hop reverse probe recorded the following producer chain for the
single observed fam1[0] store:

- `add r10d, 0x6d` at RVA `0xE2366`;
- `xor r10b, 0x6d` at RVA `0xE23C4`;
- `add r10b, 0x3b` at RVA `0xE2432`.

The upstream transitions were forward-checked. The 32-bit `add r10d` also
changes the low byte; for the low-byte lineage its arithmetic is modulo 256,
although it is not a byte-width instruction. This remains one dynamic store
at index 0; no full fam1 table formula or final planter is established.

The generated report initially rendered the first producer as unknown because
the formatter looked up unprefixed keys while the tracer emits `producer_*`.
The RVA was present, and the upstream records were rendered correctly. The
report parser is corrected in the next revision, together with an extension
to four producer hops to continue tracing the pre-`add r10d` value.

#### Trace #101: fourth fam1 producer confirmed (2026-11-11; run 42984986715)

Trace #101 ran against source revision
"bae2d08d087921a814a3c10c89b375d4191ce57d". The corrected report formatter
and four-hop reverse probe completed successfully; the matching CI #39 run
also passed. The report and process-separation manifest are
"research-runs/planter-trace-42984986715.md" and
"research-runs/capture-manifest-42984986715.json".

For the single observed fam1[0] byte-write event, reverse execution
confirmed four successive low-byte producers, each with forward_check=yes:

1. add r10b, 0x63 at RVA 0xE1C87;
2. add r10d, 0x6d at RVA 0xE2366;
3. xor r10b, 0x6d at RVA 0xE23C4;
4. add r10b, 0x3b at RVA 0xE2432.

For the low-byte value only, the first two additions combine modulo 256:
((((x + 0xD0) mod 256) XOR 0x6D) + 0x3B) mod 256. The r10d
instruction remains a 32-bit operation; treating its effect as byte-width
would be incorrect even though its low-byte arithmetic is equivalent modulo
256. This is a local chain for one captured store, not a formula for all
256 fam1 entries.

The tracer ended with lineage_status=hop-limit after 431 reverse steps.
That status means the configured four-producer ceiling was reached; it does
not mean the 8,192-instruction reverse budget was exhausted. All four
producers were statically decoded and forward-checked. The next diagnostic
extends the ceiling by one producer to inspect the value entering
add r10b, 0x63.

The wider trace still did not reach the first mixer read, capture a
slot-anchored object, or validate the final four-permutation planter. The
only mapped 0x2700-byte candidate was the early base-load snapshot; its
fam1 region had 1/256 unique bytes, and the fam1 writer probe still saw one
write at index 0. The native control exited 0 with 347-byte SPIM and
276-byte CPIM, but fixed-input baseline and frozen replay pairs were both
unequal; the frozen replay recorded one gettimeofday interception and zero
RDTSC bypasses. The GDB observations belong to a separate live provisioning
process, not the native-control SPIM/CPIM session. None of this establishes
autonomous SPIM-to-CPIM generation or fresh-session acceptance.


#### Trace #102: stale regression assertion stopped preflight (2026-11-11; run 42987389934)

Trace #102 did not reach native control, Android runtime setup, or GDB.
Python tooling validation passed syntax compilation and the capture-manifest
tests, then failed one Fam1 reverse-probe unit test. The test still asserted
the former inline conditional prefix expression after the implementation
was changed to the indexed five-entry `record_prefixes` tuple. The other
51 tests in `tools.test_planter_trace` passed. No CoreADI execution,
reverse-execution result, or provisioning observation is attributed to #102.
The assertion is corrected to require the shared prefix tuple and reject the
obsolete expression. The generated report and manifest explicitly record
that no trace directory was created and GDB was unavailable.


#### Trace #103: fifth fam1 producer exposes an RSI-byte dependency (2026-11-11; run 42987702439)

Trace #103 ran against source revision
001be17d1e78565a26faaf69b4a8c110bbc60f22. Both the research CI and the
specialized trace workflow completed successfully. The redacted report and
manifest are
research-runs/planter-trace-42987702439.md and
research-runs/capture-manifest-42987702439.json.

The single observed fam1[0] store now has five successive confirmed r10b
producers, all with successful forward checks:

1. add r10b, 0x63 at RVA 0xE1C87;
2. add r10d, 0x6d at RVA 0xE2366;
3. xor r10b, 0x6d at RVA 0xE23C4;
4. add r10b, 0x3b at RVA 0xE2432;
5. sub r10b, sil at RVA 0xE1BDB.

In execution order, the newly extended byte relation is
((((((x - s + 0xD0) mod 256) XOR 0x6D) + 0x3B) mod 256), where x is
r10b before the SUB and s is SIL at that instruction. The SUB's source
operand is the low byte of RSI. This is a concrete register dependency,
not yet an explanation of how RSI/SIL is produced and not a complete fam1
table formula.

The fifth producer was found after the tracer ceiling was extended to five;
lineage_status remained hop-limit because that run did not yet follow SIL's
own dataflow. The next probe rewinds across the confirmed SUB, verifies the
r10b rewind, then searches backward for the last instruction changing RSI's
low byte and forward-checks that instruction. It reports only static
instruction metadata and aggregate step counts.

All other main-trace limits remain: one fam1 write at index 0, one early
base-load planter candidate, no slot-anchored/final planter, no first mixer
read, and no dynamic mixer memory operands. The native control reached
ProvisioningStart with rc=0 and cpim_len=276 from a 347-byte SPIM. Baseline
and frozen fixed-input CPIM pairs remained unequal; the GDB live trace is a
separate provisioning process. No autonomous SPIM-to-CPIM or fresh-session
parity is established.


#### Trace #104: SIL report-field test used a non-literal generated key (2026-11-11; run 42988990813)

Trace #104 did not enter native control or GDB. Tooling validation failed
one new assertion in the reverse-probe test: it searched for the literal
string sil_producer_instruction, while the implementation emits that key
from the prefix sil_producer_ and a static tuple of field names. The other
51 tests in tools.test_planter_trace passed. No RSI/SIL or CoreADI runtime
observation is attributed to #104. The test is corrected to verify the
dynamic prefix plus the tuple containing instruction, and to leave the
implementation's field-generation approach intact.


#### Trace #105: SIL producer confirmed (2026-11-11; run 42989210112)

Trace #105 ran against source revision
cfea74b66c161f4a1dc78bb20f82c6615ec41789. The specialized trace and
matching CI run completed successfully. Tooling validation,
perun-adi-core tests, cargo clippy and cargo test all passed. The redacted
report and manifest are
research-runs/planter-trace-42989210112.md and
research-runs/capture-manifest-42989210112.json.

For the same single observed fam1[0] store, the tracer found the producer
of the SIL source byte used by sub r10b,sil: add sil,0x1e at RVA 0xE1BD3.
The reverse probe rewound across the SUB, verified the r10b rewind, found
the instruction that changes RSI's low byte, and forward-checked it.
The SIL lineage status is producer-found; the complete diagnostic used
467 reverse steps.

The six-instruction execution chain into the observed fam1[0] write is:

1. add sil,0x1e at RVA 0xE1BD3;
2. sub r10b,sil at RVA 0xE1BDB;
3. add r10b,0x63 at RVA 0xE1C87;
4. add r10d,0x6d at RVA 0xE2366;
5. xor r10b,0x6d at RVA 0xE23C4;
6. add r10b,0x3b at RVA 0xE2432.

Let u be SIL before add sil,0x1e and x be r10b before sub r10b,sil.
For this observed instruction path, the resulting byte can be written as
((((x - u + 0xB2) mod 256) XOR 0x6D) + 0x3B) mod 256. This algebra
combines the immediate additions/subtraction only for the low-byte value.
The values x and u were not published, and the relation remains local to one
captured event at index 0. It is not a verified 256-entry fam1 formula.

The next useful reverse target is the instruction that produced SIL before
add sil,0x1e. The existing trace still captures one fam1 write at index 0,
one early base-load candidate, no slot-anchored/final planter and no first
mixer read. The native control succeeded with 347-byte SPIM and 276-byte
CPIM; fixed-input CPIM replay pairs remained unequal, and the GDB trace is a
separate live provisioning process. Autonomous SPIM-to-CPIM generation and
fresh-session parity remain unproven.


#### CPIM difference localization — trace #106 (2026-11-11; run 43022313324)

The segment-diff tool was added in commit
`653f9cec73a4dff86ad8157ff737de6a67ed3896`. Trace #106 and its paired CI
completed successfully; the report and manifest are
`research-runs/planter-trace-43022313324.md` and
`research-runs/capture-manifest-43022313324.json`. The generic CI
`43022313588` also passed.

Four offline processes consumed the same saved 347-byte SPIM and restored
the same captured identity/state seed. Each returned a 276-byte CPIM.
Baseline A/B differed in 206 bytes; frozen-mode A/B differed in 207 bytes.
Across both repeat pairs:
- all 16 bytes of `session16` changed;
- 158/160 or 159/160 bytes of Body A changed;
- all 32 digest bytes changed;
- all 52 Body-B bytes and all structural length/version fields were unchanged.

Baseline-vs-frozen comparisons also differed in session16, Body A and the
digest. The frozen run intercepted `gettimeofday` once but hit none of the
three configured RDTSC sites. Therefore the run does not establish that
RDTSC was frozen, and the pairwise differences do not identify the source
of variation. In particular, session16 being variable is an observation;
calling it a client nonce is not yet supported.

**State-seed limitation.** The manifest records an empty `adi-data`
directory (`file_count=0`, zero bytes). This seed was captured after the
workflow's initial live control, but that control sets
`ADI_TRACE_START_ONLY=1`. In `adi_test.c`, this branch returns
immediately after `ProvisioningStart`; it does not call the network
`finishProvisioning` endpoint or `ADI_ProvisioningEnd`. Thus the
experiment restored an empty, start-only/unprovisioned state, not a
previously completed provisioning state. The empty directory cannot be
used as evidence that a real provisioned state was restored or that
state-dependence explains the observed session16 variation. The older
three-live-pair byte-identity observation remains relevant, but its state
conditions must be matched before it can resolve this discrepancy.

**Trace lifecycle.** The same workflow sets `PERUN_RECORD_FAM1=1`.
On the first confirmed fam1 store, `Fam1CandidateBP.stop()` deliberately
stops the inferior, runs the reverse producer probe, and that probe kills
the inferior in its `finally` block. Therefore no first mixer-read or
trace-process `ProvisioningStart` return is expected in this record-mode
run. Their absence here is a consequence of the terminal experiment, not
evidence of an anti-tamper decoy or a broken mixer breakpoint. A separate
non-record trace is required to observe the full mixer/return path.

**SIL producer correction.** Trace #105 reported `add sil, 0x1e` at
RVA `0xE1BD3`; trace #106 reported `and sil, 0xa8` at RVA `0xE1BD7`.
These observations are compatible with the current reverse probe: it
searches backward for an instruction that changes the observed low byte
of RSI, and skips instructions whose execution leaves that byte
unchanged. An `and sil, 0xa8` can therefore be invisible in a run where
its input already contains only masked bits, while it is reported in a
run where it clears bits. The older #105 formula is local to that
observed path and must not be generalized across runs. At minimum, #106
establishes that the mask can be an effective producer; the source feeding
the mask and its behavior across the 256 fam1 indices remain unresolved.

The segment diff localizes variability; it does not establish
`session16 = RNG`, `session16 = h(state)`, or `Body B = g(identity,state)`.
The next state experiment must explicitly compare a real completed
provisioning state against the empty start-only state, while independently
verifying the exact path passed to `ADI_SetProvisioningPath`. A
non-record trace should separately establish the full mixer/return path.


## 2026-11-13 — Full Anisette lifecycle capture and strategy correction

### Full provisioning lifecycle is now captured in one Bionic process

The Android harness gained an opt-in private capture path via
`ADI_CAPTURE_DIR`. It records, in one process and one session:

- device identity, SPIM, CPIM, ProvisioningStart return code and session;
- decoded `ptm` and `tk` from Apple's finish response;
- state-file presence/content before and after `ADI_ProvisioningEnd`;
- `ADI_GetLoginCode` after End;
- state-file snapshots and wall-clock samples around `ADI_OTPRequest`;
- the returned MID and OTP buffers.

The private capture directory is created with mode 0700 and individual
capture files with mode 0600; file creation uses `openat(O_NOFOLLOW)`.
The workflow does not upload or commit these raw captures. The public
manifest contains only file sizes, SHA-256 fingerprints and presence
statuses. This is a provenance/fingerprinting control, not a claim that
hashes authenticate the Apple protocol.

The distinction between the ADI exports is now explicit in the harness:

- `rsegvyrt87` — `ADI_ProvisioningStart`, consumes SPIM and returns CPIM/session;
- `uv5t6nhkui` — `ADI_ProvisioningEnd`, consumes session + ptm + tk and persists provisioning state;
- `aslgmuibau` — `ADI_GetLoginCode`, reports provisioning status; it does not generate the Anisette headers;
- `qi864985u0` — `ADI_OTPRequest`, returns the MID and OTP buffers used as
  `X-Apple-I-MD-M` and `X-Apple-I-MD`, respectively.

The earlier shorthand that attributed header generation to GetLoginCode
was incorrect. `ADI_GetLoginCode == 0` is a provisioning-state check, not
an Anisette token.

### Native full-cycle controls

The specialized workflow run `43440435932` (trace run #111) completed
the entire live sequence with exit code 0. In that single Bionic process:

| Capture | Measured size |
|---|---:|
| SPIM | 347 bytes |
| CPIM | 276 bytes |
| ptm | 487 bytes |
| tk | 16 bytes |
| adi.pb after End | 620 bytes |
| MID / `X-Apple-I-MD-M` | 60 bytes |
| OTP / `X-Apple-I-MD` | 28 bytes |

ProvisioningStart, ProvisioningEnd and OTPRequest returned 0; the
post-End GetLoginCode check returned 0. The state file was absent before
End, present after End, and its fingerprint was identical immediately
before and after OTPRequest. Thus this run shows that End creates the
persistent state and OTPRequest did not modify that state file. It does
not show that OTP is a pure function of only the state: time and identity
remain candidate inputs and have not yet been controlled.

A second full lifecycle ran under the lightweight GDB setup in workflow
run `43442242038` (#116), also with exit code 0. It captured a 347-byte
SPIM, 276-byte CPIM, 487-byte ptm, 16-byte tk, a 626-byte state file,
60-byte MID and 28-byte OTP. The before/after OTP state fingerprints
again matched. The different state-file size across runs is not treated
as a contradiction: they are distinct provisioning sessions/identities.

The #116 lifecycle trace file was created, but its first public summary
contained no classified API/opcode events. The initial parser accepted
only nonnegative phase IDs while the tracer emitted `-1` when a GDB
symbol lookup failed. This was a tooling defect, not a failed ADI call.
The parser now accepts negative/unknown phase IDs, and the lifecycle
tracer falls back to the phase implied by the ADI export being entered.
A follow-up workflow run is required before claiming that the internal
Start/End/OTP opcode sequence has been observed. The existence of the
923-byte #116 trace file alone is not such evidence.

### Planter/mixer observations from the same campaign

The non-record GDB trace in #111 reached all 16 mixer-read sites and
sampled the live `[rbp-0x30]` object 160 times (16 sites × 10 rounds).
At every mixer-read sample the slot was the same mapped 0x2700-byte
object and equalled both `source+0x20` and the writer-base candidate.
This is a runtime anchor for the object, not proof that every byte in
the object has already been generated at the earlier source-slot store.

The effective read bases are more specific than the older four-window
description:

- family reads use planter offsets +0xD60, +0x1A00 and +0x2460;
- the fourth family's measured reads at the relevant mixer sites resolve
  to `libCoreADI.so+0x24070`, not to a dynamic read from
  `planter+0x1390`.

The planter also contains additional byte-aligned 256-byte permutation
windows at +0x0C50 and +0x1280, in addition to the familiar +0xD60,
+0x1390, +0x1A00, +0x1F30 and +0x2460 windows. Their purpose is not yet
established; they must not be assigned cryptographic roles from their
permutation property alone. Run #116 independently re-observed all five
mixer-facing windows as 256/256 permutations.

The #111 terminal fam1 probe observed store indices 0 and 207 in order.
It therefore disproves any unqualified assumption that the second store
must have index 1. The reverse lineage stopped at its hop limit after 59
steps; no complete fam1 genesis formula follows from this probe.

### CPIM implementation audit — remaining oracle boundaries

The current Android Rust code is not an autonomous SPIM-to-CPIM
generator. The source audit confirms the following boundaries:

1. `generate_body_from_tapes()` builds Body A from `zone26_tape.txt`,
   `sel34_tape.txt`, captured zone files and the giant mixer tape.
   The implemented `selectors()` / `WeaveFeeds` path is exercised by a
   separate ignored parity test, but it is not called by that production
   tape assembler.
2. The state transition that produces the eleven `WeaveFeeds` words
   between rounds is not implemented. Knowing the per-round selector
   equations is not enough to compute the next round from SPIM.
3. Mixer 14 still uses the already-finalized output byte carried in the
   tape (`if mixer == 13 { Some(inp.mul) }`). Its own pre-tail input and
   formula remain unverified. Move the capture point before the tail and
   prove parity before removing this branch.
4. Digest candidate selection in `generate_digest_from_tapes()` uses
   the already captured CPIM's four-byte sums to identify candidate
   register words. The digest arithmetic is implemented, but its word
   producers are not autonomous; the equality test is oracle-anchored.
5. `OracleCaptureInputs` copies `session16` and Body B from the reference
   CPIM. The SPIM is only length-checked by the current packer.
6. The session/Body-B producer paths and the planter genesis are still
   open. The capture-backed 276-byte assembly must not be described as
   autonomous or as a live Apple acceptance test for crate-generated CPIM.

The four fixed-input replay pairs in #111 remain non-deterministic:
baseline A/B differed in 208 CPIM bytes and frozen A/B in 207; each
comparison was performed on 276-byte CPIM outputs. The frozen probe
intercepted gettimeofday once and hit none of its three configured RDTSC
sites. This cannot identify the source of variation. The associated
seed came from a start-only workflow and did not represent a completed
provisioning state. Do not infer `session16 = RNG`, `session16 = h(state)`
or any other cause until a full-state experiment controls the actual
syscall/vDSO/time inputs and verifies the path passed to
`ADI_SetProvisioningPath`.

The helper used by `tools/time_freeze_gdb.py` was also missing:
`return_from_gettimeofday()` called `ru()` without defining it.
A scalar GDB-expression reader was added. This repairs the immediate
NameError, but it does not expand the freeze coverage to getrandom,
`/dev/urandom`, clock_gettime, time, pid/tid, vDSO calls or ASLR.
Consequently, the old frozen experiment remains insufficient as a
causal entropy test.

### Tooling and next verification gates

The repository now has:

- a private full-lifecycle capture path in `adi_test.c`;
- a fingerprint-only manifest extension and privacy regression tests;
- an optional low-distortion lifecycle GDB tracer
  (`tools/adi_lifecycle_trace_gdb.py`);
- harness phase markers around Start, End, GetLoginCode and OTPRequest;
- a phase parser that accepts the unknown phase marker;
- the immediate `ru()` NameError fix in `time_freeze_gdb.py`.

The full lifecycle path and the Rust unit/clippy gate passed in runs
#111 and #116 / CI #57. The first lifecycle-trace parser result from #116
was incomplete as described above; the follow-up phase-parser/tracer run
must be read before treating API/opcode tracing as closed.

The next engineering order is:

1. **OTP lift first.** Use the new full-cycle capture and a verified
   phase-aware trace to isolate `qi864985u0` on a warm, completed
   `adi.pb`. Capture multiple timestamps, same-state repeated calls,
   and state/identity variations. Lift the exact operation to Rust and
   require byte-for-byte parity for both 60-byte MID and 28-byte OTP.
   A single output pair is only a fixture, not a derivation.
2. **ProvisioningEnd next.** Trace `uv5t6nhkui` with the same session,
   ptm and tk; derive the state transition and writer format. Test Rust
   state serialization by feeding the Rust-produced state to the oracle
   OTP path, then compare outputs.
3. **Start/CPIM in parallel, not as a prerequisite for OTP research.**
   Replace the per-byte reverse workflow with a whole-function dynamic
   trace/lift or an equivalent batch def-use approach. Preserve the
   dispatcher/control-flow route, record more than one SPIM, and
   differential-test every lifted unit against the binary oracle.
4. **Close the live verdict gap.** Submit a crate-generated CPIM for a
   fresh SPIM through the real finish endpoint and record Apple's result.
   Oracle byte-parity and a successful native Bionic provisioning are
   not substitutes for an Apple acceptance result for Rust-generated CPIM.

A QEMU TCG plugin is a plausible acquisition tool, not yet a proven
solution in this repository. Compare it with a native x86_64 ptrace
recorder against the already working Bionic harness. Start with selective
instruction/control-flow and memory provenance around the transform,
then widen only where the trace shows dependencies. One dynamic trace
covers only the route taken for its inputs; collect additional SPIM/state
variants for input-dependent paths. Do not build a runtime dependency on
QEMU: it is an analysis instrument, not part of the desired Rust product.


### Phase-aware lifecycle trace — trace #117 (2026-11-13; run 43443339235)

The follow-up trace produced a 1,076-byte private lifecycle log and a
redacted manifest. The manifest classified these ADI export entries, in
execution order:

`aslgmuibau` → `aslgmuibau` → `rsegvyrt87` →
`uv5t6nhkui` → `aslgmuibau` → `qi864985u0`.

The first two GetLoginCode calls are the pre-configuration and
post-SetAndroidID checks at the beginning of `adi_test.c`; the third
is the post-End provisioning check. The first version of the fallback
phase labels marked all three as phase 3 because it used the export name
alone. That label is incorrect for the first two calls; a follow-up
change now distinguishes the first two preflight calls (phase 0) from
the third post-End call (phase 3) by call order. The API identity/order
itself is observed.

The `vdfut768ig` opcode sequence includes:

- ProvisioningStart: `0x716bd86c`;
- ProvisioningEnd: `0x0b2b3196`;
- OTPRequest: `0xcfe0b46a` followed by `0x3e58e7f9` twice.

This is the first phase-correlated observation in this campaign that
places the OTP opcode `0x3e58e7f9` inside the `qi864985u0` OTPRequest
call, rather than inferring it from a symbol name or a separate trace.
The duplicate opcode hits are two real dispatch entries in the captured
call; their roles within the OTP transform are not yet known. The trace
does not yet expose the algorithm's read/write lineage or the state/time
dependencies, and therefore is not an OTP lift.

The same process completed Start, End and OTPRequest with return code 0.
Its persistent state was 612 bytes after End and had the same fingerprint
before and after OTP. The returned MID and OTP sizes were 60 and 28 bytes.
Raw values remain private; only sizes, event names, opcodes and hashes
were published.

The follow-up phase-counter correction was pushed separately after this
run. Its next GDB trace must confirm that the two preflight GetLoginCode
calls are grouped as setup and that the third is grouped as post-End.
Do not use #117's phase labels for those three calls as ground truth.


## 2026-11-13 — phase fallback verified; private OTP/End acquisition hardened

### Trace #121 validation

The public manifest `research-runs/capture-manifest-43444032409.json`
was inspected directly. Its separate full-Bionic lifecycle process completed
with exit code 0. The six API calls were classified as:

`aslgmuibau` (setup), `aslgmuibau` (setup),
`rsegvyrt87` (ProvisioningStart), `uv5t6nhkui` (ProvisioningEnd),
`aslgmuibau` (post-End GetLoginCode), `qi864985u0` (OTPRequest).

The opcode sequence in that same process was
`0x12db31c5`, `0xb0eda7af`, `0xb23c691e`,
`0xc774d292`, `0xc774d292`, `0xb0eda7af`,
`0x716bd86c`, `0x0b2b3196`, `0xb0eda7af`,
`0xcfe0b46a`, `0x3e58e7f9`, `0x3e58e7f9`.
This verifies the preflight call-counter fallback fix from
`f588f707`, including the third GetLoginCode call after End.

The run captured SPIM 347 B, CPIM 276 B, ptm 487 B, tk 16 B,
state 604 B, MID 60 B and OTP 28 B. The state hash was identical
before and after OTPRequest. This is a single observed session; it says
nothing yet about MID constancy across invocations or OTP time windows.

The two `unclassified_lines` in the manifest are known metadata:
the text header and `trace=armed`. The parser now excludes these
from the event count rather than presenting them as missing calls.

### New private acquisition path (source change; not yet measured)

The lifecycle GDB tracer supports opt-in argument capture only for
ProvisioningEnd (`0x0b2b3196`) and the OTP dispatches
(`0xcfe0b46a`, `0x3e58e7f9`). It records the opcode, PC, candidate
SysV argument registers (`rsi`, `rdx`, `rcx`, `r8`, `r9`),
stack head and bounded reads (up to 256 B per candidate pointer, 128 B
for the stack). It deliberately does not dump every vdfut dispatch in
Start/End/OTP: that would create large, mostly irrelevant captures and
obscure the repeated OTP operation. These are not ABI assertions; the
capture is a working set for subsequent def-use analysis. The JSONL
capture is private and must be age-encrypted before upload.

The runner supports `ADI_STRACE_LOG_PREFIX`, wrapping only the native
ADI inferior when GDB is disabled. The trace filters syscall names to
getrandom, open/read, clock and process-identity calls; read/getrandom
arguments use raw rendering so the buffer contents are not copied into
strace output. This does not observe direct vDSO fast-path calls.

After a successful full lifecycle, the workflow replays ProvisioningStart
twice offline using the SPIM, completed `adi.pb`, and device identity
from that same lifecycle. It restores the same state before each replay,
compares output CPIM without exposing byte values, and stores syscall logs
inside the private capture directory. This replaces the old empty
start-only seed as the primary determinism probe; it is still only a
two-run observation, not proof of causality.

The workflow requires the public Actions variable
`ADI_CAPTURE_AGE_RECIPIENT`. It age-encrypts the private lifecycle,
argument and syscall captures before uploading a seven-day artifact;
the age private key must remain outside GitHub. Plaintext is removed
only after successful upload. If the variable is absent, the expensive
capture job is skipped. These new collection paths have not yet been
validated by a new workflow run.


### Follow-up source review

A source-only review caught and corrected two escaping errors before the new
instrumentation was accepted as measured: the private JSONL writer now emits
actual newline-delimited records, and the syscall-name parser uses word-boundary
and opening-parenthesis regex tokens rather than literal backslashes. The
manifest regression fixtures were aligned with the actual trace-file format.
These are corrective source edits; no new capture result is claimed here.


### CI coverage for the capture tooling

The standard CI gate now compiles the GDB tracer and manifest builder and
runs both Python regression suites. This gate is independent of the age
recipient; only the raw-capture workflow is gated on encrypted retention.
The manifest test fixture now covers the six verified API phases, all
twelve vdfut opcodes, metadata-line filtering, private argument artifact
fingerprinting, warm-state CPIM byte-diff summaries and syscall-name-only
census. Raw fixture values must not appear in the serialized manifest.


### Warm-state replay control-flow correction

A static review of `adi_test.c` found that the initial warm-state replay
step did not actually force `ProvisioningStart`: on a completed state,
`ADI_GetLoginCode` returns 0, and the harness enters Start only when the
code is `-45061` or `ADI_FORCE_START=1`. The replay already set
`ADI_TRACE_START_ONLY=1`, but that flag only controls the post-Start
network/trace branch; it does not force entry into Start.

The workflow now sets `ADI_FORCE_START=1` for each offline warm-state
replay and unsets it afterwards. This preserves the completed state while
making the intended Start transform execute. Each replay logs whether it
produced a non-empty CPIM; the manifest still records both return codes,
output lengths/hashes and byte-difference summary. This is a source-level
correction only: the warm-state experiment has not yet run because the
age-recipient Actions variable is not configured.


### Repeated OTP differential capture and manual encrypted dispatch

The full-lifecycle harness now supports an opt-in repeated OTP probe via
`ADI_OTP_REPEAT_PROBE=1`. After the primary OTP output it performs four
additional OTPRequest calls against the same persisted state and identity:
an immediate repeat, then samples after approximately +1 s, +31 s and +62 s
relative to the primary call. Each sample privately captures return code,
MID, OTP, realtime timestamps immediately before/after, and state snapshots
before/after. The four samples are fingerprinted in the public manifest;
raw outputs remain inside the age-encrypted capture. The 180-second lifecycle
timeout covers the additional wait. This is a probe design, not a measured
result until the encrypted workflow succeeds.

The workflow_dispatch form is prepared to accept an `age_recipient` input
as an alternative to the repository Actions variable. **Operational caveat:**
the repository default branch is `main`, while this research workflow currently
exists only on `rnd/phase1-standalone-anisette`. GitHub only exposes manual
dispatch after the workflow file exists on the default branch; therefore the
input is not currently available in the Actions UI. For this branch, configure
the public recipient as the repository Actions variable
`ADI_CAPTURE_AGE_RECIPIENT`, then make a push that matches this workflow's
path filter. The corresponding age private key remains local/offline.


### OTP repeat summaries in the public manifest

The fingerprint-only manifest now derives a redacted summary for each repeated
OTP call. It reports whether MID and OTP equal the primary output, whether
the persisted state changed during each call, whether it still matches the
primary post-OTP state, and relative offset/duration in milliseconds. It does
not publish raw tokens, identity, state bytes or absolute timestamps. A
successful run can therefore answer equality/time-window questions from
the public manifest while the age-encrypted artifact remains available for
the actual bit-level lift.


### Static cross-platform fold signature probe

Added `tools/scan_fold_constants.py` to parse the 21 four-lane broadcast
constants in `fold_zone.rs` and search for exact 16-byte little-endian
repeated-lane patterns in the fetched Android `libCoreADI.so`. The scan
also records scalar-only occurrences. The workflow runs it immediately
after the first native control has fetched the Apple library. The public
manifest includes constant names, their already-public values and image
offsets only; it never emits binary bytes.

A complete broadcast-vector match would be strong evidence that the Android
image contains the same fold constant table and would justify a targeted
cross-platform code-path comparison. It would **not** prove that this code is
called by `0xcfe0b46a` or participates in OTPRequest. Missing exact vectors
do not rule out equivalent immediates or a different engine build. This is a
static triage probe, not a portability conclusion.


### OTP probe buffer lifetime hardening

A source review identified that repeated OTP calls could theoretically reuse
the same engine-owned output addresses. The probe previously disposed every
sample's MID/OTP immediately, while the original pair remained scheduled
for disposal after the probe and for base64 encoding after the repeated calls.
That would risk freeing a primary buffer twice or reading it after reuse.

The harness now base64-snapshots the primary 60/28-byte outputs before any
repeat call. The repeated-sample helper receives the primary pointers and
does not dispose a pointer that aliases either primary allocation; it also
avoids double-disposing a sample whose MID and OTP pointers alias. Distinct
probe allocations are still released after capture. This is defensive
ownership handling, not evidence that Apple actually reuses the pointers.


### Run the Android fold-signature scan independently of private lifecycle capture

The static fold signature scan now has a separate lightweight GitHub Actions
workflow. It fetches the same x86_64 Apple Music 4.9.6 library set via the
repository's range-based APK extractor, scans only the public binary for the
21 broadcast constants in fold_zone.rs, and publishes a small JSON artifact
with constant values, raw file offsets, match counts, library size and SHA-256.
It does not execute ADI, generate identity/SPIM/CPIM, call Apple provisioning
endpoints, or capture protocol data. Therefore it does not depend on the
age-encryption recipient and can answer the static cross-platform question
while the full private lifecycle workflow remains fail-closed.

The scan records file offsets, not ELF RVAs or runtime addresses. A complete
21/21 set would be evidence that the Android image contains the same
broadcast constants, but still would not prove call reachability from
OTPRequest. The independent workflow has been added to source; its first
run is the actual measurement gate.


### ELF location metadata added to fold signature scan

The first independent scan found one repeated 16-byte constant vector at two
low file offsets. The scanner now maps every full-vector hit through the
ELF section table and PT_LOAD program headers, recording its section-relative
offset and ELF virtual address. This is necessary to distinguish a meaningful
read-only data hit from an incidental occurrence in symbols, relocations or
other metadata. The next scan will establish the location class; file offsets
alone are not a semantic match.


### Android fold signature scan result — run 5 (2026-11-13)

The independent scan workflow completed successfully as run
`43502924405` (source revision `d7525491f1296d240bb37ade5f4fdab5d956815b`).
It fetched 18 x86_64 libraries from the Apple Music 4.9.6 APK and scanned
the 1,596,128-byte `libCoreADI.so` image
(SHA-256 `ece4ffa6bbe4239e8f0d4714da57e62ce5e3c581d19553a83d78ac897783b905`).

Result: **1/21** constants had an exact 16-byte repeated-lane match;
**5/21** had at least one scalar byte-sequence match. The only full-vector
hit was `K_7C942730 = 0x04000000`, at file offsets `0x12b0` and
`0x212e`.

The follow-up ELF map places both occurrences in `.rodata`, whose section
starts at file offset `0x2e0`; their section-relative offsets are
`0xfd0` and `0x1e4e`. The section flags are `0x12` (ALLOC + MERGE).
Both are covered by a `PT_LOAD` segment with flags `0x4` (read-only);
they are not in an executable segment. The second occurrence is not
16-byte aligned. This is weak evidence for an incidental generic constant,
not evidence that the same fold constant table is present as a usable
Android SIMD machine.

**Conclusion:** the straightforward exact-broadcast signature hypothesis
is not supported by this Android build. It does not exclude an equivalent
implementation using scalar immediates, altered constants, a different
layout, or another reachable code path. It also does not prove that
`0xcfe0b46a` is unrelated to the Windows Configuration fold logic.
Do not transplant the Windows implementation into Android OTP on this
result. The next cross-platform check, if needed, must be code/data-flow
based: locate references to these two read-only addresses and inspect
the relevant Android function bodies, rather than broadening the scalar
signature search.

The machine-readable report is the 30-day Actions artifact
`android-fold-signature-scan-43502924405`; it contains only constants,
offsets, ELF section/segment metadata, and the input-library hash.
The regular CI gate also passed on source revision
`d7525491f1296d240bb37ade5f4fdab5d956815b` (CI run #82).


### Warm-state seed pairing tightened to the exact post-End snapshot

The warm-state replay now seeds its offline Start attempts from the captured
`adi-state-after-end.bin` and `device_identity.bin` produced by the full
lifecycle process. It no longer copies the mutable `WORK/adi-data` directory
after all OTP probes. This preserves the intended experiment boundary:
the replay state is exactly the persistent state created by End, before the
primary OTP and four repeated OTP calls. If OTPRequest changes `adi.pb`,
that mutation will be visible in the per-sample state diffs, but it will not
silently contaminate the warm Start seed.

This assumes the current captured state directory is represented by the
single `adi.pb` file; the earlier full-lifecycle manifests report one file.
If later versions add ancillary state files, the capture helper and replay
seed must be widened together.

### 2026-11-16 — correlate Android lifecycle exports by entry and return

The lifecycle tracer now assigns a monotonically increasing `call_id` to each
resolved API export invocation and records the active call ID on public
phase/dispatch events. It instruments entry and normal return for
`rsegvyrt87` (ProvisioningStart), `uv5t6nhkui` (ProvisioningEnd),
`aslgmuibau` (GetLoginCode), `qi864985u0` (OTPRequest), and
`jk24uiwqrg` (Dispose). A parent call ID is recorded where calls nest; an
out-of-scope finish is recorded separately rather than being mistaken for a
normal return.

The ABI argument mapping follows the function-pointer prototypes in
`crates/perun-cli/examples/adi-android/adi_test.c`. On return, the tracer
dereferences Start's CPIM/session out-slots and OTPRequest's MID/OTP pointer
and length out-slots. This moves output capture to the point where the engine
has populated the buffers; it does not infer the output lengths from a
dispatch opcode. Dispose events are correlated with the MID/OTP allocation
when the pointer matches a previously returned output.

Raw entry registers, bounded SPIM/PTM/TK input buffers, returned CPIM, and
returned MID/OTP bytes are written only to the optional private
`ADI_LIFECYCLE_ARGS_LOG` JSONL file (created with mode 0600). The public
lifecycle trace records call IDs, export names, phases, return codes, and
output lengths only; it does not publish pointers or token bytes. The
existing private-capture encryption gate remains fail-closed.

Implementation commits:
- `43fda8a3022ba36a19e905de6695c5a1238b129e` — add lifecycle export entry/return correlation.
- `eddab3b446eee928ed04e547e72f400f5c645742` — parse Start's hex-encoded output-slot addresses correctly.

The CI gate for `eddab3b` is running as workflow run `43903801797`.
The Planter GDB workflow was skipped because its condition requires
`vars.ADI_CAPTURE_AGE_RECIPIENT` or a manually supplied age recipient.
Therefore this source change is **not yet runtime-validated under GDB**.
A successful Python compile/unit gate will establish syntax and existing
regressions only; it will not establish that the FinishBreakpoint callbacks
observe every export return on the Bionic inferior.

Next falsifiable step: run one private full lifecycle capture with an
age recipient configured, then verify that each API entry has exactly one
matching return/unwind event; that the vdfut opcode events carry the correct
active call ID; that Start returns the actual CPIM/session; and that
OTPRequest returns the actual 60-byte MID and 28-byte OTP before either
allocation is passed to Dispose. Only then use the captured data for the
OTP backward slice. No OTP primitive or state format is inferred by this
instrumentation change.


### 2026-11-16 — fix and test lifecycle export out-slot decoding

The new entry/return trace exposed a concrete implementation defect during static review:
`ADI_ProvisioningStart` records its CPIM and session out-slot addresses as hexadecimal strings (`0x...`), but the return handler previously passed those strings to `int(value)` without base 0. That raises `ValueError` at the FinishBreakpoint, before CPIM/session can be captured. OTPRequest stored slot addresses as integers, so the defect was Start-specific.

Fix:
- Added `tools/adi_lifecycle_trace_helpers.py` with pure, GDB-independent parsing and output-slot resolution.
- Hex strings, integer addresses, and decimal strings (including leading zeroes) are now handled deliberately; booleans, malformed values, negative values, and values outside u64 are rejected.
- Start CPIM and OTP MID/OTP outputs share the same resolver. Slot parse/read failures are represented as private trace event data instead of escaping the GDB callback.
- Added regression tests for Start-style hex slots, OTP-style integer slots, invalid inputs, u64 bounds, memory read failures, and exact pointer/length forwarding.
- CI now compiles the helper and runs `tools/test_adi_lifecycle_trace.py`.

Evidence boundary:
- This was a static defect found by comparing the trace record encoding with the return-side parser. The pure helper tests exercise address decoding and injected memory-read behavior.
- The GDB/Bionic runtime path is still unvalidated: the private lifecycle workflow remains gated on `ADI_CAPTURE_AGE_RECIPIENT`, which was not configured during this iteration. No new Apple runtime output, OTP algorithm, or state-format conclusion is claimed.
- Next runtime acceptance criteria remain one matched return/unwind per API entry, correct nesting/call IDs, CPIM/session output capture from Start, MID(60)/OTP(28) capture before Dispose, and same-session post-End state correlation.



### 2026-11-16 — add structural validator for lifecycle entry/return JSONL

The private lifecycle argument log now has a standalone, GDB-independent validator:
`tools/validate_adi_lifecycle_trace.py`, backed by `validate_api_event_stream()` and `validate_api_event_log()` in `tools/adi_lifecycle_trace_helpers.py`.

The validator checks:
- unique positive call IDs and one entry for each ID;
- parent IDs matching the active call frame at entry;
- exactly one terminal event (`api_return` or `api_unwind`) for each entry;
- strict LIFO return/unwind ordering, preventing a parent return while a child frame is still active;
- API/parent metadata consistency between entry and terminal event;
- `opcode_arguments.api_call_id` pointing to the currently active export;
- failed return-probe creation and malformed JSONL as hard validation errors.

A completed unwind is structurally valid and counted separately from a normal return; the validator does not misclassify an observed unwind as a normal function return. A trace ending with live frames is incomplete and fails validation. The report contains only event counts, call IDs and error codes; it does not echo register snapshots, arguments, pointers, or captured bytes.

Regression coverage includes balanced/nested calls, unwind, orphan and duplicate terminals/entries, invalid parent linkage, non-LIFO completion, stale opcode call IDs, probe setup failure, invalid IDs, incomplete/empty traces, and malformed JSONL.

This is a static/structural quality gate only. It does not establish that the GDB FinishBreakpoint callbacks fire correctly in the Android Bionic process; that remains the next runtime-only verification once private capture is enabled.


#### 2026-11-16 CI correction — lifecycle validator

The first CI run for the validator additions failed in the Python regression stage: `Mapping` was used by `validate_api_event_stream()` but had not been imported. The failure was isolated to the newly added validator tests; Rust checks were skipped because the Python stage failed.

Correction:
- import `Mapping` from `collections.abc`;
- treat non-string event kinds as irrelevant/malformed records without allowing an unhashable JSON value to raise `TypeError`;
- validate parent IDs with strict integer semantics so JSON booleans cannot compare equal to integer call IDs;
- add regressions for malformed event-kind values and boolean parent IDs.

The failed run is retained in Actions history; acceptance depends on the next full gate succeeding.


### 2026-11-16 — enforce lifecycle event validation in the capture workflow

The full Bionic lifecycle workflow now validates `adi-lifecycle-args.jsonl` before manifest generation and before age-encryption/upload:
- When the full lifecycle exits successfully, the JSONL must exist and pass the entry/return/unwind validator. A missing or structurally invalid log fails the workflow.
- When the full lifecycle never starts or exits nonzero, validation is explicitly recorded as `not-run`; this does not get represented as a successful validation.
- The validator writes a mode-0600 metadata-only report inside the mode-0700 private capture directory. The original JSONL remains private and is only included in the encrypted archive.
- The public provenance manifest embeds a strict allow-list of validation status, event counts, open call IDs, and error codes/indices. It excludes arbitrary report keys and any raw arguments or register snapshots.
- The validation report itself is fingerprinted as a private capture artifact; only its hash and byte size are exposed in the manifest.

CI coverage now includes the validator in the workflow's path filters and preflight. The manifest tests exercise absent-report semantics and verify that arbitrary/private fields from a synthetic report do not leak into the public manifest.

This integration remains a structural acceptance gate: it does not claim GDB runtime correctness until a real private Android/Bionic capture passes it.


#### 2026-11-16 CI correction — strict manifest error-row allow-list

The first CI run for the workflow integration failed one new manifest test. The sanitizer correctly removed arbitrary fields but still preserved a textual error code when its event index was malformed. Tightened the rule: an error row is emitted only when both its index (non-negative integer for event errors; positive line number for JSONL parse errors) and non-empty string code are valid. Invalid rows are discarded in full. This keeps malformed metadata from being partially reinterpreted in the public manifest.


### 2026-11-16 — preserve all live OTP output allocations for Dispose correlation

The harness performs four optional repeated OTPRequest calls and disposes each repeated MID/OTP pair before finally disposing the primary pair. The previous tracer kept only one latest MID and one latest OTP pointer. Every repeated call overwrote those slots, so the final primary `Dispose` entries could no longer be attributed to the primary OTPRequest.

Correction:
- Replace the two latest-output slots with a pointer-keyed live-allocation registry.
- Track every successfully resolved non-null MID/OTP pointer with output kind, originating `call_id`, and length.
- On `Dispose` entry, consume the oldest live record for that pointer. This records the allocation owner before the native call while allowing the same heap address to be reused after a preceding Dispose.
- Preserve a FIFO for the unusual case of multiple live records sharing one pointer value; invalid/null pointers and unknown frees are not attributed.
- Add tests for primary plus repeated calls, allocator pointer reuse, duplicate live pointer FIFO behavior, and unknown/invalid Dispose pointers.

This corrects bookkeeping only. Whether the observed native Dispose order and pointer identities match the intended lifecycle still requires the first private runtime capture.


#### Dispose correlation refinement

Refined the registry so `Dispose` entry only peeks at the owning allocation; the registry entry is consumed on the matching normal `api_return`. An out-of-scope/unwind event therefore does not falsely mark the allocation as freed. The return event carries the resolved `disposed_output_owner` metadata. Added a non-consuming peek assertion.


### 2026-11-16 — independently validate OTP output ownership through Dispose

Extended the JSONL validator to reconstruct the live MID/OTP allocation ledger from OTPRequest return events. It now cross-checks the pointer and owner metadata at `Dispose` entry against the reconstructed ledger, then verifies `disposed_output_owner` at normal Dispose return before retiring the allocation. An unwind does not retire it. Heap address reuse after a completed Dispose is supported.

The validation report exposes only tracked/disposed/outstanding allocation counts. Any returned MID/OTP pointer not matched to a normal Dispose return fails validation. No pointer values are copied into the report. Added tests for normal MID+OTP disposal, missing Dispose, owner mismatch, and heap address reuse.

This remains an instrumentation consistency check over trace data; it cannot prove that the native allocator actually freed memory correctly without a real Bionic capture.


#### Manifest allow-list for output allocation validation

The public manifest's validation summary now includes only the aggregate counts `tracked_output_allocations`, `disposed_output_allocations`, and `outstanding_output_allocations`. Raw pointers and allocation addresses remain confined to the private encrypted capture. A synthetic manifest test verifies these fields survive the allow-list and that arbitrary private fields remain excluded.


### 2026-11-16 — make the full lifecycle capture cold-start deterministic

Reviewing the actual capture sequence showed that the initial control is intentionally run with `ADI_FORCE_START=1` and `ADI_TRACE_START_ONLY=1`, then its `adi-data` directory was copied into the full lifecycle process. Even though that first process skips End, ProvisioningStart may have mutated persistent state. Reusing that directory made the assumption “full cycle starts unprovisioned” depend on an unverified side effect.

The full-cycle workflow now:
- reuses the same 16-byte device identity created by the start-only control;
- discards the previous `adi-data` tree and creates a fresh mode-0700 empty directory;
- explicitly unsets `ADI_FORCE_START` as well as start-only/offline flags, so the normal unprovisioned login-code path triggers Start;
- retains the C harness's `adi-state-before-start.bin.status` capture in the private lifecycle archive and provenance manifest. For a genuinely cold state the expected status is `absent`.

This makes the provisioning state precondition explicit instead of inferring it from the behavior of a prior Start-only process. The offline replay seed remains separate and is not changed.


### 2026-11-16 — require a complete, ordered lifecycle contract before accepting the capture

The private JSONL validator now runs a lifecycle-specific contract in addition to structural call-stack and allocation checks. A successful full-cycle capture must contain:
- exactly one successful `ProvisioningStart`, with captured SPIM, nonempty CPIM, and a valid session;
- exactly one successful `ProvisioningEnd`, with nonempty PTM/TK and the same session returned by Start;
- exactly one successful post-End `GetLoginCode` in phase 3;
- exactly five successful OTPRequest calls (one primary plus the four configured repeat probes), each with a captured 60-byte MID and 28-byte OTP;
- exactly ten matching Dispose calls.

The ordering is checked: Start return precedes End, End precedes the phase-3 login check, and that check precedes OTP. The contract summary is copied into the public manifest through a strict allow-list; no pointers, register data, or raw output bytes leave the encrypted private archive. The cold-start workflow reset and this contract together prevent a provisioned-state OTP-only run from passing as a full provisioning lifecycle.


#### 2026-11-16 CI correction — lifecycle manifest privacy test

The first CI run after adding the lifecycle-contract summary failed one test because its `private_pointer` assertion referenced the serialized manifest before that local variable was assigned. Moved the assertion after serialization; the failure was test ordering only, not a production sanitizer or contract-validation failure.


### 2026-11-16 — local capture rig rebuilt; final autonomy plan published

The Bionic capture rig was rebuilt from scratch on a local NixOS x86_64 machine (no CI, no age recipient needed) and the full live cycle passed on the first run: GSA lookup 200 → startMachineProvisioning 200 (SPIM 347 B) → CPIM 276 B → finishMachineProvisioning 200 → ptm/tk → ProvisioningEnd rc=0 → `GetLoginCode=0` → OTP minted. Inputs: Apple Music 4.9.6 APK (136 MB) x86_64 libs, android-21 x86_64 system image via debugfs, NDK r27c, Apple trust anchors verified against the CI-pinned fingerprints. Captures can now be grown locally under the standing privacy rules.

The campaign plan replacing the Apple ADI engine with an independent Rust implementation is committed as `research-runs/plan-autonomous-anisette-2026-11-16.md`: warm-first (`OTPRequest` lift on provisioned state), then `ProvisioningEnd` + state format, then Start/CPIM genesis (planter producer `0xdd511`, WeaveFeeds transition, mixer-14 pre-tail, digest word producers, session16, Body B), with Gate 0 determinism (native ptrace entropy freeze with per-source hit counters) blocking all differential work. Per-byte GDB reverse is retired as the primary method in favour of whole-function batch traces + def-use lifting over a multi-session corpus.

### 2026-11-16 — Gate 0 closed for the warm OTP path

`tools/adi_freeze.c` (native ptrace freezer, per-source hit counters, bisection flags) reached working state after two instrument bugs were fixed: (1) closed `/dev/urandom` fds stayed in the tracking table, so fd reuse poisoned the engine's own `adi.pb` header read with the deterministic fill and collapsed every frozen run into `-45061` reprovisioning; (2) the vDSO auxv patch silently never fired (single-NULL envp terminator vs the double-NULL the scan expected) — the report now verifies the write and says `patched`/`patch-failed`/`auxv-scan-failed`.

Result (`research-runs/gate0-determinism-2026-11-16.md`): N=5 frozen replays byte-identical (MID `93ef3da7…`, OTP `f3fd95eb…`, state unchanged); frozen-epoch differential changes OTP only. Warm classification: **MID = f(state) only; OTP = f(state, CLOCK_REALTIME), ~60 s quantum; entropy does not feed the warm OTP** (urandom 40 B / AT_RANDOM 16 B reads are dead inputs); the warm path makes no `getrandom` and no `time(2)` calls; time flows through the vDSO until it is killed. New open question for Track B (the first reading, **superseded 2026-11-18**): the provisioned state appeared bound to the absolute provisioning path (byte-identical copy accepted in its own directory, rejected elsewhere; a state re-provisioned there is accepted). The Track B entry below refutes the path binding: the reference state is accepted in fresh directories, and the real binding is the device identity. The earlier "rejected elsewhere" result was almost certainly the harness generating a new `adi_identifier` in each directory, not a path check.

### 2026-11-16 — deterministic whole-function trace that reproduces the native warm OTP

The trace mode of `tools/adi_freeze.c` (INT3 at the `qi864985u0` wrapper, RVA `0x1c53c0` in libstoreservicescore, then all-threads single-step with per-record GP + XSAVE capture) reached a corpus that is both deterministic and byte-faithful to the native computation: two traced runs produce identical instruction streams, identical XSTATE blobs, and the **plain frozen OTP** `f3fd95eb…` exactly. Getting there surfaced three invisible time/identity sources, each fixed in the tool: (1) a raw `rdtsc` inside the warm path (libss RVA `0x1c6419`, result reduced `TSC % 7`, plus two more rdtsc in libCoreADI) — now rewritten with a fake clock at every single-step stop; (2) a `gettimeofday` executed *inside* the traced window via single-step, which delivers no syscall boundary stops and had escaped the boundary rewriter — this was the true OTP divergence source — now rewritten in place (pointer args survive the syscall); (3) the engine's own tid read from TLS (record ~738 onward), which demonstrably cancels before the OTP payload. A dangerous tracer bug was also fixed: after `trace_stop_all`, re-arming used to re-`fopen` the trace file with "wb", truncating every earlier trace to zeros (the tA–tF "identical registers" result was an artifact of comparing empty files) — a `done` flag now makes one-trace-per-run unconditional. Report: `research-runs/trace-warmotp-2026-11-16.md`; trace parser/differ: `tools/step_trace_defuse.py`.

### 2026-11-16 — OTP payload output boundary decoded; two-epoch trace corpus

The deterministic trace corpus now covers two frozen epochs (2800 → OTP `f3fd95eb…`, 4600 → OTP `cf9da8e1…`, two byte-identical runs each, both matching plain native). Hardware write watchpoints (`--otp-buf=ADDR`, DR0–DR3) located the exact output boundary: the 16-byte payload is serialized in libCoreADI at RVA `0x139931..0x139aaf` from four 32-bit words (`r15d`, `r13d`, `r9d`, `ebx`) via 16 byte-extract-XOR equations, all verified against the captured payload; the trailer `00 00 00 04` is written at RVA `0xcca65..0xcca93`. The time-dependent branch into the generator was pinned to libstoreservicescore RVA `0x1c77a2` (computed-goto dispatch at `0x1c779d`, first epoch divergence at record 13135), and the hottest arithmetic loop (384 iterations) to libCoreADI RVA `0x12e53f…`. Report: `research-runs/warmotp-output-2026-11-16.md`.

### 2026-11-18 — the standalone oracle hangs were one 16-bit bug; warm-VM replay reaches 233k records

Two threads converged on the same day: the Android oracle (`adi_native` against the
patched Bionic images) had been wedging in three successive places, and the lifted
warm-OTP program was being replayed by the new Rust VM (`perun-adi-core::warmvm`).

**The oracle was not wedging in three places.** All three hangs were one defect in the
android-21 Bionic mutex. The 32-bit lock word stores the owner thread id in bits 16..31,
but `pthread_mutex_lock` compares that field against the **full** 32-bit `gettid()`:

```
pthread_mutex_lock+0xb8:  call  __get_thread
pthread_mutex_lock+0xbb:  mov   %ebp,%edx
pthread_mutex_lock+0xbd:  shr   $0x10,%edx        ; owner = word >> 16
pthread_mutex_lock+0xc0:  cmp   0x10(%rax),%edx   ; thread->tid is a 32-bit int
```

while `pthread_mutex_unlock` writes the same field with the same `shr $0x10`, so a full
tid above 0xffff can never match its own 16-bit copy: unlock returns EPERM without
clearing the word, and the next lock of that (recursive, static) mutex futex-waits
forever in a single-threaded process. Observed lock words carried owner fields
`0x391e` and `0x5445`, which are exactly the low 16 bits of two consecutive test pids
(80158 and 87109); `gettid` was in the 0x1xxxx range for both. The host's
`kernel.pid_max` was 4194304.

The three symptoms that had been read as separate bugs — `read(/proc/stat)` in
`sysconf`, `fopen(/proc/filesystems)` followed by `flockfile`, and the static lock
behind `arc4random`'s pthread-atfork registration — are the same pathology. Pinning
`kernel.pid_max=65535` on the rig (a `sysctl`, not a code change; it does not survive a
reboot past the next id cycle unless re-applied) makes the standalone oracle pass:
`=== SUCCESS ===`, exit 0, in well under the 60 s budget. The loader/libc patches
already carried by this lane remain harmless under that precondition but are no
longer load-bearing, which is the right place for them: recorded, not required.

**Corpus v2 is self-consistent.** All five epochs were re-captured from the standalone
oracle in one run each (trace + entry-state dumps, `--no-aslr`), byte sizes unchanged:
`ss_ro` 2,327,328 B, `ss_rw` 0x13000, `ca_rodata` 323,584 B, `ca_rw` 0x5000,
`stack` 0x10000, `heap` 0x40000, `main` 0x19000; traces 612,456,360 B (tM) and
612,372,720 / 612,513,432 / 612,558,696 / 612,558,696 B for the others. The five OTP
payloads are byte-identical to the v1 references
(`f3fd95eb…`, `cf9da8e1…`, `1b383314…`, `5900554d…`, `77fd1b8d…`); only the TSC base
moved, and the RDTSC model (step 4096, base `epoch<<21`) still reproduces every
observed `rax` pair. Two seed ranges were wrong in the first v2 pass and are now
0x5000 (`ca_rw`, reaching `libCoreADI`'s `.bss` end at RVA 0x186168) and 0x13000
(`ss_rw`): both are *file* images followed by zero-filled `.bss`, and any flag stored
in that tail reads as zero to a VM seeded short.

**Warm-VM replay.** The interpreter verifies `rip` plus all 16 GP registers and 16 XMM
registers against every one of the 622,415 trace records and stops at the first
mismatch, printing the last twelve decoded steps. Defects it caught, in the order they
appeared, each a silent state corruption rather than a crash:

* Lifted register indices were in x86 *encoding* order (`ax cx dx bx sp bp si di`),
  while the trace and the VM use ptrace `user_regs_struct` order
  (`rax rbx rcx rdx rsi rdi rbp rsp`). `push %rbp` therefore pushed `rdi` and
  `mov %rsp,%rbp` wrote `rsi`; divergence at record 2.
* `rdtsc` split into the same wrong pair, so the TSC high half landed in `rcx`
  (record 641).
* `PACKUSWB` saturated four words per source instead of eight, zeroing the upper
  halves (record 233,808).
* An immediate operand is `tag, u64, width`; the lifter wrote `tag, u64` and every
  following operand was decoded one byte short (program header rejected on load).

After those, replay runs 233,808 records into tM (and the same point in the other four
epochs) before the next class of divergence: a `fstatat` stub. Stubs currently
replay the recorded GP/XMM state and the return address only. The engine then tests
`st_mode` against `S_IFMT` at libCoreADI RVA 0x59e10, and the `struct stat` that
`fstatat` filled on the caller's stack still holds the pre-call seed, so the branch
goes the wrong way. The same argument applies to any libc call whose output is a
pointer or a struct rather than a register value.

The fix is capture-side and does not change the trace record layout outside one
side file, so the existing 984-byte corpus stays valid: `adi_freeze` gains repeated
`--trace-mem=ADDR:SIZE:TAG` regions and `--trace-mem-out=FILE`.  It resolves the
executable libc mappings from the child's own maps, snapshots the watched regions
at the first record that lands in libc, and at the first record back in the engine
writes every changed 8-byte word as `rec_call rec_ret addr value` (hex).  The call
and return records come from the record counter itself, so a tail-`jmp` excursion
that pushed no return address is covered by the same code path -- the snapshot is
keyed on the excursion, not on the ABI shape of the call.

Only regions the VM actually seeds need watching, which is why the cost is
bounded: a full maps snapshot of this run is 3.6 MiB of writable private memory
across 113 regions, and the four that matter -- `.bss` of the two engine images,
the heap, and the live frame area of the stack -- are named explicitly.  Reading
goes through the child's `/proc/<pid>/mem`, not `PTRACE_PEEKDATA`: the latter
aborts on the first unmapped word inside a large range and reports a word of
garbage rather than an error the caller can act on.

The lifter folds the log into each case bundle as `(rec_call, rec_ret, addr,
value)` records; `warmvm` applies them when it takes the stub with that
`(rec_call, rec_ret)` pair.  Nothing about allocator internals moves across,
so the earlier model -- stubs replay registers, the engine's own allocation
metadata is never read -- stands unchanged; what changes is that a caller-visible
`struct stat`, `iovec`, or output buffer the engine later reads is no longer lost.
Runtime is one `pread` per watched word per excursion (four regions, 92 excursions
on tM), so a re-capture stays in the same seconds-scale envelope as the frozen
runs.

**Gate passed.** After the deltas landed, `warmvm` verifies every trace record and
the OTP against the native reference on all five epochs:

| case | records verified | libc stubs | OTP |
|---|---|---|---|
| tM | 614,673 | 92 | MATCH (28 B) |
| tI | 614,588 | 92 | MATCH (28 B) |
| tE1794862200 | 614,731 | 92 | MATCH (28 B) |
| tE1794863400 | 614,777 | 92 | MATCH (28 B) |
| tE1794865200 | 614,777 | 92 | MATCH (28 B) |

Verification compares `rip`, all 16 GP registers, and 16 XMM registers on every
record; the OTP comparison covers the whole 28-byte buffer (`00 00 00 05`,
`00 00 00 10`, the 16-byte payload, `00 00 00 04`). The TSC bases are the five
distinct fake-clock origins, so the payloads differ from epoch to epoch as they
must -- what matches is byte-for-byte the native computation of each one.

Two seed ranges also had to grow to the *file* end of their segments rather than a
convenient window: `ss_rw` 0x11000 -> 0x13000 and `ca_rw` 0x3200 -> 0x5000 cover
`libstoreservicescore`+0x24c0a0 and `libCoreADI`+0x186168, and both flags the engine
reads early (0x24adc8 and 0x186158) live in the zero-filled `.bss` tail past the
old cut. The heap seed similarly now spans the whole jemalloc arena
(`0x7ffff77ff000`, 0x201000) instead of one 0x40000 window inside it: the engine
walks *below* its allocation cursor into arena metadata, which is why the short
seed failed at record 234,157 with an unmapped read.

Also note the multi-thread question this settles empirically: the traced window
has one thread for all 622,415 records (a single tid, 92 excursions all taken on
it), so the all-threads single-step in the tracer costs nothing here and the
"one thread, deterministic" assumption the stub model rests on is measured, not
assumed.

### 2026-11-18 — Track B: `ProvisioningEnd`, the `adi.pb` state container, and the GSA identity throttle

Track B started from the state file itself rather than from the End disassembly. The
Android oracle writes one file, `adi-data/adi.pb`; if its format is understood, End's
job can be stated as a data transformation and the previous warm-OTP work (Track A)
already consumes the same state. The campaign plan allows an own versioned format for
the final Rust engine and treats Apple disk-format fidelity as a hybrid-testing aid,
not a hard requirement (`research-runs/plan-autonomous-anisette-2026-11-16.md` §4),
so the work split into two questions:

1. what exactly does the native End write, and which parts of it are load-bearing;
2. what must a Rust state container carry so that Rust-End and Rust-OTP agree without
   the Apple libraries.

The first question is now measured end to end; the second is the implementation that
follows this entry.

#### Instrumentation added for Track B

`tools/adi_freeze.c` grew the probes needed to see the state without recording a
multi-gigabyte instruction trace:

* `--trace-fd=SUFFIX:DIR` — dumps every `read`/`write` buffer on an fd whose `open`
  path ends in `SUFFIX`. This produced the three 617-byte warm reads and the single
  End write.
* `--call-log=FILE` — a compact `C depth site target next-ip` / `R depth ret-ip`
  stream. With `--trace-norec` it gives the call tree without the step file; the End
  run produced 971 lines (481 calls).
* `--trace-dump-arg=REG[+OFF|@OFF]:SIZE:FILE` and
  `--trace-dump-ret=...` — memory dumps at the traced entry/return. `@OFF`
  dereferences the register first (`rdi@0x20` is "the pointer stored at `rdi+0x20`"),
  which is how the VM context and the state buffer were sampled.
* `--watch-state`, `--watch-state-offsets`, `--watch-fixed`, `--watch-scan-tag`,
  `--watch-scan-offset`, `--scan-mem=HEX:TAG`, `--scan-at-path`, `--scan-dir`,
  `--maps-out` — hardware read watchpoints and whole-map scans at a chosen harness
  trigger.

Two instrument traps cost runs and are worth recording. The register dump limit was
four per kind while a five-argument function was being sampled; the tool now allows
eight. And in zsh, `--scan-mem=$var:tag` is parsed as a parameter modifier — the
colon disappears and the value becomes `…dpim`; the correct spelling is
`--scan-mem="${var}:tag"`. The harness gained `ADI_CODE_ONLY=1`, which returns
immediately after the post-config `ADIGetLoginCode`, so a state mutation can be
classified without ever starting a provisioning session or touching the network.

`adi_native` was rebuilt (NDK r27c, android-21 x86_64, PT_INTERP patched to
`/tmp/pa.so` → the sysroot linker) and is 30,664 bytes. `adi_freeze3` is built with
the host `gcc -O2 -Wall` and is 49,352 bytes.

#### End's real call path and the state write

`uv5t6nhkui` (libstoreservicescore `0x1c58c0`, 764 bytes) reserves `0x1030` bytes of
stack, lays out a `0x1000`-byte buffer and a `0x1028`-byte marshalling structure, and
calls `asabc800ag+0x290` (`0x1c63e0`). The End call-log then shows:

```
uv5t6nhkui+0x244            -> asabc800ag+0x290
asabc800ag+0x3bf            -> 0x1c5d60                 (unnamed state-check thunk)
asabc800ag+0x9d2d           -> libCoreADI:vdfut768ig+0   (the engine)
```

Inside `vdfut768ig` (`0x87550`, `0xb8ba3` bytes) the file operations are ordinary
libc calls from the flattened body:

| site (RVA) | call | role |
|---|---|---|
| `0x4081b` | `open64` | open the state file |
| `0x40897` | `ftruncate64` | truncate to the exact size |
| `0x408f3` | `write` | one write of the whole file |
| `0x40951` | `fstat64` | post-write stat |
| `0x1c5e5` | `close` | close |

The write site is `vdfut768ig+0x408f3` = `0xc7e43`. At that instruction the calling
convention is `rsi = state buffer` (held in `[rbp-0x518]`), `rdx = length` (held in
`[rbp-0x30]`), `rdi = fd`; the code is `mov -0x518(%rbp),%rsi; mov -0x30(%rbp),%rbx;
mov %rbx,%rdx; call *%rcx`. Breaking there with `--trace-dump-arg` captures the exact
bytes the native engine is about to persist.

The measured sequence under `strace -y` (full fresh cycle, ASLR on) is:

```
openat(AT_FDCWD, "<cwd>/adi-data/adi.pb",
       O_WRONLY|O_CREAT|O_NOFOLLOW, 0664) = 7
ftruncate(7, 619) = 0
write(7, <buffer>, 619) = 619
close(7)
```

(The `strace` filter covered openat/open/write/ftruncate/close/rename/unlink; the
`fstat64` between write and close is visible in the call-log, not in that `strace`
file.) There is no temp file, no rename and no second write: the file is truncated
to the final size and overwritten in one operation, and the call-log window contains
no `fsync`. This is the write-side contract a Rust serializer must reproduce if it
wants the native reader to accept it.

Two log-reading traps follow from this. The tracer prints register values in hex
without a prefix, so `rdx=269` in the write log is `0x269` = 617 bytes, and the warm
read of the file is the whole 617 bytes, not 269. And the buffer captured at the
write call starts with the container header, so the file is exactly `buf[0..len]` —
there is no framing added by libc.

Immediately before the open/truncate/write, at `vdfut768ig+0x3597c` (`0xbcecc`), the
engine calls `libCoreADI:fp_dh_38fa04bb` (`0x149170`, `0x22d39` = 142,649 bytes). The
call is an indirect CFF table call; at entry the registers are a VM context, not a
plain `(out, in, len)` triple: `rdi` points to a stack frame whose `+0x20` holds a
heap pointer, `rsi` points at a libCoreADI rodata table at RVA `0x48e80` (16-byte
key-like prefix, then four 8-byte ASCII rows, then 16-byte blocks), `rdx = 0x2a`,
`r8` is a per-run 32-bit value, and `rcx` is the function's own entry. The function
returns the sentinel `0x7f3c7ec0`, which the caller compares at `0xbcedd`. Stepping
the first call to its return took 52,064 records. The call is on the state-writing
path, but calling it "the serializer" would overstate the evidence: the CFF body has
not been lifted. What is proven is that the complete file buffer exists at the write
site, and that this 142 KB virtualized function is the last non-libc call before the
file I/O.

#### The container anatomy

The file is **not** protobuf, despite the name. It is a fixed big-endian header, a
variable-length blob, and a fixed 580-byte tail:

```
offset  size      field
0x00    4         u32 BE version = 1
0x04    4         u32 BE n
0x08    n         blob
0x08+n  580       tail
total   8 + n + 580
```

Every observed state obeys `size = 8 + n + 580`:

| run | size | n | sha256 (first 16 hex) |
|---|---:|---:|---|
| WORK reference (warm) | 617 | 29 | `99147e4d6e461dcb` |
| uC1 post-End | 617 | 29 | `6222ad8d356aee5d` |
| tb-end1 (tracer, no-ASLR) | 617 | 29 | `16c6379c38645fb4` |
| tb-end-noaslr | 617 | 29 | `20abf95233af4e94` |
| tb-end2 (strace, ASLR) | 619 | 31 | `b2a24e559e7f079a` |
| tb-end-aslr | 618 | 30 | `b6593544b27fac68` |
| tb-prov2 | 612 | 24 | `f63d9f0b3ae6db00` |
| tb-serial1 (fresh identity) | 617 | 29 | `2817325715576158` |
| tb-write1 (fresh identity) | 617 | 29 | `2c909b1945000f42` |

The variable `n` is not a version artifact: it changes with ASLR and with the
provisioning attempt (24, 29, 30, 31 observed), while the tail is always 580 bytes.
The file is read whole on the warm path (617 bytes for the 29-byte blob), and the
version is checked before anything else: `version=2` and `n+1` both produce
`GetLoginCode=-45061`.

#### Integrity: no unchecked byte in the file

The mutation matrix was run through `ADI_SKIP_PRECONFIG=1 ADI_CODE_ONLY=1`, which
stops after the state verdict and never contacts Apple. Against the 617-byte
reference state:

| mutation | `GetLoginCode` |
|---|---:|
| baseline | 0 |
| `tail[0:112] = 0` | -45061 |
| `tail[0:112] = random` | -45061 |
| `tail[112:580] = 0` | -45061 |
| `tail[112:580] = random` | -45061 |
| `blob = 0` | -45061 |
| `blob = random` | -45061 |
| `version = 2` | -45061 |
| `n + 1` (parse) | -45061 |

So the state is authenticated as a whole: there is no plaintext or ignored padding
region. A Rust reader must reject any byte change just as strictly, and a Rust writer
must produce a MAC that covers header, blob and tail.

#### Binding: identity, not path

The Gate-0 note had recorded an apparent absolute-path binding. It does not survive a
controlled copy. The warm reference state (`99147e4d…`) and the uC1 post-End state
(`6222ad8d…`) both answer `GetLoginCode=0` when placed in a fresh directory, with no
file left at the original provisioning path. The earlier "rejected elsewhere" result
was almost certainly the harness: `adi_identifier` is a per-directory file, so a
directory without a copy generates a new identity, and a new identity is rejected by
the state. The state does not encode the directory.

The identity binding is narrower than "the device identity file". Mutating the
16-byte `adi_identifier` one byte at a time:

* changing any byte in `id[0..8]` → `-45061`;
* changing any byte in `id[8..16]` → `0`.

So the state is bound to the **first 8 bytes** of the identifier only. In this
harness the first 2 bytes become the 4-hex `adiIdentifier` passed to
`ADISetAndroidID`, bytes 2..9 become the 16-hex `X-Apple-I-MD-LU`, and all 16 bytes
become the dashed `X-Mme-Device-Id`. The measured partition says the MAC/key input
is the first half of that file; the last half (including the tail of the LU string
and the whole UUID rendering) is not checked. This is consistent with the harness's
own identity layout and is the rule a Rust identity-binding must reproduce.

`ADISetAndroidID` itself is stricter than the old 4-hex example: in the current
harness `ADISetAndroidID("8e3c")` returns `-45001`, while the full 16-hex form
returns 0. The old capture that showed a 4-hex success was a different call shape;
the current oracle wants eight bytes.

#### The 580-byte tail is layered, not random

Byte-by-byte comparison of the fixed-base runs shows the tail is three regions:

| tail range | length | behaviour |
|---|---:|---|
| `0..16` | 16 | identical in every fixed-base run, across identities and sessions |
| `16..112` | 96 | identical for runs of the same identity at fixed base; changes with identity |
| `112..580` | 468 | changes on every provisioning run (entropy ≈ 7.9 bits/byte) |

The first 112 bytes are therefore not a per-session nonce: four runs with the same
identity but different CPIM/ptm/tk (WORK, uC1, tb-end1, tb-end-noaslr) agree on all
112 bytes while their `112..580` regions differ. Two fresh identities at fixed base
agree on bytes `0..16` but diverge from byte 16 onward. Under ASLR the first 112
bytes change as well, so at least the first 16 are tied to the load layout rather
than to the device. A plausible reading is a serialized key schedule or an
address-keyed header followed by an identity-wrapped 96-byte record and a
session-encrypted body; that reading is a hypothesis, not a lifted structure. The
practical consequence is the same either way: the tail cannot be regenerated from
the identity alone, and any byte-exact Rust writer would need the address-dependent
material as well.

The blob is layered too. At fixed base and with the session value this lane returns
(`0x210168c6`), it is a 29-byte constant (`sha256` prefix `935f65b3c51d390a`) across
identities and provisioning runs. ASLR runs have different blob lengths and contents.
That makes the blob a function of the environment/session, not of the device identity;
it is still covered by the integrity check.

#### Apple server behaviour observed on this lane

A full cold cycle on 2026-11-18 was:

```
GET  https://gsa.apple.com/grandslam/GsService2/lookup                  -> 200 (25,613 B)
POST https://gsa.apple.com/grandslam/MidService/startMachineProvisioning -> 200 (1,109 B)
     decoded SPIM: 347 B
     CPIM produced locally: 276 B
POST https://gsa.apple.com/grandslam/MidService/finishMachineProvisioning -> 200 (672 B)
     ptm 487 B + tk 16 B
```

On failure the finish endpoint answers **HTTP 433** with a plist body, not a 403.
The body's `Response.Status.ec` is authoritative; the observed failure was:

```
HTTP 433
ec = -29002
em = "This action could not be completed because of a server error. Try again."
```

The same `-29002` had been attributed to a frozen or stale clock at provisioning
time. Today's differential shows that clock staleness cannot be the whole story:
after several successful cold cycles with one `adi_identifier`,
`finishMachineProvisioning` returned 433 `-29002` consistently, including with
`--epoch=$(date +%s)`. Generating a fresh random 16-byte `adi_identifier` and
re-running with the tool's normal frozen epoch succeeded on the first attempt. In
that differential the time was not the variable; the identity's provisioning
history was. Whether a frozen clock is a second, independent trigger is not
established by these runs -- it may have been the same identity effect in the
earlier observations.

Operationally: use a fresh identity for every fresh-End experiment, and do not retry
a rejected finish in a loop. Warm replays (`ADI_SKIP_PRECONFIG=1`, offline SPIM) do
not touch the server at all. `-29003` (`environment mismatch`) is documented in the
harness as the identity/CPIM-envelope mismatch; it was not re-measured this round.
`-45061` is local (state rejected or not provisioned); `-45001` is local
(`SetAndroidID` argument shape). Neither is a server verdict.

The GSA-side constraints recorded earlier still apply to the live ladder:
`X-Mme-Client-Info` must describe the same platform as the ADI lane (Android here),
and `gsd.apple.com` rejects `text/x-xml-plist` — use `text/xml`. These are separate
from the ADI crypto and should not be read as state failures.

#### What this means for the Rust state format

For the final engine the format does **not** have to be Apple's 617-byte container.
The plan's pragmatic rule is explicit: the product needs Rust-End ⇄ Rust-OTP
agreement on a versioned own format; Apple disk fidelity is for hybrid testing. The
measured facts that the own format must preserve are:

* the full provisioning record — session, CPIM (276 B), ptm (487 B), tk (16 B),
  identity and the time of provisioning — because OTP consumes exactly these;
* a version and exact length fields, with strict rejection of any mismatch;
* an integrity tag over the whole record, not over a payload only;
* binding to the first 8 bytes of `adi_identifier`, and explicit rejection of a
  state presented with a different identity;
* a single atomic write path (truncate to final size, one write, close) with no
  partial-file state.

The Apple container stays useful as an interop codec: parse `version/n/blob/tail`,
preserve the tail opaquely, and round-trip byte-for-byte. That gives the private
corpus a lossless path into Rust tests without pretending the tail is understood.

#### The Rust implementation: PERUNST v1

The first Rust artifact lives in `crates/perun-adi-core`: `sha256.rs` is a
dependency-free SHA-256/HMAC-SHA-256, and `state.rs` is the state container plus
the Apple codec. `Cargo.toml` still has no dependencies.

The own format keeps the measured requirements literal:

```text
offset  size  field
0x00    8     magic "PERUNST\0"
0x08    4     format version = 1, BE u32
0x0c    4     flags = 0, BE u32
0x10    4     body length, BE u32
0x14    32    HMAC-SHA-256 tag over bytes 0x00..0x14 and the body
0x34    ...   TLV body
```

```text
tag  field           length
1    identity        8
2    session         4
3    provisioned_at  8
4    cpim            276
5    ptm             487
6    tk              16
7    spim            variable, optional
```

The body is canonical: strictly ascending tags, each tag at most once, exact
fixed lengths, no padding, no trailing bytes, and all mandatory tags present.
`open` rejects a bad magic, a non-1 version, non-zero flags, a declared length
that differs from the remaining input, an unknown, duplicate or out-of-order tag,
a wrong field length, and a missing field. The tag itself covers the header
prefix and the whole body, so every byte of the file is authenticated, matching
the native matrix where even zeroing a region yields `-45061`.

Binding is to `identity[0..8]` only. The tag key is
HMAC-SHA-256(`KEY_CONTEXT`, `identity[0..8]`) with
`KEY_CONTEXT = "perun-adi state key v1"`, while bytes 8..15 of the
`adi_identifier` presented to `open` are accepted and ignored. That is the
measured native split: changing a byte in the first half rejects, changing the
last half does not. The caveat is written into the module docs: this is an
integrity and cross-device-copy check, not an adversarial authentication
boundary. The derivation is public, and the CPIM/PTM/TK are stored in the clear;
confidentiality remains the transport's job.

`store` mirrors the native write-side contract: open write+create without the
truncate flag, `set_len` to the final container size, one `write_all` of the
whole buffer, close on drop. No temp file, no rename, no second write. `fsync`
is deliberately absent because the measured native writer does not call it
either; adding it would change the durability contract without evidence.

`AppleState` is the interop codec, not the engine. `parse` requires the exact
`len = 8 + n + 580` relation, takes `n` from the header, and preserves the
version, the blob and the opaque 580-byte tail byte for byte. It does not
pretend to authenticate the tail; `is_native_supported` is the separate
version-1 gate. The gated local test `PERUN_APPLE_STATE=<path>` round-trips the
three captures used here — 617/n29, 619/n31 and 612/n24 — without committing
any of their bytes.

The unit tests pin the FIPS 180-4 and RFC 4231 vectors, incremental hashing
across the block boundary on both sides, one-bit mutation of every
sealed byte, every truncation prefix, the canonical-order and duplicate-tag
rejections, first-half versus last-half identity binding, and the file
store/load path including truncation of a longer pre-existing file.

#### Campaign status at this point

* **Track A — closed.** The warm VM verifies five epochs record by record
  (614,588–614,777 records each, 92 libc-stub excursions), and reproduces the native
  28-byte OTP byte-for-byte: `f3fd95eb…` (tM), `cf9da8e1…` (tI), `1b383314…`,
  `5900554d…`, `77fd1b8d…` (three frozen epochs). Local clippy/test are green and CI
  run `44283397063` on `8ae9554` is green.
* **Gate 0 — closed with a correction.** The Android oracle's three "different"
  hangs were one android-21 Bionic mutex defect: the owner tid is stored in 16 bits
  and compared against the full 32-bit tid, so a process id above 0xffff leaves a
  static mutex locked forever. `kernel.pid_max=65535` fixes the rig; the setting is
  global and does not survive a reboot. The earlier path-binding claim is retracted
  above.
* **Track B — measured; Rust foundation landed.** End's file contract, the
  container, the integrity/binding matrix, and the tail's three-layer behaviour are
  measured. `sha256.rs` and `state.rs` now implement the own PERUNST v1 container and
  the Apple interop codec and their tests; what remains is the Rust-End ⇄ Rust-OTP
  parity gate and the Rust `ProvisioningEnd`. The CFF body of `fp_dh_38fa04bb` is not
  lifted; the 142 KB function is recorded as the last non-libc call before the write,
  not claimed as understood.
* **Track C — opened; the Start input is closed, the transform is not.** The
  347-byte SPIM anatomy is measured (`spim.rs`): 264 payload, Body B length and
  version, 52 Body B bytes, a 20-byte opaque tag, three ignored padding bytes.
  Body B is the SPIM tail copied verbatim (`23/23`), so it needs no producer.
  Start is entropy-driven: `session16` and the 32-bit session come from the
  40-byte `/dev/urandom` draw, not from the SPIM, the identity or the clock.
  Still open: the Body-A `[0x40..0xa0)` transform (deterministic in SPIM,
  identity `[0..8)` and epoch), the 32-byte digest, and the planter genesis
  (`0xdd511`, WeaveFeeds, mixer-14). Track D remains after B's parity gate.

The private artifacts for this entry live under the rig's `cases/tb-*` directories
(0700), with raw state bodies, CPIM/ptm/tk and dumps kept local. Only sizes, hashes,
RVAs, opcodes and counters are reproduced here.

### 2026-11-18 — Track C: Start is entropy-driven; the SPIM anatomy is closed

Track C was opened with the cheapest measurable questions rather than with the
planter lift: which CPIM sections are already present in the Start input, and
which inputs actually move them. The existing corpus (23 SPIM/CPIM pairs across
15 case directories) is correlational and, as the first pass showed, easy to
misread: several of those runs replayed one frozen entropy stream. It was
therefore followed by a controlled matrix on the local rig -- one input changed
per run, everything else held byte-identical, a fresh process and a fresh
directory per run, constant cwd and file names, `--no-aslr`, the offline SPIM
path, and the 276-byte CPIM compared byte for byte.

The matrix inputs were the byte bodies of `spim.bin` and `adi_identifier`, the
freezer's `--epoch`, `--urandom-hex` (the 40-byte `/dev/urandom` draw) and
`--rng-hex` (the 16-byte `getrandom` draw). Repeating a run with the same four
values is byte-identical across processes, so the transform is a pure function
of them; it is not a hidden counter.

#### The SPIM anatomy (closed)

`ADIProvisioningStart` consumes exactly 347 bytes. Every other length is
rejected with `-45033`, which the error table names `invalidDataBody`:

```text
offset  size  field
0x000   264   server payload (opaque)
0x108   4     Body B length, BE u32 = 52
0x10c   4     Body B version, BE u32
0x110   52    Body B
0x144   20    integrity tag
0x158   3     ignored padding
```

The boundary was measured one byte at a time. Truncating to any length from
320 through 346 is refused, and appending even one byte is refused. Flipping
any bit in `[0x000..0x144)` is refused with `-45033`, as is zeroing the tag.
Flipping bits in `[0x158..0x15b)` is accepted, and the emitted CPIM is
bit-identical: SHA-256 of the 276-byte container is unchanged, not merely the
session block, so those three bytes are true padding.

The tag `[0x144..0x158)` is not identity-bound. The same SPIM is accepted with
a different identity, and the identity can be changed without touching the
tag. No standard hash of the flat prefix, of the Body B, or of any of their
concatenations reproduces it (MD5/SHA-1/SHA-256/SHA-3/BLAKE2s, both
endiannesses), and the tag bytes do not occur in either library. Start rejects
a zeroed tag, but a bit-flip anywhere in it gives the same `-45033` as a bit
flip in the payload, so the rejection does not distinguish "signature" from
"checksum over parsed fields". The tag is therefore carried as an opaque
authenticated field: we validate the structure and preserve the tag on
re-encode, and we do not claim to verify it.

Body B sits inside that authenticated region and is a straight copy:

```text
CPIM[0xd8..0x114] == SPIM[264..324]     23/23 local pairs, all swap runs
```

`CpimLayout::from_spim` now takes a parsed `Spim`, so an invalid length or a
wrong Body B length word cannot reach the splice. This closes boundary (e) of
the six in the campaign plan without needing a producer in the Rust fold.

#### CPIM attribution matrix (controlled)

Regions are CPIM-relative. The first 4 bytes are the constant version 5, and
`0xd8..0xe0` holds the Body B length/version words copied from the SPIM.

| varied input | CPIM bytes that move | reading |
|---|---|---|
| entropy draw (40 B) | `[0x04..0x14)` and `[0x18..0xd8)` | session16, Body A and digest are entropy-derived |
| epoch, +100 s or +3600 s | `[0x98..0xd8)`, 64 B | epoch enters the Body-A tail and the digest |
| identity byte `[0..8)` | `[0x58..0xd8)`, 128 B | identity enters Body-A offset 0x40 and the digest |
| identity byte `[8..16)` | none | the last eight identity bytes never enter the container |
| a different valid SPIM | `[0x18..0xd8)` and `[0xe0..0x114)` | Body A+digest change; Body B is copied from the new SPIM |
| SPIM tag `[0x144..0x158)` | rejected | Start authenticates it before any CPIM byte |
| SPIM padding `[0x158..0x15b)` | none | never read |

Two results overturn earlier readings.

First, `session16` is not tied to SPIM, identity or epoch. The earlier corpus
table (one block per 32-bit handle) was an artifact of the frozen entropy
stream: the same `/dev/urandom` pattern was replayed into every run, so runs
that shared a frozen stream also shared the handle and the block. With the
draw varied and everything else fixed, the handle and `session16` both change;
with the draw fixed, both are reproduced even when the SPIM or the identity
changes. The corpus correlation is fully explained by the shared draw.

Second, the block is not a direct slice of that draw. Flipping any one of the
40 bytes changes all 16 bytes of `session16` (15/16 for three of them) -- the
avalanche of a hash or a DRBG; a sliced buffer would change one byte. The
16-byte `getrandom` stream has no effect on this lane in the matrix, so the
consumer is the 40-byte `/dev/urandom` draw. No plain MD5/SHA-1/SHA-256/SHA-512/
SHA-3/BLAKE2s of that draw, and no 4- or 16-byte window of those digests,
reproduces either the handle or the block. The exact KDF is not identified. The
measured law is: "deterministic in the 40-byte draw, avalanche across it",
not "equal to its first 16 bytes".

The matrix does not prove `session16` is independent of the handle -- both are
outputs of the same draw, so a derivation from one to the other cannot be
excluded by varying the draw alone. It does prove that SPIM, identity and
epoch are not inputs to either, and that the old "session decides session16"
reading has no evidential support left.

#### Body A and the digest

Body A starts at CPIM `0x18`, is 160 bytes, and ends at `0xb8`; the digest is
`0xb8..0xd8`. Under the controlled matrix:

* Body A `[0x00..0x40)` (CPIM `0x18..0x58`) is independent of the identity, but
  changes with the SPIM and with the entropy draw.
* Body A `[0x40..0xa0)` (CPIM `0x58..0xb8`) changes with the identity.
* The last 32 Body-A bytes and the digest both move with the epoch, and both
  move with a different draw; no run showed the digest constant while the
  tail changed.
* The digest is not a plain hash of the serialized Body A, of the SPIM
  prefix, or of their concatenations, with or without the epoch appended in
  BE/LE u32/u64/decimal/hex. It is also not `HMAC(key, bodyA)` over any of the
  byte strings we can name. It is either computed over a parsed internal
  structure or keyed with material the library holds privately.

So the deterministic story is: Start draws 40 bytes, derives `session16` and
the 32-bit session from that draw, mixes the draw with the SPIM and identity
`[0..8)` into Body A, and derives the 32-byte digest from the result and the
clock. Body B is copied. Identity `[8..16)` and the SPIM padding are never read.

#### Plan correction

The Track C acceptance criterion in the campaign plan -- "byte-exact CPIM on
three fresh SPIMs not used during derivation" -- is underspecified: a CPIM is
not a function of `(SPIM, identity)` alone. It also needs the entropy draw and
the clock. A Rust Start cannot reproduce a *native* CPIM from a fresh SPIM
unless it also receives the native draw and epoch, and fixing only the clock
will fail on `session16`.

The right split is:

* **Product path (Rust End -> Rust OTP):** Rust Start draws its own nonce and
  session, derives Body A and the digest with its own KDF, and records the draw
  in the PERUNST state. Parity is Rust-to-Rust, which the plan already allows
  for the own format.
* **Hybrid path (native CPIM -> Rust End -> Rust OTP):** store the native
  276-byte CPIM in the state and consume it; no KDF reproduction is needed.
  This is the path the private corpus can exercise today.
* **Cold live acceptance (Apple accepts a Rust CPIM):** still needs the real
  KDF and the real Body-A transform. That remains Track C's open frontier, and
  the controlled matrix is its differential oracle.

`spim.rs` pins the anatomy and the tag/padding opacity; its tests are
synthetic. The corpus checks above (23/23, the matrix rows) are the measured
part and stay local under the privacy rule.

#### The state layer becomes executable

The library tests now cover the same contract from a shell. `adi_state` is a
small harness binary, not the product API:

* `seal --identity <raw16> --state <out> --session <u32|0x..> --cpim <276>
  --ptm <487> --tk <16> [--spim <347>] [--at <unix>]` writes a PERUNST v1
  container; `--at` defaults to the current time and exists so the vector is
  reproducible. The alternative form `seal ... --capture <dir> --session
  <u32|0x..>` reads the same four sections from a native case directory and
  builds the record through `ProvisioningRecord::from_apple_capture`.
* `open --identity <raw16> --state <in> [--summary] [--capture <dir>]`
  verifies it and prints it; `--summary` prints the one-line
  identity/session/time/section-length form, without the secret bodies, and
  `--capture` re-materializes the native `cpim.bin`/`ptm.bin`/`tk.bin`/
  `spim.bin`/`session.bin` files from the record.
* `apple-inspect --state <adi.pb>` prints the Apple header (`bytes`, `version`,
  `native_supported`, `blob_len`, `tail_len`) and, when the blob has the 276-byte
  CPIM shape, its version, session, digest and Body B metadata.
* `apple-roundtrip --state <adi.pb> --out <copy.pb>` proves the codec is
  byte-exact.

Two more decisions are now enforced in code:

1. `store` creates the file at `0600` (and reapplies the mode through
   `set_permissions`, because `create` does not change an existing wider inode's
   mode). The native state is `0664`, but the own format carries CPIM/PTM/TK in
   the clear, so private-by-default is the correct asymmetry.
2. `Identity` is the single 16-byte type; `state::open`/`load` take it instead of
   a raw array, so "first 8 bytes bind, last 8 are ignored" is expressed by the
   API rather than by a comment. `Identity::random` reads `/dev/urandom` and
   rejects a constant 16-byte draw; `Identity::write` sets `0600`.

`tests/state_cli.rs` closes the same-process gap: it runs the built binary twice,
so the sealed file is the only channel between the writer and the reader. The checks are:
`seal` succeeds and produces mode `0600`; `open --summary` returns the session and
all four section lengths; a mutation in the first half of the identity fails with
`different identity`; the same mutation in the last half is accepted. The test
uses only synthetic bodies.

The `PERUN_APPLE_STATE` gated test was run manually against three native
captures (617/n29, 619/n31, 612/n24). Each parsed and re-encoded byte-for-byte,
including the opaque tail; the bodies never entered the repository.

#### The hybrid path is closed on the container side

The plan's three paths now map to three concrete entry points in
`perun-adi-core`:

* **Hybrid (works today).** `ProvisioningRecord::from_apple_capture` takes a
  native Start/End capture (CPIM 276 B, PTM 487 B, TK 16 B, the 32-bit session,
  the optional SPIM) plus the harness `Identity`, and stores it in a PERUNST v1
  container. `adi_state seal --capture <dir>` and
  `adi_state open --capture <dir>` are the two directions. The CPIM is
  opaque -- no byte is interpreted or re-derived -- and the round-trip is
  byte-identical on the private `tb-end1` capture: `cpim.bin`, `ptm.bin`,
  `tk.bin`, `spim.bin` and `session.bin` all compare equal, and the container
  is 1219 bytes at mode `0600`. `tests/state_cli.rs` pins the reader side and
  the writer side in two separate processes.
* **Product (Rust-to-Rust).** Still needs the Rust End serializer and the Rust
  OTP mock to agree on the PERUNST record; the state layer is the file contract
  and is now exercised.
* **Cold live (Apple accepts a Rust CPIM).** Still blocked by the missing KDF
  and Body-A transform, both now measured only as differential laws.

The hybrid path is honest about its boundary: it proves the container, not the
crypto. A native CPIM sealed here will be consumed by a Rust OTP only if the
Rust OTP implements the same CPIM *semantics* that the native OTP does -- which
Track A's warm VM already demonstrates on the captured state, but not yet on a
re-serialized CPIM.

`adi_state` also writes the identity at `0600` (`Identity::write`) and the state
at `0600`; the native `0664` is kept only for files the native engine owns.

## 2026-11-21 — The planter genesis is a fixed circuit, and its window law is closed

The planter frontier from the Track C entry (2026-11-18) is the map
`arena -> seven 256-byte windows`. This entry records what that map is, as
far as it can be measured without transcribing the fifteen round bodies:
its shape, its data channels, its outputs, and the exact law of the output
stage. Raw SPIM/planter bytes and the core dumps remain in `/tmp/opencode`
under the privacy rule; only sizes, RVAs, offsets, opcodes and counters are
reproduced.

**The frontier is a straight-line circuit, not a branch network.** Replaying
`gcore` checkpoints taken at RVA `0xDD511` in Unicorn, with every `PT_LOAD` and
the saved register file rewritten before each probe, the real A1 arena and
four independent random arenas execute **171 016** instructions each, end with
the same `RBP` (`0x7fffffffa1b0`) and `RSP` (`0x7fffffff5ce0`), and perform the
same **1852** store events into the planter frame. The SHA-256 of the whole
executed PC sequence is byte-identical on A1 and on three random arenas. So
there is no data-dependent branch on this path: everything the circuit does is
decided by the values it loads, and the structure is fully visible at run time.
The 1852 store events decompose exactly:

    7 windows x 256 byte-stores  = 1792 events   1792 bytes
    15 rounds x 4 dword-stores   =   60 events    240 bytes
                          total  = 1852 events   2032 bytes

with **zero** writes back into the arena: the arena is a pure input, and the
seven windows plus the schedule are the only outputs.

**Instrument failure found, and one earlier claim withdrawn.** Unicorn does not
instrument a translation block that was generated before a memory hook was
installed, and a hook added after the first `emu_start` therefore reports
nothing even though it is live. This was proven on a four-instruction synthetic
machine (`hook_probe.py`): hooks before the run see 3 reads, a hook added after
a completed run sees 0, and the same hook sees 3 again after `ctl_flush_tb()`.
Every zero read count in this campaign's earlier probes was that artefact, not
a property of the guest. Re-measured with hooks installed before the first
entry and the TB flushed, the planter stage reads the 240-byte arena **exactly
once per byte**, 240 reads over 16 PCs, in 15 rounds of 16 -- the block-column
pattern of a transpose, not the probe pattern of an S-box network. The earlier
note that called `0xDD946` an S-box round and `P` a "byte-level S-box network
over 16 bytes" is withdrawn; `0xDD946` is inside the flattened dispatcher
(`movsxd rax, [r14+rax*4]; lea rcx; add rcx, rax; jmp rcx`), where `r8/r9/r13`
load the CFF tables and `r14` is the dispatch table itself.

**The arena reaches the windows only through 64 schedule bytes.** The stage
writes 60 dwords at `planter+0x18D0` from four store PCs
(`0xE090F` `+0x00`, `0xE09B7` `+0x0C`, `0xE09D5` `+0x04`, `0xE09F5` `+0x08`),
four dwords per block, one round per block, then — before the window loop —
**reads sixteen dwords back**, `schedule[0xB0..0xF0)`,
at `0xE0C1F..0xE117D`. Patching the schedule at the first of those loads and
diffing the windows splits it cleanly:

| patched region | differing window parameters (of 63) |
|---|---|
| `schedule[0x00..0xB0)` | 0 |
| `schedule[0xB0..0xF0)` | 51 |

So the first 176 bytes are dead output, and only the last five arena blocks
(`arena[160:240]` = `SPIM[168:248]`) can reach the windows. That supersedes the
2026-11-20 statement that the schedule "is never read" and the related claim
that `arena[160:240]` sufficiency was an unexplained property: it is exactly
those 64 live bytes.

**The cross-block coupling is one byte at `p ^ 3`, affine, with four fixed masks.**
240 single-byte probes on the fixed lab: flipping arena byte `p` of block `b`
moves all 16 bytes of `S[b]` and exactly one byte of `S[b+1]`, at position
`p ^ 3` (0 deviations). Sweeping that source byte over 0..255 at each of the 16
positions, the curve `v -> S[b+1][p^3]` is GF(2)-affine at **16/16** positions
in the real A1 context. Separating the curve into its linear part and its
constant fixes the shape:

* the **linear part** is a fixed 8x8 GF(2) matrix that depends only on `q mod 4`,
  not on the block, not on the lineage wave, not on the context: 30 (block, q)
  positions x 4 unrelated random arenas, 0 deviations; the four matrices are
  rank 8, hence byte bijections; A1 and C give the same four (`ctx_free2.py`,
  `masks.py`);
* the **constant** is the context-dependent part. It carries `R_b`'s
  dependence on the whole 16-byte block, and it is why the map is not a
  separable per-byte table;
* none of the four matrices is a xorshift or a GF(2^8) multiply in the tried
  polynomials, so they are carried as four 256-byte tables, not formulas.

The round read order is the fixed permutation
`01 06 03 0a 00 04 09 0f 08 0b 02 05 07 0c 0e 0d` by position, identical in all
fifteen rounds and all lineages (measured from the arena read PCs). With `S[b]`
separable (mixed fourth difference zero on all 15 blocks, from the 2026-11-20
pass) the output stage is therefore

    S[b][q] = R_b( x_b )[q] ^ M_{q mod 4}( x_{b-1}[q ^ 3] ) ^ const

and `R_b` is the round body: fifteen 16-byte mixing maps, the only remaining
unknown substance of the genesis. Four of the sixteen coefficient bytes of the
coupling (`M0..M3`) are already in hand.

**The window law closes at nine bytes per window.** Every one of the 1792 window
bytes is written by one byte store in a single 256-iteration loop
(`0xE1F74..0xE26DE`), one store PC per window (`0xD60`=`0xE2441`,
`0x1F30`=`0xE24C9`, `0x1A00`=`0xE2508`, `0xC50`=`0xE25A4`, `0x2460`=`0xE25C2`,
`0x1280`=`0xE2626`, `0x1390`=`0xE26AA`). A loop whose only per-iteration datum is
the index byte must be affine in that index; measured, it is:

    w[i] = c ^ XOR_{k : bit k of i set} basis[k]

on **A1, A2, B, C, D, E and F for all five canonical windows**, and the eight
canonical basis bytes have GF(2) rank 8 on every capture, which is exactly why
`w` is a permutation. The nine-byte `Params` is therefore a total description of
a canonical window, not an approximation: `perun-adi-core::planter` now exposes
`Window::params()`, `Window::from_params()`, `PlanterWindows::canonical_params()`
and `PlanterWindows::canonical_basis_ranks()`, and the gated corpus test asserts
rank 8, the byte-exact `from_params` round trip, and the invariance of the five
constants on all seven captures. (`from_params` was validated by replaying the
canonical tables through the Rust evaluator; the C `+0xC50`/`+0x1280` extras do
**not** obey the law on any of the seven captures -- an earlier note that called
them affine was reading the intermediate `pre-A1` replay, where they are not
yet filled, and the final snapshots are not affine. Their role stays open.)

**What is closed, and what is not.** Closed: the arena slice (`SPIM[8:248]`,
240/240), the stage shape (fixed straight-line circuit, one PC trace), the block
map (15 × 16 bytes, block-local read, one-byte `p ^ 3` back-coupling,
all 240 bytes read exactly once), the live slice (`schedule[0xB0..0xF0)`,
16 dwords), the output law (nine-byte affine per canonical window, rank 8), and
the Rust types that own all of it. Not closed: the fifteen round maps `R_b`
themselves -- 15 × 16 output bytes, each a function of its own 16 input bytes
plus one byte of the previous block. That is the whole of the remaining planter
genesis; the port does not guess it.

**A port attempt withdrawn, and the rule it leaves.** Transcribing the
dispatcher block `0xDD946` as a 16-byte S-box round produced a wrong answer,
because the block is a CFF dispatcher and its `[r8+...]`/`[r9+...]`/`[r13+...]`
loads are table indirections, not round arithmetic. The rule re-learned here is
the one the Windows lane already paid for: an obfuscated body is lifted from
**measured** input-output pairs, not from a disassembly reading of its control
flow. For `R_b` the measurement is available and cheap -- hold one block, sweep
its 16 bytes, read the next block -- and the next entry will carry the fifteen
assembled `R_b` (or a proof that one round function with a context schedule
serves all fifteen), followed by the same 7-capture parity gate that
`planter_corpus` already runs.

## 2026-11-21 (later) — the goal is pure Rust, and the port is one round, not fifteen

The campaign's objective is now explicit: **a full ADI/Anisette implementation in
Rust, with no Apple binary anywhere in the runtime path** (the native images stay
only as a temporary oracle during development), and work stays on
`rnd/phase1-standalone-anisette`. This entry sizes the remaining port rather than
restating the goal.

**The first boundary is already landed in Rust.** `arena_from_spim` in
`perun-adi-core/src/planter.rs` returns exactly `spim[8..248]`, matching the
native copy at `0xA958D` byte for byte on A1, A2, C and D. It is a pure slice of
the input: no seed, no identity, no relabelling. Pinned by
`arena_is_the_spim_suffix_verbatim`, which builds a structurally valid 347-byte
SPIM (BE u32 Body B length 52, version 4) so the boundary is checkable without
any capture or Apple image.

**The round body is one function, not fifteen.** Hashing the executed PC stream
per (16 arena reads + 4 schedule stores) block on the fixed lab gives:

| block | executed instructions | PC-stream SHA-256 |
|---|---|---|
| 0 | 3463 | `9f6a04fe3487…` |
| 1..14 | **3128 each** | **`ef9c9279b39a…` (identical)** |

So the genesis is **one round function invoked fourteen times**, plus a special
first block that spends an extra 335 instructions on the IV. That is a much
smaller lift than "fifteen different mixers", and it explains why the canonical
basis is session-dynamic while the constants are lineage-invariant: the
*algorithm* is fixed; only the arena bytes change.

The whole pipeline now measures as:

```text
spim[8..248]  (arena_from_spim, done)
  -> block 0: IV init (335 extra instructions)
  -> 14 x round(3128 instructions), register-carried coupling, M_{q mod 4}
  -> schedule[0xB0..0xF0)   (16 dword reads, the live 64 bytes)
  -> 256-iteration evaluator loop, seven store PCs, one byte per window per iteration
  -> five canonical windows as w[i] = c ^ XOR_{k:bit k of i} basis[k]
```

**What is left to eliminate Apple binaries is therefore a single straight-line
body of 3128 instructions plus the IV prologue.** Transcribing it to Rust (as
`fold_zone.rs` already does for the Windows fold zone) is enough to make
`expand_planter(spim)` a pure-Rust function with no native image required at
run time. The acceptance criterion for this track is the same one the plan
already uses for Track D: a run with no `libCoreADI.so`, no Bionic linker and no
capture directory present, passing the same seven-capture parity gate that
`planter_corpus` runs today.

For the record, the two Track-C code violations the plan warned about are still
present and are *not* fixed by this entry: `if mixer == 13 { Some(inp.mul) }` at
five sites in `body_a.rs`, and the oracle-anchored candidate selection in
`generate_digest_from_tapes` / `read_paired_cpim`. They sit on the CPIM lane,
not on the planter lane, and they are the next thing to remove after the round
body lands. `tools/adi_step_trace.c` is still absent from the repo and should be
restored or dropped from the instrument list in §8 of the campaign plan.

## 2026-11-22 — The complete planter producer is closed in pure Rust

This entry supersedes the previous entry's statement that only the round body was
left, and the older statements that `expand_planter(spim)` was oracle-gated. The
**whole planter producer**, including the schedule-to-window evaluator and both
non-affine tables, is now independently implemented in Rust.

### Implementation and exact reduction

`crates/perun-adi-core/src/planter_core.rs` and `planter_tables.rs` are generated
by the new strict `tools/transpile_planter.py`, using
`tools/planter_replay.py` only as a development-time checkpoint reader. The
measured 171,017-instruction dynamic path reduces to **4,709 unique transcribed
instructions**:

| body | unique instructions | executions |
|---|---:|---:|
| shared schedule arithmetic at `0xDD92B..0xE09F5` | 3,092 | 15 |
| post-schedule setup at `0xE09FD..0xE1F6B` | 1,138 | 1 |
| window body at `0xE1F74..0xE26DE` | 479 | 256 |

The original 371-instruction entry prefix and fourteen 36-instruction dispatch
links are replaced by their measured live-data equivalents, not by unrolled
native code. Backward liveness on the shared body found only `RBP`, `RSI`, `R13`
and eight frame slots as live-ins. The cross-round dependence is four
output-dependent dword masks at `RBP-0x78/-0xD0/-0x70/-0x80`, transformed into
`RBP-0x1A8/-0x110/-0xD8/-0x108`; the cursor advances by 16 and `RSI/R13` are
reset. This explains the previously measured coupling without fifteen separate
round implementations. The evaluator's two older pointers are structural:
`planter-0x10` and `planter+0x2980`; no captured register snapshot is embedded.

The generator fails on every unsupported instruction, operand or flag consumer.
It preserves exact register widths, partial-register writes, little-endian
loads/stores, wrapping arithmetic, `mul`, `shld/shrd`, `ZF/CF`, unsigned `seta`
and carry-in `adc`. Only three measured computed-dispatch jumps are replaced by
structured Rust successors (`0xE0A2B`, `0xE1F6B`, `0xE26DE`). Every arithmetic
operation and all seven one-byte window stores remain. Per-instruction lexical
blocks avoid a `rustc` debug-info stack overflow caused by thousands of
shadowed temporaries; no special `RUST_MIN_STACK` setting is needed.

Nineteen read-only, non-executable lookup pages are represented as Rust data
arrays. There is **no ELF image, x86 instruction byte array, Apple `.so`, Bionic
linker, loader, relocation, capture read or native subprocess** in the generated
production path. The old allocator calls in the discarded entry prefix are not
part of the arithmetic body and have no Rust counterpart.

### Public boundaries and verification

`perun_adi_core::planter` now exposes:

* `schedule_from_arena` / `schedule_from_spim` → the exact 240-byte schedule;
* `window_tables_from_arena` → all seven raw 256-byte tables in `Family::ALL`
  order, including dependent-basis tables from synthetic arenas;
* `expand_planter(spim)` → typed, permutation-checked `PlanterWindows`, with no
  identity parameter and no oracle/capture/native dependency.

The development gate was run with the seven local SPIMs linked to their captures
under the private `0700` corpus (the added `spim.bin` files are local `0600`, not
committed):

```text
pure-Rust schedule:       7/7 captures, 240/240 bytes each
pure-Rust expand_planter: 7/7 captures, 7/7 windows and 256/256 bytes each
```

That is **1,680 schedule bytes and 12,544 window bytes compared exactly**, with
zero differences. Both non-affine extras match too; they are not reconstructed
with `Window::from_params` and are not treated as affine.

Ordinary capture-free tests now execute committed synthetic SHA-256 goldens for
three arenas (zero, sequential and `37*i+11`): one digest of each 240-byte
schedule and one digest of each concatenated seven-window result. Only hashes
are committed, so a normal CI run exercises the complete implementation rather
than reporting green after all parity checks skipped.

Final local gates: `cargo clippy --workspace --all-targets -- -D warnings` and
`cargo test --workspace` both passed. A separate mount-namespace run hid the
Apple/Bionic tree and every capture/core directory, then passed all 11 planter
unit tests (including every synthetic golden) plus the capture-free integration
target. `ldd` on the test binary reports only the normal Linux loader, libc and
libgcc: no Apple or Bionic dynamic dependency. The seven-capture differential
gate was also rerun after the final source formatting and remained exact.

### Boundary of this result

The **planter lane** no longer needs Apple binaries, even during a normal
capture-free run. This is not yet full ADI/Anisette acceptance: `session16` and
its KDF, oracle-anchored digest selection, the five `mixer == 13` feed exceptions,
Rust `ProvisioningEnd`, a proper independent `otp.rs`, and the native
`adi-android headers` subprocess remain open. The next Track-C work is the CPIM
producer chain that consumes this now-closed planter boundary; Track D still
needs its own clean-environment acceptance run.

## 2026-11-22 (later) — `session16`: ChaCha-seeded MT19937 family, initialization measured

The first post-planter entropy investigation is recorded in full in
`research-runs/session16-kdf-2026-11-22.md`. It is a measured KDF result, not a
new production closure.

**The final session store loop is isolated and exact.** A checkpoint must select
`RBP-0x44D0+0x0F`, the first of sixteen descending byte destinations at
`0xA5CF6`; the unfiltered first hit and the `slot`-only filter both select the
wrong work. Through the 16th store the loop executes 83,566 instructions with
457 unique PCs: 46-instruction short links plus a 27,667-instruction body used
four times. It reproduces the native session block exactly. Two sessions have
identical PC streams and first-read addresses; 32 frame bytes are invariant,
there are no heap/other-library reads, and the complete input is the generated
624-word state page plus `R14`, proven by two-way page+register transplantation.
`R14` is not the public session handle.

**The 40-byte draw is Bionic `arc4random`, not a plain digest.** The exact
Android/Bionic construction is a 32-byte ChaCha key plus 8-byte IV, ChaCha20 from
counter zero, a 1,024-byte buffer, reinitialization from its first 40 bytes, and
little-endian output words starting at offset 40. The initial return and next
three calls match those words exactly on the sequential controlled draw. The
first output also determines the MT seed through the measured mask at `0x87BAC`.
The four-word key buffer is measured at `0x87CF0`; three slots use the second
measured mask, while the general fourth-slot producer is still open.

**The generator is MT19937-shaped, but standard seed shortcuts fail.** It has a
624-word state at `0x183090` and exact MT19937 tempering. The native MBA initial
recurrence now reproduces all 624 words. The first 624-iteration mixing loop,
including its four-word buffer update and the special low-bit mask on buffer 0,
matches all 50 captured iteration snapshots and the final state. The second
623-iteration loop also matches all 50 snapshots when `i=2` is preserved from
the first loop's wrap. The 623rd final state matches 623/624 words; the remaining
`mt[0]` distinction is stage-dependent, with `0x80000000` confirmed at the twist
entry. Exact formulas and loop boundaries are in the note, so they are not left
only in this session's context.

**Open:** the twist MBA at `0xA65F9..0xA6810` still does not reproduce output 32
or the post-twist state, and the fourth key-buffer slot needs a general formula.
Therefore there is no `session16.rs` yet and no autonomous CPIM claim. The next
gate is twist parity on sequential/`0xA5`, fourth-slot parity on two held-out
draws, then dependency-free `session16_from_entropy([u8;40])` with hash-only CI
vectors. After that, the remaining CPIM work is WeaveFeeds, mixer-14 and the
eight digest-word producers; proper OTP and `ProvisioningEnd` remain separate.

## 2026-11-22 (later) — Twist reaches exact 624/624 state parity; output still open

The post-`session16` twist investigation has a new, precise result: starting from
the actual pre-twist state, the measured twist now reproduces the native
`genrand` state **on all 624 words**. All 227 first-loop stores, all 396
second-half stores, and the special final store also match individually. This
is a real full-state closure on the sequential `00..27` draw, not just a selected
PC/trace match.

The necessary corrections are documented in
`research-runs/session16-kdf-2026-11-22.md` § 7: upper-mask handling, the native
matrix pair `0x4e79914b`/`0xd7712194` (not `0x9908b0df`), second-load ordering,
updated-`mt[0]` at the wrap, CFF-junk elimination in final `y`, and two opcode
misreads. In particular `0xA6845` and `0xA6870` are **XOR**, not AND, with no
pre-mask; this makes final temper `EDX` match native exactly at `0xA68C8`.

**Still open:** `R14` after the output XOR is not yet reproduced at the
session-loop checkpoint from the same replay, and the final-word matrix parity /
`y` index-state needs a held-out draw. The general fourth key-buffer slot also
remains open. Current work is replay/output reconciliation, not production
integration; `session16.rs` and autonomous CPIM are still not claimed. The
planter result and all earlier green CI results are unaffected.

## 2026-11-22 (later) — `session16` key schedule and native output replay reconciled

The fourth key-buffer slot is now measured: the complete construction is
`seed = seed_mask(out0)` and `key = [B(out4), B(out2), B(out3), B(out1)]`, where
`B(x) = x - ((2x) & 0xc34d0ed8) + 0x61a6876c`. The fourth slot is therefore
`B(out1)`, not a digest or raw slice. The closed ChaCha/`arc4random` and seed/key
boundary now has a dependency-free Rust implementation in
`perun-adi-core/src/session.rs`, with RFC 8439 and hash-only sequential/`0xA5`
tests. Its complete 984-byte exposed `arc4random` buffer is covered as well. This
module deliberately does not claim to be the full `session16_from_entropy` API.

The earlier native output mismatch was an invocation-boundary problem. Minimal
counters select twist-address hit 7,264 for sequential and 7,037 for `0xA5`.
Replaying from each resulting `0xA65F9` checkpoint through the correctly filtered
sixteen stores now matches the native session block exactly on both draws:
102,025 dynamic instructions and 457 unique PCs per run. This supersedes the
"post-XOR `R14` not reproduced" status above. The counts are capture-navigation
facts, not constants for a production algorithm.

The compact independent formula remains the next gate. Its first twist matches
624/624 words, but naive repeated application does not yet match the native
second-twist entry; final-word matrix parity and cursor/`y` state need explanation
and held-out `0x11`/`0x22` checks. Full details are in
`research-runs/session16-kdf-2026-11-22.md` § 8. No complete `session16` producer
or autonomous CPIM integration is claimed.

## 2026-11-22 (final) — `session16_from_entropy` closed in pure Rust

The raw-entropy producer is now independently implemented in
`perun-adi-core/src/session.rs` as
`session16_from_entropy([u8;40]) -> [u8;16]`. This is a complete component
result, superseding the open-output status above; it is not yet a claim of full
CPIM autonomy.

The missing structure was larger than the single measured twist. The initialized
state first passes through **32 rounds of a different twist family** with matrix
`0x5bb8223a`/`0xc2b092e5`; one compact formula reproduces 624/624 words on every
round. The `0xA65F9` family is also idempotent once its final word uses the old
`mt[623]` upper bit, the new `mt[0]` parity, and the executed `add edi,esi` in the
correct order. Twenty-six fully captured consecutive transitions match 624/624.
The earlier claims that `0xA67D3` was junk and that temper was textbook MT19937
are withdrawn: exact native output requires the executed MBA corrections and a
final `0xe46af5c7` XOR.

The input-dependent 31/32 boundary is derived, not hardcoded. Before session16,
the same generator fills a **120-byte predecessor** whose destination advances
only for nonzero transformed bytes. Thus `N = words_needed(120) + 1`: zero
predecessor zeros gives 31, one gives 32. This predicts all native counts,
including sequential/`0x01`/`0x7f` at 32 and the other measured inputs at 31.
Session output itself has the same nonzero-advance rule. The reverse-sequential
case consequently needs 17 stores and five words, rather than the usual 16/four;
the production loop handles it and immediate termination at destination zero.

Validation is byte-exact on **12/12 distinct controlled inputs** (13/13 captures
including an independent reverse-draw repeat), covering held-out `0x11`/`0x22`,
both twist counts and both store counts. Twelve SHA-256-only goldens run in CI;
`tests/session16_corpus.rs` additionally compares full private CPIM bytes when
`PERUN_SESSION16_DIR` is set. That private gate passes 12/12, and workspace tests
plus Clippy are green. The production module performs no file I/O and uses no
Apple/Bionic image, capture or subprocess. Full formulas and evidence boundaries
are in `research-runs/session16-kdf-2026-11-22.md` § 9.

The remaining CPIM work is unchanged: WeaveFeeds, mixer-14 and eight digest-word
producers, then replacing the copied session field in `OracleCaptureInputs`.
Rust `ProvisioningEnd`, independent OTP and clean-environment Track-D acceptance
remain open.

## 2026-11-23 — Mixer 14 pre-tail closed; all tape-result exceptions removed

A same-run replay from the existing `0xDD511` checkpoint reaches the first mixer
read at `0xE6B54` in 401,311 instructions with no faults. Across ten rounds it
then observes all 160 mixer stores. Every complete round has the same 2,546-PC
stream on sequential and `0xA5`, with 624 data reads and 86 writes. This gives a
small measured circuit for the remaining WeaveFeeds transition; that transition
is not yet ported.

M14 itself is now closed. The executed pre-tail path at `0xE6F4E..0xE6F6C`
shows that `selectors()[13]` is the value **before** the second window, not the
zone index or final byte. Let `x = selectors()[13]`; then:

```text
v    = planter[+0x1A00][x] XOR 0x8D
mul  = low8(v * v)                 # mov eax,ecx; mul cl
byte = low8(mul + zone_B[v]) XOR 0xF2
```

The ordinary lane-B `mixer_byte` therefore applies with `lane_value=v` and
`mul=low8(v²)`. On the legacy giant tape, `RDX` survives to the post-store hit,
so `x = DH XOR 0x5D` reconstructs the selector without a finished-output tape.
The new `mixer14_inputs` implements this boundary and both tape parsers use it.
All five `if mixer == 13 { Some(inp.mul) }` / post-tail shortcuts are gone;
`generate_body_a` now sends every mixer through the same arithmetic API.

Native parity is 10/10 pre-tail records, and the new private Rust gate
(`PERUN_MIXER14_VECTORS`) passes 10/10 without committing raw values. A synthetic
hermetic test pins the square/tail semantics. Workspace tests and Clippy are
green. This removes the M14 oracle shortcut, but not the WeaveFeeds transition,
digest-word selection or the remaining CPIM integration boundaries.

## 2026-11-24 — Digest answer-side selection replaced by store-time provenance

Three minimal depot watchpoints (`+0xA0/+0xA8/+0xB0`) on the measured
`0x7ffff780f300` depot produced 24 actual digest write events on each controlled
input. The old `0xFBDF0` breakpoint was invalid because it lies inside a
`movabs`, not at an instruction boundary; the executed store chain itself is the
correct evidence. Every one of the eight words is now taken from a named RIP and
register/frame field immediately adjacent to its own store:

| block | post-store RIP | input field |
|---|---|---|
| `0xA0` | `0xFBDFB` | `RCX` |
| `0xA4` | `0xFBE18` | `W8` / `RDX` |
| `0xA8` | `0xFBEC2` | `W6` / `R13` |
| `0xAC` | `0xFBF12` | `W2` / `R14` |
| `0xB0` | `0xFBF85` | `W1` / `[RBP-0xB8]` |
| `0xB4` | `0xFBFFE` | `W3` / `[RBP-0x40]` |
| `0xB8` | `0xFC044` | `W5` / `[RBP-0x68]` |
| `0xBC` | `0xFC110` | `W4` / `R8` |

For both sequential and `0xA5`, these direct producers match all eight CPIM sums
and all 32 digest bytes without searching snapshots or comparing candidates to
the answer. `generate_digest_from_tapes` now parses only these store-time events;
it no longer calls `read_paired_cpim` and contains no `expect_sum`, `s_live` or
CPIM candidate loop. The CPIM is read only by the external parity test after
generation. Historical resolvers in the ignored live tests were removed too.

The new `tests/digest_corpus.rs` gate passes 2/2 captures and 32/32 bytes per
capture. A synthetic unit test pins all eight RIP mappings and fail-closed
missing/duplicate behavior. Workspace tests and Clippy are green. This removes
the answer-side oracle shortcut, but does **not** yet derive the upstream digest
state from SPIM/entropy: WeaveFeeds and the initial mixer key-state remain the
next independent boundary, followed by full CPIM integration.

## 2026-11-24 — The complete ten-round mixer circuit is independent Rust

The remaining WeaveFeeds transition has now been ported as a real straight-line
algorithm, rather than a feed-table or a captured CPIM replay. Starting at
`0xDD511`, replay reaches `0xE6B54` in 401,311 instructions without faults.
Sequential and `0xA5` then execute the identical **2,546-PC round** ten times,
with 624 data reads and 86 writes per round, only two measured CFF `jmp` sites,
and no calls or libc. `tools/transpile_mixer.py` rejects any other control flow
or unsupported semantics and checks both PC streams and all ten read-only data
pages before generating Rust.

`mixer::body_a(&mut MixerState) -> [u8;160]` executes ten iterations of that
circuit. Production `mixer_core.rs` contains the 2,546 exact arithmetic
instructions; `mixer_tables.rs` contains only ten static non-executable 4 KiB
lookup pages. There are no Apple instructions, ELF images, file reads, native
subprocesses or reference-CPIM comparisons. The shared instruction emitter was
extended only with `setb`; planter output/tests are unaffected.

The private differential gate passes on both independent initial states:
**2/2 inputs, all ten rounds, 160/160 body-A bytes per input**. Workspace tests
and Clippy are green. The 160-byte heap source is correctly handled as sixteen
bytes per round, not one block shared by all rounds.

`MixerState` is an explicit semantic boundary: sixteen registers, the 0x6000-byte
frame/planter/key state, 160 heap bytes and the 192-byte depot. Its own genesis
from SPIM/entropy remains a separate task. Thus WeaveFeeds and M14 are closed,
but this result does not falsely claim SPIM-only CPIM autonomy. Remaining work
is that initial-state producer and zero-reference CPIM integration; the digest
layout and store-time inputs are already implemented as described above.

## 2026-11-24 — Full 276-byte CPIM from explicit semantic state, no oracle artifacts

The new `start::generate_cpim_from_state(StartInputs)` joins the closed
components into one capture-free producer. It takes only a validated `Spim`, the
40-byte entropy draw, a `MixerState` and eight `DigestInputs`; it computes the
session block with `session16_from_entropy`, all 160 body-A bytes with the
independent mixer circuit, the digest with `generate_digest`, and Body B with the
measured verbatim SPIM splice. It returns the complete 276-byte container through
`CpimLayout`.

This is **not** the old `OracleCaptureInputs` packer. No reference CPIM, depot,
zone/mixer tape, native library or subprocess is read on the generation path.
`DigestInputs` comes from the pure `digest_inputs_from_watch_tape` parser when a
development differential test needs it, but the production function accepts the
semantic words directly.

A new same-run corpus (`core-planter-entry` + digest watchpoints + CPIM) gives
**276/276 bytes on both sequential and `0xA5**. The first attempted comparison
had only 32 mismatches and exposed a corpus lineage error: mixer and digest state
came from different native runs. Recapturing all three artifacts atomically fixed
the test, not the algorithm. Workspace tests and Clippy are green.

The remaining cold-Start boundary is now precise: genesis of `MixerState` and the
subsequent digest state from SPIM/entropy. The full producer is capture-free over
explicit semantic state, but is not yet a SPIM-only cold-provisioning generator.
Rust `ProvisioningEnd`, independent OTP and clean-environment Track-D acceptance
remain separate work.

## 2026-11-24 — Independent warm OTP: semantic ABI, no trace replay

The new `otp::run_otp` is now a real warm-OTP generator over explicit semantic
state and an epoch, not another `warmvm` verification pass. It executes the
lifted instruction program directly and does not open a trace, compare PCs or
copy a callee's recorded GP/XMM state. Its native ABI is limited to seven actual
operations: `malloc`, `free`, `lstat`, `gettimeofday`,
`pthread_rwlock_rdlock`, `pthread_rwlock_wrlock` and `pthread_rwlock_unlock`.
The four additional PLT entries are the same operations.

A census of all 92 calls reduced them to 11 call targets and then to this small
ABI. `lstat` writes the real Bionic x86_64 `struct stat` layout from filesystem
metadata; `gettimeofday` writes the caller-supplied epoch; rwlocks return zero;
and a deterministic malloc arena preserves bytes across allocation/free cycles.
All 82 call sites were verified to have stable return states across all five
epochs, but that stability is not used as a register replay table.

The independent test initially passed **5/5 epochs** with no `otp-trace.bin` or
recorded callee state: `tM`, `tI`, `tE1794862200`, `tE1794863400` and
`tE1794865200`. Two additional same-run post-End states (`tb-end1` and
`tb-end2`) now pass at a shared epoch as well, making the gate **7/7 states**.
This distinguishes state dependence from the earlier epoch sweep.

The new captures also exposed a tooling error rather than an ABI omission: their
full heap dump had been taken at `0x7ffff7890000`, while the lifter's declared
arena is `0x7ffff77ff000..0x7ffff7a00000`. Seeding the shifted bytes overlapped
and zeroed part of CoreADI RW state. Recapturing the declared range fixed both
runs without changing `run_otp`. `trace_lift.py` now rejects unequal bytes in
every overlapping seed range, so this corruption fails closed. Workspace tests
and Clippy are green. This is the independent `otp.rs` that Track A required,
with the same explicit-state boundary as the mixer.

Remaining product work is loading that state from the own provisioning record
and completing `ProvisioningEnd`, then exercising Rust-End ⇄ Rust-OTP and clean
acceptance. Cold Start genesis and the native CLI subprocess are not claimed
closed by this result.

## 2026-11-25 — The 34-block End transformation is independent Rust

Track B now has a real arithmetic component, not just the PERUNST container.
`end_tail::transform_tail` executes a fixed **3,370-instruction** circuit over 34
sixteen-byte blocks and matches **544/544 bytes on both independent states**.
The circuit repeats exactly after 3,370 records, is identical across those
inputs, has no calls/libc and contains only two CFF jumps. Production
`end_tail_core.rs` contains arithmetic only; nine static non-executable lookup
pages replace no runtime image. There are no capture reads or native processes.

`TailState` is an explicit semantic boundary: sixteen registers, a 0x500-byte
frame, 0x4000 dynamic heap bytes, 0x5000 relocated CoreADI RW bytes, and 560
state bytes (544 output plus sixteen chaining/trailer bytes). Relocated RW/GOT
pages are per-case state, not file bytes; an initial attempt that read them from
the ELF failed at `0x181c58` and was corrected. Final trace/stack/heap/RW inputs
are same-run captures. Full workspace tests, Clippy and the private two-state
gate are green.

The oracle work also became reproducible offline. `ADI_OFFLINE_FINISH` supplies
captured PTM/TK after an offline Start, while `ADI_TRACE_END_ONLY` prevents
later trace re-arming. Both cases reproduce CPIM/session and the native post-End
state byte-for-byte without a network call. `provisioned-at.bin` now records the
native timespec and round-trips through `adi_state --capture`.

Write provenance decomposed the remaining End work. `0x170de0` produces the
544-byte region `state[0x35..0x255)`; `0x149170` takes 52,066 records and changes
sixteen bytes at `0x255..0x265`; the 1,570-record straight-line tail changes the
last four bytes and reaches the write. The old description of `0x149170` as the
final serializer is therefore withdrawn. The earlier 0x35-byte header,
intermediate 544+16-byte genesis, and 16+4-byte trailer are still open, as are
full `ProvisioningEnd`, record-to-warm-state loading and Rust-End ⇄ Rust-OTP.
See `research-runs/end-tail-circuit-2026-11-25.md`.

## 2026-11-25 — The preceding 544-byte producer is independent Rust too

`end_pretail::transform_pretail` now closes the circuit before the 34-block
transformation. It contains **137 arithmetic instructions**, executes 543 full
iterations plus the measured final one-byte store, and matches **544/544 bytes
on both independent states**. One static lookup page is sufficient; there are
no Apple images, capture reads or native subprocesses in production.

The source and destination are separate 544-byte regions, not one expanded
buffer. `PretailState.source` covers native state offset `0x280`, while
`PretailState.tail` covers the output at `0x35`. The final full circuit would
read one byte beyond the source, so the exact boundary is 543 circuits plus the
measured final store. A 75,002-record same-run trace confirms the 137-PC period
through record 74,506 and matches the independently captured second-pass input.

Both End circuits now pass 2/2 states and 544/544 bytes per state, and Clippy is
green. Full `ProvisioningEnd` remains unclaimed: initial semantic-state/key
setup, the earlier 0x35-byte header and 16+4-byte trailer still have to be
derived before End→warm-state integration.

## 2026-11-25 — Warm OTP no longer consumes a recorded call schedule

`otp::run_otp` now intercepts the semantic ABI from the current RIP and obtains
the wrapper return address from the initial stack. Recorded `rec_call` /
`rec_ret`, `stop_rec`, stub GP/XMM states and libc memory deltas are not read.
This removes a separate loader blocker: an own warm bundle need not carry a
trace schedule in addition to its semantic state.

The strengthened private gate clears `stop_rec`, all stubs and all memory
deltas, and zeroes the expected OTP bytes in each bundle before execution. All
**7/7 states** still match the saved oracle outputs. Thus the remaining input is
only the lifted program, explicit semantic warm state and epoch. This is not yet
a `ProvisioningRecord -> CaseBundle` constructor or a claim of complete End.

## 2026-11-26 — The first source-generation circuit and direct-copy law

`end_source60::transform_source60` implements one 42-instruction source stage
as 59 full circuits plus the final store. It passes **2/2 independent states at
60/60 bytes**, uses four static lookup pages, and has no capture/native runtime
dependency. Exact output/source ranges are `0x7ffff78a22e8..0x7ffff78a2323` and
`0x7ffff780f25c..0x7ffff780f297`; the memory guard rejected an earlier off-by-12
range instead of accepting corrupt output.

A neighboring 384-byte producer is simpler: `0xcea3d` is a direct copy from
`0x7ffff78d9180`, verified 384/384. `0xcddf5` is the measured
`index*0x73 XOR sil XOR four_source_bytes` formula, with three static sources
and one dynamic source. These boundaries avoid lifting their CFF loops.

The shared generator now supports tail, pre-tail and source-60 layouts with
exact final-store boundaries. Both previous 544-byte gates still pass. Full
`ProvisioningEnd` and initial semantic-state genesis remain open.

## 2026-11-26 — Two linked source-32 circuits are independent

`end_source32a` and `end_source32b` implement the 53- and 156-instruction source
stages (31 circuits plus final store each). They pass **2/2 states at 32/32
bytes per stage**, and the combined gate proves that A's output is B's input.
Their shared buffer is `0x7ffff78a22a4..0x7ffff78a22c3`.

These cases exposed two general model requirements now enforced by tests:
frames may include a parent region above RBP, and lookup-page census must cover
all repeated circuits, not just the first. Generated cores remain one circuit
per stage, with no Apple image, capture reads or native subprocess. The other
three differential gates and workspace tests remain green.

## 2026-11-26 — The third linked source-32 circuit is independent

`end_source32c` extends the proven chain to A → B → C. It executes one
3,416-instruction pass, a measured 20-instruction bridge and the second pass,
and matches **32/32 bytes on 2/2 states**. A separate integration gate first
recomputes B and requires its output to equal C's input on both captures.

The complete trace corrects the earlier store description: sixteen unique
**byte-store** PCs each execute twice, covering all 32 byte positions; they are
not sixteen two-byte stores. Two new independent 6,856-record streams agree on
every PC. The shared generator supports the two-pass/bridge layout, `movabs`
and exact width-limited `rol`; all previous End gates remain green. Its census
now excludes LEA targets because LEA performs no memory read, and rejects
static pages outside the read-only image region. Regenerating all six End table
modules removed every executable-text page without changing any byte result.

## 2026-11-27 — The repeated 64-round tag SSE circuit is independent

`end_tag_round::transform_tag_round` executes the exact 321-instruction circuit
64 times and matches **2/2 states, with two 1,024-byte outputs per state**. Its
boundary is `0x156780..0x156e7f`; a candidate entry three instructions later
was rejected rather than hidden with a partial-loop shortcut. Both independent
20,548-record streams have identical PCs and an exact 321-record period.

The implementation uses portable SSE lane helpers with synthetic unit tests,
per-case GP/XMM/frame/heap/RW state, six static read-only pages and twelve
sparse page-zero ranges. Sparse page-zero data avoids copying the ELF header;
generation classifies every actual read and excludes LEA and write-only
operands. Workspace tests, Clippy and the private differential gate are green.

This is not yet the complete `0x149170` stage or a 16-byte tag algorithm. Its
prefix, unique suffix and final tag bytes remain separate boundaries, and no
standard hash/cipher identification is claimed.

## 2026-11-27 — The final 16-byte tag serializer is independent too

`end_tagfinal::transform_tagfinal` executes the exact 432-instruction block at
`0x16b72a..0x16bded`, including its `cmp`, intermediate MBA and all sixteen
final stores. It matches **16/16 bytes on 2/2 states** and uses four read-only
lookup pages. Full same-run `0x149170` traces and record-indexed dumps supplied
the boundary state after a late breakpoint proved to alter the CFF route.

The repeated two-buffer producer and final serializer are now independently
implemented. Their connecting unique suffix and the earlier prefix remain open,
so the complete tag algorithm and `ProvisioningEnd` are still not claimed. The
workspace, Clippy and 90 Python tests are green, including a new `trace_slice`
record-zero regression test.

## 2026-11-27 — Fixed state header; global tag slicing is not a shortcut

`end_header` closes the earlier 0x35-byte boundary as static structural data.
The prefix is identical in **185/185 valid post-End snapshots**, passes a
private 2-state gate and has a hermetic SHA-256 unit test. It contains no direct
identity/session/CPIM/PTM/TK/SPIM copies. The only differing file was the
unannotated `tb-mut` mutation with a changed declared-length byte, not a valid
post-End state.

A backward register, flag and dynamic-memory slice from the final tag to the
SSE-loop boundary retained **18,573 of 19,190 instructions**. Thus global
def-use is not a legitimate way to obtain a small middle-tag circuit. The
remaining suffix needs semantic-stage decomposition; no almost-monolithic lift
is claimed as progress.

## 2026-11-27 — First middle-tag stage and a same-process chain

`end_tag_middle0` implements the first 204 straight-line instructions after the
64-round tag circuit and matches complete GP/XMM/frame/heap/RW checkpoints on
**2/2 states**. A generic checkpoint transpiler now supports measured record
boundaries for subsequent middle stages.

A same-process three-checkpoint corpus proves **tag_round → middle0** with full
register and memory equality on both runs. The round frame grew to 0x700 for
reads through `RBP-0x6a8`; its original two-buffer gate still passes. A failed
cross-process comparison exposed differing stack geometry and was replaced by
this stricter corpus rather than by relaxed assertions. Full workspace tests,
Clippy and 90 Python tests remain green.

## 2026-11-28 — Second middle-tag stage and a three-stage chain

`end_tag_middle1` implements the following 288 masked/shift instructions and
matches complete checkpoint states on **2/2 runs**. A same-process corpus with
four checkpoints now proves **tag_round → middle0 → middle1** with full
GP/XMM/frame/heap/RW equality on both inputs. The generic middle generator
handles stage-specific names, unused helpers and empty lookup tables cleanly.
Full workspace tests, Clippy and 90 Python tests are green.

## 2026-11-28 — The true final-four producer is closed

`end_final4` implements the 28-instruction producer circuit exactly twenty times
and matches complete checkpoint state on **2/2 runs**. All 20 output bytes match,
and bytes 16..19 equal the native `adi.pb` final word consumed by the finalizer.
The measured destination is RBP-relative; the implementation also carries a
20-byte source and four static read-only pages.

The actual last store is `0xb7e6b`; `0xb618d` and `0xb75xx` are only precursors.
Full-gap same-process captures established this provenance and corrected the
`dump-rec=N` → file-record-N+1 boundary. Equivalent short captures that did not
produce the native final word were rejected rather than accepted as evidence.

## 2026-11-28 — Complete tag chain closed with two large CFF stages

The 33,096..51,362 interval contains **18,266 unique PCs in 18,266 records**, no
calls/jumps and zero repeated-period candidates. It is flat CFF, so `middle2`
(4,516 instructions) and `middle3` (13,750) replace the planned fine-grained
split. The full **tag_round → middle0 → middle1 → middle2 → middle3 → tagfinal**
chain matches **2/2 states and 16/16 final bytes**, closing `0x149170`.

Generated bodies use 512-instruction Rust functions solely to bound stack
frames; test checkpoint pairs are boxed and no `RUST_MIN_STACK` override is
needed. The strict emitter now handles `cmovae` and logical ZF/CF semantics.
Workspace tests, Clippy and 90 Python tests are green. Next are End-state
genesis, own warm-state loading and cold MixerState generation.

## 2026-11-28 — Compact WarmState works through PERUNST v1

`warm::WarmState` and the optional `warm_state` TLV now provide
**7/7-state OTP parity** through `PERUNST seal → open → run_otp`, with no full
heap/RW dump, native `adi.pb`, trace schedule or native subprocess. Shared
static layout is 49,079 nonzero bytes in 3,674 non-executable ranges; per-state
input is the entry register file, a 384-byte direct-copy source and optional
32/3/23-byte fields.

The native state-file address is read zero times by the warm executor, so file
substitution alone was not a solution. Delta minimization isolated the actual
384-byte direct-copy source and the small auxiliary fields. PERUNST records
without the optional field remain compatible. Full genesis of these fields by
Rust End, clean-environment acceptance and cold MixerState generation remain
open; see `research-runs/warm-state-compact-2026-11-28.md`.

# Compact WarmState and PERUNST v1 warm-OTP path

Date: 2026-11-28 · Branch: `rnd/phase1-standalone-anisette` · Track: warm product path

## Result

`warm::WarmState` now constructs the semantic input of `otp::run_otp` without a
full heap/RW dump or a required native `adi.pb`. A PERUNST v1 record can carry
this state in the optional `warm_state` TLV (tag 8). The complete private gate
passes **7/7 states**:

```text
PERUNST seal -> open -> WarmState::to_case_bundle -> run_otp
```

Native OTP bytes match on all seven states. No trace schedule, recorded callee
state, native subprocess, Apple image, Bionic image or capture read is used by
the constructor or executor. Old records without the optional field remain
valid.

## What was measured

- Sparse replay initially proved **7/7 states** with only the actually read
  bytes. The union read-set is **54,891 byte addresses** rather than a required
  ~5 MiB seed blob.
- Static `ca_rodata`, `ca_rw`, `ss_ro` and `ss_rw` values are identical across
  the corpus; only read-sets differ. `main_data` is unread.
- The canonical state-file address is read **zero times** by the warm executor,
  so native-file substitution alone cannot construct WarmState.
- Heap-only dynamic substitution works for both `tb-end1` and `tb-end2`;
  stack-only substitution does not.
- Delta minimization reduced the required dynamic input to 380 bytes for
  `tb-end1` and 440 for `tb-end2`. The dominant range is the **384-byte direct
  copy source at `0xDA180..0xDA2FF`**, matching the existing `0xcea3d` producer
  384/384 on the corresponding lineage.
- `tb-end2` additionally requires the 32-byte source-32 input and two auxiliary
  fields of 3 and 23 bytes.

## Production representation

`warm_static` contains **49,079 nonzero bytes in 3,674 ranges**, all
non-executable lookup/layout data. The generator rejects executable text/PLT
content in `ss_ro`. Each `WarmState` carries only:

- 16 entry GP registers and 16 XMM registers;
- the 384-byte direct-copy source;
- optional source-32 (32 bytes), auxiliary A (3) and auxiliary B (23).

`WarmState::to_case_bundle` overlays those fields on the shared static ranges.
Debug output is redacted. The PERUNST TLV stores entry registers and these
small fields, not the native provisioning file or full memory dumps.

## Boundary and remaining work

This closes compact warm-state construction and its PERUNST round-trip on the
measured corpus. It does **not** yet prove generation of those fields by the
full Rust `ProvisioningEnd`, live GSA acceptance, clean-environment operation,
or cold Start autonomy. A separate `GetLoginCode` trace (~1.92M records per
input) exists for future derivation work, but no monolithic loader lift is
claimed.

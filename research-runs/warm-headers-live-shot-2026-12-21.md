# Warm headers from pure Rust: MID located, live probes recorded

Date: 2026-12-21 · Branch: `rnd/phase1-standalone-anisette` · Track: A

Android captures/lift corpus are the only oracle used here. No Windows
binary or Windows-lane code path was used for generation.

## What was built

- `otp::run_otp_headers` returns `(mid, otp)`: the 28-byte OTP buffer
  plus the 60-byte MID read from the allocator-returned buffer at
  `0x7ffff780e900`. The MID address was located by post-run memory
  search against the Android oracle's recorded `X-Apple-I-MD-M` value
  and confirmed identical on both tb-end1/tb-end2 lineages; the buffer
  is written during execution (initial seed bytes differ).
- `warm::anisette_header_lines` formats `X-Apple-I-MD` (OTP) and
  `X-Apple-I-MD-M` (MID) with a dependency-free base64 encoder.
- `warm_headers` bin mints headers either from a lift case bundle or
  from a sealed PERUNST record (`--state` + `--identity`), at a fixed
  `--epoch` or `--now`, writing a 0600 file and printing only lengths.
  With `--console-log` it reports boolean matches against an Android
  oracle capture without printing token bytes.

Validation: at the recorded epoch the generated MID matches the
tb-end1 Android console headers (`mid_match=true`); the OTP matches
the bundle-recorded OTP at its epoch (existing otp_corpus gate).

## Live probes (2026-12-21, from this host)

- `GET GsService2/lookup` with locally minted LU/device headers:
  HTTP 200 with both provisioning endpoints (21593 bytes). Without
  LU headers the same URL answers 404.
- `POST startMachineProvisioning` (empty plist, LU headers only):
  HTTP 200, `ec=0`, 347-byte SPIM issued. This endpoint does not
  consult MID/OTP, so it validates the network path, not the tokens.
- `POST GsAuth2` SRP-init probes (no headers / garbage MD / generated
  MD, with and without LU headers): HTTP 501 with empty body in all
  variants. The endpoint does not accept this request form, so these
  probes are inconclusive about MD validation; no account credential
  was used or needed.
- `POST GsService2` SRP-init matrix (apple-crates request shape:
  plistlib body, SRP NG_2048 A2k, cpd with MD/MID/RINFO/device,
  UA `akd/1.0), sent 2026-12-21:
  - tb-end1 provisioning client-info (`MacBookPro13,2`/Xcode 3594):
    HTTP 503 (generic Apple edge page) for every variant — that
    client-info string is edge-blocked since late 2026.
  - Foreign Mac17,16 client-info: no-MD → 503; garbage MD → HTTP 200,
    `ec=-22410`; Rust-generated MD → HTTP 200, `ec=-22410` (identical).
    So MD presence passes the edge gate, but init for a nonexistent
    account returns the account-stage error before any cryptographic
    MD verification is observable. Public reports (anisette-v3-server
    issue #61, Nov 2026 data points) show Android-ADI tokens receiving
    `-80045` at this gate with existing accounts, while Windows-ADI
    tokens with AuthKitWin identity receive the normal account error;
    reproducing that differential needs an existing account, which was
    not used here.
- Fresh-epoch oracle parity: the first two `adi_freeze` attempts timed
  out (full-process single-stepping, then a session/RNG mismatch in the
  offline harness). The third attempt used the offline oracle exactly
  as in `tools/capture_end_matrix.sh` (`adi_freeze4` +
  `adi_native_offline`, tb-end1 spim/ptm/tk inputs, fixed A5 RNG,
  epoch 1794997800, trace limited to the End region) and completed
  through the OTP phase. Rust generation at the same epoch matches the
  oracle byte-for-byte: MID equals `cap/mid.bin` and OTP equals
  `cap/otp.bin` (`mid_match=true`, `otp_match_at_epoch=true`).

## Remaining boundaries

A conclusive Apple-side MD validation needs a credentialed SRP/MZFinance
login (SAP-signed) or an endpoint that checks anisette before account
verification. Warm-state genesis from provisioning inputs (direct-copy
producer wiring for arbitrary records), auxiliary fields for the
tb-end2-class states, and the cold Track C genesis items remain open.
Per the 2026-12-21 strategy note, cold genesis should not block this
warm acceptance path: headers are already mintable end-to-end in Rust
from any sealed WarmState.

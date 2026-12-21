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

## Remaining boundaries

A conclusive Apple-side MD validation needs a credentialed SRP/MZFinance
login (SAP-signed) or an endpoint that checks anisette before account
verification. Warm-state genesis from provisioning inputs (direct-copy
producer wiring for arbitrary records), auxiliary fields for the
tb-end2-class states, and the cold Track C genesis items remain open.
Per the 2026-12-21 strategy note, cold genesis should not block this
warm acceptance path: headers are already mintable end-to-end in Rust
from any sealed WarmState.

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

## GsService2 matrix follow-up (same day, later)

Probes sent after the fresh-epoch parity confirmation, using the
apple-crates request shape (plistlib body, SRP NG_2048 A2k, cpd carried
MD/MID/RINFO/device, `Content-Type: text/xml`, `Connection: close`,
fresh connections, 7 s pacing):

- Edge fuzz with an empty plist: every Android client-info variant
  (Pixel/akd, Pixel/music 4.9.6 and 5.0.2, `Android OS;`, lowercase,
  spaced) and the tb-end1 Xcode string return HTTP 503 (190-byte
  generic page); no client-info returns 403; `AuthKitWin/7.3` and
  `<MacBookPro17,1> <Mac OS X;27.2.1;26B131> … akd` return HTTP 200.
- Full init with the Rust-generated pair: Android claim → 503;
  foreign Mac claim → 200 `ec=-22410` for a nonexistent account;
  garbage MD under the same foreign claim → identical `-22410`, and
  no-MD → 503. At `o=init` for a nonexistent account the account-stage
  error precedes any observable cryptographic MD verification.
- Parser differential (HTTP Mac claim + cpd Android claim) → 200
  `ec=-80044` even with garbage MD: the handler compares the HTTP and
  cpd claims against each other and rejects the mismatch itself.
- `AuthKitWin/7.3` claim over the Android MID → 200 `ec=-1`
  (IDMS unexpected response), unchanged from the Mac-claim result.
- `gsd.apple.com` with the Android claim → 403 (146 bytes).

Public data points (anisette-v3-server #61, Nov 2026) show the same
Android tokens receiving `-80045` at init from other networks, while
Windows-ADI tokens with AuthKitWin identity receive the normal
account error. A fresh Android-claim provisioning (new identity,
`text/xml`, LU/device-id byte-identical between provisioning and
init) was still running when this section was written; its result
will be appended here. The store-facing Android path
(`auth.itunes.apple.com/auth/v1/native`, per `bag.xml?ix=6`
`authenticateAccount`) remains the fallback validation route and
needs SAP signing plus credentials, so it was only inventoried.

### Calibration follow-up (same day, later still)

The control probe was recalibrated with tb-end1's true RINFO
(`33883392`, from its provisioning finish log) and dragosol's exact
client-info (`<Mac16,7> <Mac OS X;26.6;25G72> … akd/1.0`, UA
`akd/1.0 CFNetwork/808.1.4`): still HTTP 200 `ec=-22410` for both
Rust-generated and garbage MD, and `ec=-1` (IDMS unexpected response)
for example.com accounts. Edge fuzzing with an empty plist shows the
front door rules precisely: every Android client-info spelling
(including Apparition's exact string) and the tb-end1 Xcode string
get HTTP 503, no client-info gets 403, while `AuthKitWin/7.3` and
`<MacBookPro17,1> <Mac OS X;27.2.1;26B131>` pass the edge (200).
Parser differential (HTTP Mac claim + cpd Android claim) yields
`ec=-80044` even with garbage MD — the handler compares the two claims
and rejects the mismatch itself, independently of MD validity.
`gsd.apple.com` with the Android claim answers 403. A fully random
28-byte MD + 60-byte MID with the complete cpd/HTTP field set returns
HTTP 200 `ec=-29004`, `hsc=433` (Anisette Reprovision Required) — so
the request shape does reach Apple's anisette validation; a valid
tb-end1 MID/OTP with a mismatched platform claim returns `-22410`;
with its matching `macOS;13.1;22C65` claim it is blocked at the edge
(503); the Android claim is blocked at the edge (503) regardless of
MD. This host/egress never observed the `-20970` / `-80045` split
reported publicly in Nov 2026; either the codes changed in Dec 2026 or
the egress is subject to IP-level anti-abuse. A fresh Android-claim
provisioning was run end-to-end (new 16-byte identity, Pixel/Android
claim with `gsd`/`gsa` pinned via `ADI_RESOLVE`; RINFO `84215040`,
MID/OTP match its console headers) and shows the same matrix on that
clean state.

## Remaining boundaries

A conclusive Apple-side MD validation needs a credentialed SRP/MZFinance
login (SAP-signed) or an endpoint that checks anisette before account
verification. Warm-state genesis from provisioning inputs (direct-copy
producer wiring for arbitrary records), auxiliary fields for the
tb-end2-class states, and the cold Track C genesis items remain open.
Per the 2026-12-21 strategy note, cold genesis should not block this
warm acceptance path: headers are already mintable end-to-end in Rust
from any sealed WarmState.

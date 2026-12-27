# perun-warm

Standalone pure-Rust warm ADI lane. This crate has no dependency on
`perun-adi-core`, the cold Start/End ladder, planter genesis, `perun-cli`,
Apple binaries, Bionic, or native subprocesses.

It packages the three pieces needed to mint Anisette headers from a compact
provisioned state:

- **PERUNST v1** (`perun_warm::state`): the versioned provisioning container,
  including the optional tag-8 compact `WarmState`.
- **Warm OTP/MID executor** (`perun_warm::otp`, `perun_warm::warmvm`): the
  lifted warm-OTP instruction program (embedded in the artifact) with a
  semantic native ABI for allocator locks, frozen time, and deterministic
  `lstat`.
- **Warm-source generators** (`perun_warm::warm_source`,
  `perun_warm::warm_source32`): pure-Rust producers for the 384-byte
  direct-copy field and the three 32-byte source stages over explicit inputs.
- **CLI** (`warm_headers`, `warmvm`, `adi_state`): mint headers from a case
  bundle or a sealed PERUNST record, verify a warm trace against the embedded
  program, or seal/open PERUNST v1 containers.

## Build

```sh
cargo build -p perun-warm --bins
cargo test -p perun-warm
```

The embedded lifted IR lives at `data/warm_program.bin` (1,657,904 bytes,
65,755 instructions). It is a transcribed instruction program, not an Apple
image, capture, or secret state.

## Mint headers

The binary uses the embedded program by default:

```sh
warm_headers --state state.perunst --identity identity.bin --now --out headers.txt
warm_headers --case lift/case_tM.bin --epoch 1794862800 --out headers.txt
```

`--lift DIR` or `--program FILE` overrides the embedded IR. The header file
is written with mode `0600`; stdout prints lengths only. `--console-log FILE`
compares MID/OTP booleans against a native oracle console log without printing
token bytes.

## Gates

Private corpus gates are environment-driven and skip cleanly without the
private data:

- `PERUN_OTP_LIFT` + `PERUN_WARM_SPARSE_OUT`: 7-state compact WarmState
  seal/open/run_otp gate (`tests/warm_state.rs`, `tests/otp_corpus.rs`).
- `PERUN_WARM_DIRECT_DIR`: generated direct-copy PERUNST gate.
- `PERUN_WARM_SOURCE_DIR` / `PERUN_WARM_SOURCE32_DIR`: checkpoint gates for
  the pure-Rust source producers (`warm_source`, `warm_source32`).
- `tests/embedded_program.rs`: hermetic check that the standalone artifact
  parses its embedded IR without external files.

## Boundary

The warm consumer and header minting are fully pure Rust and independent of
planter genesis. The 384-byte direct-copy and 32-byte source fields can be
generated from explicit semantic pre-loop states, but the cold upstream
genesis that produces those pre-loop states is still an explicit boundary;
this crate does not claim complete cold Start/End or fresh-SPIM `ec=0`
acceptance.

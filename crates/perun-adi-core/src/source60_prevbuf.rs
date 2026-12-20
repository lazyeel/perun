// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Producer of the previous 16-byte buffer read by the source60 seed circuit.
//!
//! The measured circuit is an 82-instruction prefix followed by fifteen
//! repetitions of a 183-instruction block. It reads GP, frame, one external
//! qword and static data, and writes only frame plus output bytes `0..16`.

pub use crate::source60_prevbuf_core::transform_source60_prevbuf;

pub const FRAME_LEN: usize = 0x4500;
pub const INPUT_LEN: usize = 8;
pub const OUTPUT_ADDRESS: u64 = 0x7ffff780f25c;
pub const OUTPUT_LEN: usize = 60;

/// Canonical no-ASLR address of the external qword read by this circuit.
pub const CANONICAL_INPUT_ADDRESS: u64 = 0x7ffff7877d40;
/// Canonical external qword: the `malloc(0xB0)` result (`OUTPUT_ADDRESS - 0x1C`)
/// plus the `movabs` immediate consumed by the traced `lea`.
pub const CANONICAL_INPUT: [u8; INPUT_LEN] =
    (0x7ffff780f240u64.wrapping_add(0x652e_6f47_650b_2aa0)).to_le_bytes();

/// Install the canonical-layout external input address and word.
pub fn apply_canonical_input(state: &mut Source60PrevBufState) {
    state.input_address = CANONICAL_INPUT_ADDRESS;
    state.input = CANONICAL_INPUT;
}

pub const LIB_BASE: u64 = 0x7ffff7679000;
/// Canonical dispatch-table pointer held in R12 at this boundary.
pub const CANONICAL_R12: u64 = LIB_BASE + 0x48c0;

/// Canonicalize the entry GP ABI measured by independent zero mutations:
/// only RBP (frame geometry) and R12 (static dispatch table) are required;
/// every other GP may be zero without changing the generated buffer or frame.
pub fn canonicalize_entry_registers(state: &mut Source60PrevBufState) {
    let rbp = state.registers[6];
    state.registers = [0; 16];
    state.registers[6] = rbp;
    state.registers[12] = CANONICAL_R12;
}

/// Frame ranges whose initial bytes can affect the generated buffer.
/// Read-before-write gives five ranges (48 bytes); per-byte XOR mutations
/// show `0x3a18..0x3a20` and `0x4390..0x4398` are output-inert, leaving the
/// three ranges below (32 bytes).
pub const REQUIRED_FRAME_RANGES: [(usize, usize); 3] =
    [(0x120, 0x130), (0x3740, 0x3748), (0x3f38, 0x3f40)];

/// Canonicalize the entry frame to the measured output-required subset.
/// The qword at `0x3740` is derived as the address of frame+0x120
/// (`RBP-0x43e0`); the 16-byte key at `0x120` and the scalar at `0x3f38`
/// remain explicit semantic inputs preserved from the caller. Every other
/// frame byte is zeroed. This preserves the generated 16-byte buffer, not
/// the native final frame (whose inert initial bytes are not reproduced).
pub fn canonicalize_entry_frame(state: &mut Source60PrevBufState) {
    let rbp = state.registers[6];
    let mut key = [0u8; 16];
    key.copy_from_slice(&state.frame[0x120..0x130]);
    let mut scalar = [0u8; 8];
    scalar.copy_from_slice(&state.frame[0x3f38..0x3f40]);
    state.frame.fill(0);
    state.frame[0x120..0x130].copy_from_slice(&key);
    state.frame[0x3740..0x3748].copy_from_slice(&rbp.wrapping_sub(0x43e0).to_le_bytes());
    state.frame[0x3f38..0x3f40].copy_from_slice(&scalar);
}

#[derive(Clone)]
pub struct Source60PrevBufState {
    pub registers: [u64; 16],
    pub frame: Vec<u8>,
    pub input_address: u64,
    pub input: [u8; INPUT_LEN],
    pub output: [u8; OUTPUT_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidSource60PrevBufFrame;

impl core::fmt::Display for InvalidSource60PrevBufFrame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "source60-prevbuf frame must be exactly {FRAME_LEN} bytes"
        )
    }
}

impl std::error::Error for InvalidSource60PrevBufFrame {}

impl Source60PrevBufState {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        input_address: u64,
        input: [u8; INPUT_LEN],
        output: [u8; OUTPUT_LEN],
    ) -> Result<Self, InvalidSource60PrevBufFrame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidSource60PrevBufFrame);
        }
        Ok(Self {
            registers,
            frame,
            input_address,
            input,
            output,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    const STATE_LEN: usize = 128 + FRAME_LEN + 8 + INPUT_LEN + OUTPUT_LEN;

    fn parse(bytes: &[u8]) -> Source60PrevBufState {
        assert_eq!(bytes.len(), STATE_LEN);
        let mut registers = [0u64; 16];
        for (index, slot) in registers.iter_mut().enumerate() {
            let at = index * 8;
            *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        }
        let frame_at = 128;
        let address_at = frame_at + FRAME_LEN;
        let input_at = address_at + 8;
        let output_at = input_at + INPUT_LEN;
        Source60PrevBufState {
            registers,
            frame: bytes[frame_at..address_at].to_vec(),
            input_address: u64::from_le_bytes(bytes[address_at..input_at].try_into().unwrap()),
            input: bytes[input_at..output_at].try_into().unwrap(),
            output: bytes[output_at..].try_into().unwrap(),
        }
    }

    fn load_pair(root: &Path, case: &str) -> (Source60PrevBufState, Source60PrevBufState) {
        let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
        assert_eq!(bytes.len(), 2 * STATE_LEN);
        (parse(&bytes[..STATE_LEN]), parse(&bytes[STATE_LEN..]))
    }

    fn assert_state(actual: &Source60PrevBufState, expected: &Source60PrevBufState, case: &str) {
        let gp_mismatches: Vec<usize> = (0..16)
            .filter(|&index| actual.registers[index] != expected.registers[index])
            .collect();
        assert!(
            gp_mismatches.is_empty(),
            "{case}: GP mismatches {gp_mismatches:?}"
        );
        assert!(actual.frame == expected.frame, "{case}: frame mismatch");
        assert!(
            actual.input_address == expected.input_address,
            "{case}: input address mismatch"
        );
        assert!(actual.input == expected.input, "{case}: input mismatch");
        assert!(actual.output == expected.output, "{case}: output mismatch");
    }

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(Source60PrevBufState::new(
            [0; 16],
            vec![0; 15],
            0,
            [0; INPUT_LEN],
            [0; OUTPUT_LEN]
        )
        .is_err());
    }

    #[test]
    fn prevbuf_matches_full_native_checkpoints_on_two_lineages() {
        let Some(root) = std::env::var_os("PERUN_SOURCE60_PREVBUF_DIR").map(PathBuf::from) else {
            eprintln!("PERUN_SOURCE60_PREVBUF_DIR unset -- skipping source60-prevbuf gate");
            return;
        };
        for case in ["case1", "case2"] {
            let (mut state, expected) = load_pair(&root, case);
            apply_canonical_input(&mut state);
            canonicalize_entry_registers(&mut state);
            canonicalize_entry_frame(&mut state);
            state.output = [0; OUTPUT_LEN];
            let generated = transform_source60_prevbuf(&mut state);
            assert!(
                generated == expected.output[..16],
                "{case}: canonical-GP/frame generated previous buffer mismatch"
            );

            let (mut state, expected) = load_pair(&root, case);
            apply_canonical_input(&mut state);
            canonicalize_entry_registers(&mut state);
            state.output = [0; OUTPUT_LEN];
            let generated = transform_source60_prevbuf(&mut state);
            assert!(
                generated == expected.output[..16],
                "{case}: canonical-GP generated previous buffer mismatch"
            );
            assert!(
                state.frame == expected.frame,
                "{case}: canonical-GP frame mismatch"
            );
            assert!(
                state.output == expected.output,
                "{case}: canonical-GP output mismatch"
            );

            let (mut state, expected) = load_pair(&root, case);
            apply_canonical_input(&mut state);
            state.output = [0; OUTPUT_LEN];
            let generated = transform_source60_prevbuf(&mut state);
            assert_state(&state, &expected, case);
            assert!(
                generated == expected.output[..16],
                "{case}: generated previous buffer mismatch"
            );

            if std::env::var_os("PERUN_PREVBUF_GP_CENSUS").is_some() {
                let previous_hook = std::panic::take_hook();
                std::panic::set_hook(Box::new(|_| {}));
                for index in 0..16 {
                    let (mut probe, probe_expected) = load_pair(&root, case);
                    apply_canonical_input(&mut probe);
                    probe.output = [0; OUTPUT_LEN];
                    probe.registers[index] = 0;
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let generated = transform_source60_prevbuf(&mut probe);
                        (generated, probe)
                    }));
                    let outcome = match result {
                        Ok((generated, final_state))
                            if generated == probe_expected.output[..16]
                                && final_state.frame == probe_expected.frame
                                && final_state.output == probe_expected.output =>
                        {
                            "output+frame match"
                        }
                        Ok((generated, _)) if generated == probe_expected.output[..16] => {
                            "output-only match"
                        }
                        Ok(_) => "mismatch",
                        Err(_) => "panic",
                    };
                    eprintln!("{case}: zero GP[{index}] -> {outcome}");
                }
                std::panic::set_hook(previous_hook);
            }

            if std::env::var_os("PERUN_PREVBUF_FRAME_CENSUS").is_some() {
                let previous_hook = std::panic::take_hook();
                std::panic::set_hook(Box::new(|_| {}));
                let candidate_ranges = [
                    (0x120usize, 0x130usize),
                    (0x3740, 0x3748),
                    (0x3a18, 0x3a20),
                    (0x3f38, 0x3f40),
                    (0x4390, 0x4398),
                ];
                let run_probe = |probe: &mut Source60PrevBufState| {
                    apply_canonical_input(probe);
                    canonicalize_entry_registers(probe);
                    probe.output = [0; OUTPUT_LEN];
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        transform_source60_prevbuf(probe)
                    }))
                };
                {
                    let (mut probe, probe_expected) = load_pair(&root, case);
                    let original_frame = probe.frame.clone();
                    probe.frame = vec![0; FRAME_LEN];
                    for (lo, hi) in candidate_ranges {
                        probe.frame[lo..hi].copy_from_slice(&original_frame[lo..hi]);
                    }
                    let outcome = match run_probe(&mut probe) {
                        Ok(generated) if generated == probe_expected.output[..16] => "output match",
                        Ok(_) => "mismatch",
                        Err(_) => "panic",
                    };
                    eprintln!("{case}: frame keep-RBW-only -> {outcome}");
                }
                for (lo, hi) in candidate_ranges {
                    let (mut probe, probe_expected) = load_pair(&root, case);
                    let original_frame = probe.frame.clone();
                    probe.frame = vec![0; FRAME_LEN];
                    for (range_lo, range_hi) in candidate_ranges {
                        if range_lo != lo {
                            probe.frame[range_lo..range_hi]
                                .copy_from_slice(&original_frame[range_lo..range_hi]);
                        }
                    }
                    let outcome = match run_probe(&mut probe) {
                        Ok(generated) if generated == probe_expected.output[..16] => "output match",
                        Ok(_) => "mismatch",
                        Err(_) => "panic",
                    };
                    eprintln!("{case}: frame zero range {lo:#x}..{hi:#x} -> {outcome}");
                }
                for (lo, hi) in candidate_ranges {
                    for offset in lo..hi {
                        let (mut probe, probe_expected) = load_pair(&root, case);
                        probe.frame[offset] ^= 0xff;
                        let outcome = match run_probe(&mut probe) {
                            Ok(generated) if generated == probe_expected.output[..16] => {
                                "output match"
                            }
                            Ok(_) => "mismatch",
                            Err(_) => "panic",
                        };
                        eprintln!("{case}: frame xor byte {offset:#x} -> {outcome}");
                    }
                }
                std::panic::set_hook(previous_hook);
            }
        }
        eprintln!("source60 prevbuf: 82 + 15x183 instructions, 2 lineages, zero initial output");
    }
}

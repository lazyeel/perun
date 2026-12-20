// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Straight-line producer of the 16-byte seed read by source60-input stage A.
//!
//! The measured circuit executes 3,366 fall-through instructions from
//! `0xC8A6C` through the final seed store at `0xCBE8B`. It reads GP, frame,
//! high-heap, relocated RW and the previous output buffer, and writes only
//! frame plus output bytes `0..16`. No capture or native process is used.

pub use crate::source60_seed_core::transform_source60_seed;

pub const FRAME_LEN: usize = 0x4500;
pub const HIGH_ADDRESS: u64 = 0x7ffff78c8000;
pub const HIGH_LEN: usize = 0x2800;
pub const DATA_ADDRESS: u64 = 0x7ffff77fb000;
pub const DATA_LEN: usize = 0x5000;
pub const OUTPUT_ADDRESS: u64 = 0x7ffff780f25c;
pub const OUTPUT_LEN: usize = 60;

pub const LIB_BASE: u64 = 0x7ffff7679000;
/// Canonical static pointer held in R11 at this boundary.
pub const CANONICAL_R11: u64 = LIB_BASE + 0x184060;

/// Canonicalize the entry GP ABI measured by independent zero mutations:
/// only RBP (frame geometry), R11 (static pointer) and R15 (explicit scalar
/// input) are required; every other GP may be zero.
pub fn canonicalize_entry_registers(state: &mut Source60SeedState) {
    let rbp = state.registers[6];
    let r15 = state.registers[15];
    state.registers = [0; 16];
    state.registers[6] = rbp;
    state.registers[11] = CANONICAL_R11;
    state.registers[15] = r15;
}

#[derive(Clone)]
pub struct Source60SeedState {
    pub registers: [u64; 16],
    pub frame: Vec<u8>,
    pub high: [u8; HIGH_LEN],
    pub data: [u8; DATA_LEN],
    pub output: [u8; OUTPUT_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidSource60SeedFrame;

impl core::fmt::Display for InvalidSource60SeedFrame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "source60-seed frame must be exactly {FRAME_LEN} bytes")
    }
}

impl std::error::Error for InvalidSource60SeedFrame {}

impl Source60SeedState {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        high: [u8; HIGH_LEN],
        data: [u8; DATA_LEN],
        output: [u8; OUTPUT_LEN],
    ) -> Result<Self, InvalidSource60SeedFrame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidSource60SeedFrame);
        }
        Ok(Self {
            registers,
            frame,
            high,
            data,
            output,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    const STATE_LEN: usize = 128 + FRAME_LEN + HIGH_LEN + DATA_LEN + OUTPUT_LEN;

    fn parse(bytes: &[u8]) -> Source60SeedState {
        assert_eq!(bytes.len(), STATE_LEN);
        let mut registers = [0u64; 16];
        for (index, slot) in registers.iter_mut().enumerate() {
            let at = index * 8;
            *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        }
        let frame_at = 128;
        let high_at = frame_at + FRAME_LEN;
        let data_at = high_at + HIGH_LEN;
        let output_at = data_at + DATA_LEN;
        Source60SeedState {
            registers,
            frame: bytes[frame_at..high_at].to_vec(),
            high: bytes[high_at..data_at].try_into().unwrap(),
            data: bytes[data_at..output_at].try_into().unwrap(),
            output: bytes[output_at..].try_into().unwrap(),
        }
    }

    fn load_pair(root: &Path, case: &str) -> (Source60SeedState, Source60SeedState) {
        let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
        assert_eq!(bytes.len(), 2 * STATE_LEN);
        (parse(&bytes[..STATE_LEN]), parse(&bytes[STATE_LEN..]))
    }

    fn assert_state(actual: &Source60SeedState, expected: &Source60SeedState, case: &str) {
        let gp_mismatches: Vec<usize> = (0..16)
            .filter(|&index| actual.registers[index] != expected.registers[index])
            .collect();
        assert!(
            gp_mismatches.is_empty(),
            "{case}: GP mismatches {gp_mismatches:?}"
        );
        assert!(actual.frame == expected.frame, "{case}: frame mismatch");
        assert!(actual.high == expected.high, "{case}: high-heap mismatch");
        assert!(actual.data == expected.data, "{case}: RW mismatch");
        assert!(actual.output == expected.output, "{case}: output mismatch");
    }

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(Source60SeedState::new(
            [0; 16],
            vec![0; 15],
            [0; HIGH_LEN],
            [0; DATA_LEN],
            [0; OUTPUT_LEN]
        )
        .is_err());
    }

    #[test]
    fn seed_matches_full_native_checkpoints_on_two_lineages() {
        let Some(root) = std::env::var_os("PERUN_SOURCE60_SEED_DIR").map(PathBuf::from) else {
            eprintln!("PERUN_SOURCE60_SEED_DIR unset -- skipping source60-seed gate");
            return;
        };
        for case in ["case1", "case2"] {
            let (mut state, expected) = load_pair(&root, case);
            canonicalize_entry_registers(&mut state);
            let seed = transform_source60_seed(&mut state);
            assert!(
                seed == expected.output[..16],
                "{case}: canonical-GP generated seed mismatch"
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
            let seed = transform_source60_seed(&mut state);
            assert_state(&state, &expected, case);
            assert!(
                seed == expected.output[..16],
                "{case}: generated seed mismatch"
            );

            if std::env::var_os("PERUN_SOURCE60_SEED_GP_CENSUS").is_some() {
                let previous_hook = std::panic::take_hook();
                std::panic::set_hook(Box::new(|_| {}));
                for index in 0..16 {
                    let (mut probe, probe_expected) = load_pair(&root, case);
                    probe.registers[index] = 0;
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let generated = transform_source60_seed(&mut probe);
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
        }
        eprintln!("source60 seed: 3,366 straight-line instructions, 2 lineages, full checkpoints");
    }
}

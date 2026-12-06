// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Small cold-heap stages with exact final-store boundaries.
//!
//! D4 executes 7 full 30-instruction circuits plus 15 final instructions.
//! F8 executes 11 full 29-instruction circuits plus the final store.
//! No Apple image, capture read or native subprocess is used.

pub use crate::cold_d4_core::transform_cold_d4;
pub use crate::cold_f8_core::{transform_cold_f8, transform_cold_f8_block, transform_cold_f8_last};

pub const FRAME_LEN: usize = 0x4500;
pub const COLD_LEN: usize = 0xb0;
pub const INPUT_LEN: usize = 31;

#[derive(Clone)]
pub struct ColdStageState {
    pub registers: [u64; 16],
    pub frame: Vec<u8>,
    pub cold: [u8; COLD_LEN],
    pub input_address: u64,
    pub input: [u8; INPUT_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidColdStageFrame;

impl core::fmt::Display for InvalidColdStageFrame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "cold-stage frame must be exactly {FRAME_LEN} bytes")
    }
}

impl std::error::Error for InvalidColdStageFrame {}

impl ColdStageState {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        cold: [u8; COLD_LEN],
        input_address: u64,
        input: [u8; INPUT_LEN],
    ) -> Result<Self, InvalidColdStageFrame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidColdStageFrame);
        }
        Ok(Self {
            registers,
            frame,
            cold,
            input_address,
            input,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    const STATE_LEN: usize = 128 + FRAME_LEN + COLD_LEN + 8 + INPUT_LEN;

    fn parse(bytes: &[u8]) -> ColdStageState {
        assert_eq!(bytes.len(), STATE_LEN);
        let mut registers = [0u64; 16];
        for (index, slot) in registers.iter_mut().enumerate() {
            let at = index * 8;
            *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        }
        let mut at = 128;
        let frame = bytes[at..at + FRAME_LEN].to_vec();
        at += FRAME_LEN;
        let cold = bytes[at..at + COLD_LEN].try_into().unwrap();
        at += COLD_LEN;
        let input_address = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        at += 8;
        let input = bytes[at..at + INPUT_LEN].try_into().unwrap();
        ColdStageState {
            registers,
            frame,
            cold,
            input_address,
            input,
        }
    }

    fn load_pair(root: &Path, case: &str) -> (ColdStageState, ColdStageState) {
        let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
        assert_eq!(bytes.len(), 2 * STATE_LEN);
        (parse(&bytes[..STATE_LEN]), parse(&bytes[STATE_LEN..]))
    }

    fn assert_state(actual: &ColdStageState, expected: &ColdStageState, case: &str) {
        for index in 0..16 {
            assert_eq!(
                actual.registers[index], expected.registers[index],
                "{case}: GP[{index}] mismatch"
            );
        }
        assert!(actual.frame == expected.frame, "{case}: frame mismatch");
        let mismatches: Vec<usize> = (0..COLD_LEN)
            .filter(|&index| actual.cold[index] != expected.cold[index])
            .collect();
        assert!(
            mismatches.is_empty(),
            "{case}: cold mismatches {mismatches:?}"
        );
        assert!(
            actual.input_address == expected.input_address,
            "{case}: input address mismatch"
        );
        assert!(actual.input == expected.input, "{case}: input mismatch");
    }

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(
            ColdStageState::new([0; 16], vec![0; 15], [0; COLD_LEN], 0, [0; INPUT_LEN]).is_err()
        );
    }

    #[test]
    fn d4_and_f8_match_full_native_checkpoints() {
        let Some(d4_root) = std::env::var_os("PERUN_COLD_D4_DIR").map(PathBuf::from) else {
            eprintln!("PERUN_COLD_D4_DIR unset -- skipping cold D4 gate");
            return;
        };
        let Some(f8_root) = std::env::var_os("PERUN_COLD_F8_DIR").map(PathBuf::from) else {
            eprintln!("PERUN_COLD_F8_DIR unset -- skipping cold F8 gate");
            return;
        };
        for case in ["case1", "case2"] {
            let (mut d4, expected_d4) = load_pair(&d4_root, case);
            transform_cold_d4(&mut d4);
            assert_state(&d4, &expected_d4, case);
            let (mut f8, expected_f8) = load_pair(&f8_root, case);
            transform_cold_f8(&mut f8);
            assert_state(&f8, &expected_f8, case);
        }
        eprintln!("cold D4/F8: 2 lineages, full semantic checkpoints");
    }

    #[test]
    fn f8_matches_every_round_checkpoint() {
        let Some(root) = std::env::var_os("PERUN_COLD_F8_ROUNDS_DIR").map(PathBuf::from) else {
            eprintln!("PERUN_COLD_F8_ROUNDS_DIR unset -- skipping F8 round gate");
            return;
        };
        for case in ["case1", "case2"] {
            let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
            assert_eq!(bytes.len(), 13 * STATE_LEN);
            let mut state = parse(&bytes[..STATE_LEN]);
            for round in 0..12 {
                if round < 11 {
                    transform_cold_f8_block(&mut state);
                } else {
                    transform_cold_f8_last(&mut state);
                }
                let at = (round + 1) * STATE_LEN;
                let expected = parse(&bytes[at..at + STATE_LEN]);
                assert_state(&state, &expected, case);
            }
        }
        eprintln!("cold F8: 2 lineages, 12 round checkpoints each");
    }
}

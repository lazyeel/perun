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

pub const LIB_BASE: u64 = 0x7ffff7679000;
pub const COLD_ADDRESS: u64 = 0x7ffff78a22a0;

/// Canonicalize the D4 entry GP measured by zero mutations: preserve
/// RAX/RCX/RDI/R12/R14/R15, install R9=`LIB+0x48c0`, zero the rest
/// (including RBP, which this circuit does not use).
pub fn canonicalize_cold_d4_registers(state: &mut ColdStageState) {
    let (rax, rcx, rdi, r12, r14, r15) = (
        state.registers[0],
        state.registers[2],
        state.registers[5],
        state.registers[12],
        state.registers[14],
        state.registers[15],
    );
    state.registers = [0; 16];
    state.registers[0] = rax;
    state.registers[2] = rcx;
    state.registers[5] = rdi;
    state.registers[9] = LIB_BASE + 0x48c0;
    state.registers[12] = r12;
    state.registers[14] = r14;
    state.registers[15] = r15;
}

/// Canonicalize the F8 entry GP measured by zero mutations: preserve
/// RAX/RCX/RDX/RSI/RBP/R11, install R10=`LIB+0x48c0`, derive
/// R12=`RBP-0x44b0` and R13=`COLD_ADDRESS`, zero the rest.
pub fn canonicalize_cold_f8_registers(state: &mut ColdStageState) {
    let (rax, rcx, rdx, rsi, rbp, r11) = (
        state.registers[0],
        state.registers[2],
        state.registers[3],
        state.registers[4],
        state.registers[6],
        state.registers[11],
    );
    state.registers = [0; 16];
    state.registers[0] = rax;
    state.registers[2] = rcx;
    state.registers[3] = rdx;
    state.registers[4] = rsi;
    state.registers[6] = rbp;
    state.registers[10] = LIB_BASE + 0x48c0;
    state.registers[11] = r11;
    state.registers[12] = rbp.wrapping_sub(0x44b0);
    state.registers[13] = COLD_ADDRESS;
}

/// Canonicalize the D4 entry frame: the circuit reads no initial frame
/// bytes (only the external 31-byte input and static data), so the frame
/// is zeroed. The cold buffer and input are preserved from the caller.
pub fn canonicalize_cold_d4_memory(state: &mut ColdStageState) {
    state.frame = vec![0; FRAME_LEN];
}

/// Canonicalize the F8 entry frame to its measured read-before-write
/// subset (11 bytes at `0x51..0x5c`, preserved as explicit semantic
/// inputs); every other frame byte is zeroed.
pub fn canonicalize_cold_f8_memory(state: &mut ColdStageState) {
    let mut key = [0u8; 11];
    key.copy_from_slice(&state.frame[0x51..0x5c]);
    state.frame = vec![0; FRAME_LEN];
    state.frame[0x51..0x5c].copy_from_slice(&key);
}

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

            let (mut canonical, canonical_expected) = load_pair(&d4_root, case);
            canonicalize_cold_d4_registers(&mut canonical);
            transform_cold_d4(&mut canonical);
            assert!(
                canonical.cold == canonical_expected.cold
                    && canonical.frame == canonical_expected.frame,
                "{case}/d4: canonical GP output/frame diverged"
            );
            let (mut canonical, canonical_expected) = load_pair(&f8_root, case);
            canonicalize_cold_f8_registers(&mut canonical);
            transform_cold_f8(&mut canonical);
            assert!(
                canonical.cold == canonical_expected.cold
                    && canonical.frame == canonical_expected.frame,
                "{case}/f8: canonical GP output/frame diverged"
            );
            let (mut canonical, canonical_expected) = load_pair(&d4_root, case);
            canonicalize_cold_d4_registers(&mut canonical);
            canonicalize_cold_d4_memory(&mut canonical);
            transform_cold_d4(&mut canonical);
            assert!(
                canonical.cold == canonical_expected.cold,
                "{case}/d4: canonical GP/memory output diverged"
            );
            let (mut canonical, canonical_expected) = load_pair(&f8_root, case);
            canonicalize_cold_f8_registers(&mut canonical);
            canonicalize_cold_f8_memory(&mut canonical);
            transform_cold_f8(&mut canonical);
            assert!(
                canonical.cold == canonical_expected.cold,
                "{case}/f8: canonical GP/memory output diverged"
            );

            if std::env::var_os("PERUN_COLD_STAGES_GP_CENSUS").is_some() {
                let previous_hook = std::panic::take_hook();
                std::panic::set_hook(Box::new(|_| {}));
                type TransformFn = fn(&mut ColdStageState);
                for (stage_name, transform, stage_root) in [
                    ("d4", transform_cold_d4 as TransformFn, &d4_root),
                    ("f8", transform_cold_f8 as TransformFn, &f8_root),
                ] {
                    for index in 0..16 {
                        let (mut probe, probe_expected) = load_pair(stage_root, case);
                        probe.registers[index] = 0;
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            transform(&mut probe);
                            probe
                        }));
                        let outcome = match result {
                            Ok(final_state)
                                if final_state.cold == probe_expected.cold
                                    && final_state.frame == probe_expected.frame =>
                            {
                                "output+frame match"
                            }
                            Ok(final_state) if final_state.cold == probe_expected.cold => {
                                "output-only match"
                            }
                            Ok(_) => "mismatch",
                            Err(_) => "panic",
                        };
                        eprintln!("{case}/{stage_name}: zero GP[{index}] -> {outcome}");
                    }
                }
                std::panic::set_hook(previous_hook);
            }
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

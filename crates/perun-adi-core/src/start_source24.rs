// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Start's 24-byte instance of the measured 42-instruction source circuit.
//!
//! This shares the semantic core with End source-60 but executes exactly 23
//! full circuits plus the 24th store. No 25th-iteration precomputation, Apple
//! image, capture read or native subprocess is used.

pub use crate::end_source60_core::{transform_source24, InvalidSource60Frame, Source60State};

pub const SOURCE24_LEN: usize = 0x18;

pub const LIB_BASE: u64 = 0x7ffff7679000;

/// Canonicalize the entry GP measured by zero mutations: preserve
/// RBX/RCX/RDX/RSI/RBP/R10/R11/R12, install canonical R9/R14/R15
/// pointers, and zero the rest (RAX is not required on this path).
pub fn canonicalize_source24_registers(state: &mut Source60State) {
    let (rbx, rcx, rdx, rsi, rbp, r10, r11, r12) = (
        state.registers[1],
        state.registers[2],
        state.registers[3],
        state.registers[4],
        state.registers[6],
        state.registers[10],
        state.registers[11],
        state.registers[12],
    );
    state.registers = [0; 16];
    state.registers[1] = rbx;
    state.registers[2] = rcx;
    state.registers[3] = rdx;
    state.registers[4] = rsi;
    state.registers[6] = rbp;
    state.registers[9] = LIB_BASE + 0x48c0;
    state.registers[10] = r10;
    state.registers[11] = r11;
    state.registers[12] = r12;
    state.registers[14] = LIB_BASE + 0x24a90;
    state.registers[15] = LIB_BASE + 0x44c20;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    const FRAME_LEN: usize = 0x500;
    const HEAP_LEN: usize = 0x4000;
    const DATA_LEN: usize = 0x5000;
    const INPUT_LEN: usize = 0x3c;
    const STATE_LEN: usize = 128 + FRAME_LEN + HEAP_LEN + DATA_LEN + INPUT_LEN + TAIL_LEN;
    const TAIL_LEN: usize = 0x3c;

    fn parse(bytes: &[u8]) -> Source60State {
        assert_eq!(bytes.len(), STATE_LEN);
        let mut registers = [0u64; 16];
        for (index, slot) in registers.iter_mut().enumerate() {
            let at = index * 8;
            *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        }
        let mut at = 128;
        let frame = bytes[at..at + FRAME_LEN].to_vec();
        at += FRAME_LEN;
        let heap = bytes[at..at + HEAP_LEN].try_into().unwrap();
        at += HEAP_LEN;
        let data = bytes[at..at + DATA_LEN].try_into().unwrap();
        at += DATA_LEN;
        let source = bytes[at..at + INPUT_LEN].try_into().unwrap();
        at += INPUT_LEN;
        let tail = bytes[at..at + TAIL_LEN].try_into().unwrap();
        Source60State {
            registers,
            frame,
            heap,
            data,
            source,
            tail,
        }
    }

    fn load_pair(root: &Path, case: &str) -> (Source60State, Source60State) {
        let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
        assert_eq!(bytes.len(), 2 * STATE_LEN);
        (parse(&bytes[..STATE_LEN]), parse(&bytes[STATE_LEN..]))
    }

    fn assert_state(actual: &Source60State, expected: &Source60State, case: &str) {
        assert!(
            actual.registers == expected.registers,
            "{case}: GP mismatch"
        );
        assert!(actual.frame == expected.frame, "{case}: frame mismatch");
        assert!(actual.heap == expected.heap, "{case}: heap mismatch");
        assert!(actual.data == expected.data, "{case}: RW mismatch");
        assert!(actual.source == expected.source, "{case}: input mismatch");
        assert!(actual.tail == expected.tail, "{case}: tail mismatch");
    }

    #[test]
    fn source24_matches_two_native_final_store_checkpoints() {
        let Some(root) = std::env::var_os("PERUN_START_SOURCE24_DIR").map(PathBuf::from) else {
            eprintln!("PERUN_START_SOURCE24_DIR unset -- skipping Start source-24 gate");
            return;
        };
        for case in ["a5", "seq"] {
            let (mut state, expected) = load_pair(&root, case);
            let output = transform_source24(&mut state);
            assert_state(&state, &expected, case);
            assert!(
                output == expected.tail[..SOURCE24_LEN],
                "{case}: source-24 output mismatch"
            );
            let (mut canonical, canonical_expected) = load_pair(&root, case);
            canonicalize_source24_registers(&mut canonical);
            let generated = transform_source24(&mut canonical);
            assert!(
                generated == canonical_expected.tail[..SOURCE24_LEN]
                    && canonical.frame == canonical_expected.frame,
                "{case}: canonical GP output/frame diverged"
            );

            if std::env::var_os("PERUN_START_SOURCE24_GP_CENSUS").is_some() {
                let previous_hook = std::panic::take_hook();
                std::panic::set_hook(Box::new(|_| {}));
                for index in 0..16 {
                    let (mut probe, probe_expected) = load_pair(&root, case);
                    probe.registers[index] = 0;
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let generated = transform_source24(&mut probe);
                        (generated, probe)
                    }));
                    let outcome = match result {
                        Ok((generated, final_state))
                            if generated == probe_expected.tail[..SOURCE24_LEN]
                                && final_state.frame == probe_expected.frame =>
                        {
                            "output+frame match"
                        }
                        Ok((generated, _)) if generated == probe_expected.tail[..SOURCE24_LEN] => {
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
        eprintln!("Start source24: 2 lineages, full final-store checkpoints");
    }
}

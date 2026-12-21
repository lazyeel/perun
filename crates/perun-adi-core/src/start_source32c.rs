// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Start's two 488-instruction source-32c passes.
//!
//! The larger End source-32c block contains later, unrelated work and is not
//! executed on this path. No bridge, 25th source-60 iteration, Apple image,
//! capture read or native subprocess is used.

pub use crate::end_source32c::{InvalidSource32cFrame, Source32cState};
pub use crate::start_source32c_core::transform_start_source32c_pass;

pub const SOURCE32C_LEN: usize = 0x20;

pub const LIB_BASE: u64 = 0x7ffff7679000;

fn canonicalize_start_source32c_registers(state: &mut Source32cState, preserve_rcx: bool) {
    let (rax, rcx, rdx, rsi, rbp, r9, r10, r12, r13, r15) = (
        state.registers[0],
        state.registers[2],
        state.registers[3],
        state.registers[4],
        state.registers[6],
        state.registers[9],
        state.registers[10],
        state.registers[12],
        state.registers[13],
        state.registers[15],
    );
    state.registers = [0; 16];
    state.registers[0] = rax;
    if preserve_rcx {
        state.registers[2] = rcx;
    }
    state.registers[3] = rdx;
    state.registers[4] = rsi;
    state.registers[6] = rbp;
    state.registers[9] = r9;
    state.registers[10] = r10;
    state.registers[11] = LIB_BASE + 0x184060;
    state.registers[12] = r12;
    state.registers[13] = r13;
    state.registers[15] = r15;
}

/// Canonicalize the first pass entry GP measured by zero mutations:
/// preserve the scalar registers and RBP, install R11=`LIB+0x184060`,
/// zero the rest (RCX is not required on this pass).
pub fn canonicalize_start_source32c_pass1_registers(state: &mut Source32cState) {
    canonicalize_start_source32c_registers(state, false);
}

/// Canonicalize the second pass entry GP measured by zero mutations;
/// RCX is additionally required on this pass.
pub fn canonicalize_start_source32c_pass2_registers(state: &mut Source32cState) {
    canonicalize_start_source32c_registers(state, true);
}

pub const HIGH_ADDRESS: u64 = 0x7ffff78c8000;

/// Canonicalize the entry memory measured by aggregate zero mutations
/// and read-before-write: the heap is not read and is zeroed; the frame
/// is reduced to its 164 read-before-write bytes in 7 ranges (HIGH
/// pointer qwords at `0x430/0x490/0x4a0/0x4a8` derived); RW is reduced
/// to the three qwords at `0x2650/0x28e0/0x2cf0`.
pub fn canonicalize_start_source32c_memory(state: &mut Source32cState) {
    let original_frame = state.frame.clone();
    let original_data = state.data;
    state.frame = vec![0; state.frame.len()];
    for (lo, hi) in [
        (0x30cusize, 0x310usize),
        (0x320, 0x358),
        (0x388, 0x3b0),
        (0x3b8, 0x3d0),
        (0x430, 0x438),
        (0x490, 0x49c),
        (0x4a0, 0x4b4),
    ] {
        state.frame[lo..hi].copy_from_slice(&original_frame[lo..hi]);
    }
    for (offset, value) in [
        (0x430usize, HIGH_ADDRESS + 0x600),
        (0x490, HIGH_ADDRESS + 0x1500),
        (0x4a0, HIGH_ADDRESS + 0xb00),
        (0x4a8, HIGH_ADDRESS + 0x100),
    ] {
        state.frame[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    state.data = [0; 0x5000];
    for offset in [0x2650usize, 0x28e0, 0x2cf0] {
        state.data[offset..offset + 8].copy_from_slice(&original_data[offset..offset + 8]);
    }
    state.heap = [0; 0x4000];
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::end_source32b::{transform_source32b, Source32bState};
    use std::path::{Path, PathBuf};

    const FRAME_LEN: usize = 0x4500;
    const HEAP_LEN: usize = 0x4000;
    const DATA_LEN: usize = 0x5000;
    const STATE_LEN: usize = 128 + FRAME_LEN + HEAP_LEN + DATA_LEN + SOURCE32C_LEN + SOURCE32C_LEN;

    struct Parts {
        registers: [u64; 16],
        frame: Vec<u8>,
        heap: [u8; HEAP_LEN],
        data: [u8; DATA_LEN],
        source: [u8; SOURCE32C_LEN],
        tail: [u8; SOURCE32C_LEN],
    }

    fn parse(bytes: &[u8]) -> Parts {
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
        let source = bytes[at..at + SOURCE32C_LEN].try_into().unwrap();
        at += SOURCE32C_LEN;
        let tail = bytes[at..at + SOURCE32C_LEN].try_into().unwrap();
        Parts {
            registers,
            frame,
            heap,
            data,
            source,
            tail,
        }
    }

    fn load_c(
        root: &Path,
        case: &str,
    ) -> (
        Source32cState,
        Source32cState,
        Source32cState,
        Source32cState,
    ) {
        let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
        assert_eq!(bytes.len(), 4 * STATE_LEN);
        let initial = parse(&bytes[..STATE_LEN]);
        let first = parse(&bytes[STATE_LEN..2 * STATE_LEN]);
        let middle = parse(&bytes[2 * STATE_LEN..3 * STATE_LEN]);
        let expected = parse(&bytes[3 * STATE_LEN..]);
        (
            Source32cState {
                registers: initial.registers,
                frame: initial.frame,
                heap: initial.heap,
                data: initial.data,
                source: initial.source,
                tail: initial.tail,
            },
            Source32cState {
                registers: first.registers,
                frame: first.frame,
                heap: first.heap,
                data: first.data,
                source: first.source,
                tail: first.tail,
            },
            Source32cState {
                registers: middle.registers,
                frame: middle.frame,
                heap: middle.heap,
                data: middle.data,
                source: middle.source,
                tail: middle.tail,
            },
            Source32cState {
                registers: expected.registers,
                frame: expected.frame,
                heap: expected.heap,
                data: expected.data,
                source: expected.source,
                tail: expected.tail,
            },
        )
    }

    fn load_b(root: &Path, case: &str) -> (Source32bState, [u8; SOURCE32C_LEN]) {
        let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
        assert_eq!(bytes.len(), STATE_LEN + SOURCE32C_LEN);
        let parts = parse(&bytes[..STATE_LEN]);
        let expected = bytes[STATE_LEN..].try_into().unwrap();
        (
            Source32bState {
                registers: parts.registers,
                frame: parts.frame,
                heap: parts.heap,
                data: parts.data,
                source: parts.source,
                tail: parts.tail,
            },
            expected,
        )
    }

    #[test]
    fn start_source32c_matches_full_checkpoints_and_chains_after_b() {
        let Some(root_b) = std::env::var_os("PERUN_START_SOURCE32B_DIR").map(PathBuf::from) else {
            eprintln!("PERUN_START_SOURCE32B_DIR unset -- skipping Start source-32c gate");
            return;
        };
        let Some(root_c) = std::env::var_os("PERUN_START_SOURCE32C_DIR").map(PathBuf::from) else {
            eprintln!("PERUN_START_SOURCE32C_DIR unset -- skipping Start source-32c gate");
            return;
        };
        for case in ["case1", "case2"] {
            let (mut b, expected_b) = load_b(&root_b, case);
            let actual_b = transform_source32b(&mut b);
            assert!(actual_b == expected_b, "{case}: source-32b output mismatch");
            let (mut c, first_c, middle_c, expected_c) = load_c(&root_c, case);
            assert!(
                actual_b == c.source && actual_b == c.tail,
                "{case}: B/C input boundary"
            );

            let first = transform_start_source32c_pass(&mut c);
            assert!(first == first_c.tail, "{case}: first-pass output mismatch");
            assert!(
                c.registers == first_c.registers,
                "{case}: first-pass GP mismatch"
            );
            assert!(
                c.frame == first_c.frame,
                "{case}: first-pass frame mismatch"
            );
            assert!(c.heap == first_c.heap, "{case}: first-pass heap mismatch");
            assert!(c.data == first_c.data, "{case}: first-pass RW mismatch");
            assert!(c.tail == first_c.tail, "{case}: first-pass tail mismatch");

            let mut c = middle_c;
            let second = transform_start_source32c_pass(&mut c);
            assert!(
                second == expected_c.tail,
                "{case}: second-pass output mismatch"
            );
            assert!(
                c.registers == expected_c.registers,
                "{case}: second-pass GP mismatch"
            );
            assert!(
                c.frame == expected_c.frame,
                "{case}: second-pass frame mismatch"
            );
            assert!(
                c.heap == expected_c.heap,
                "{case}: second-pass heap mismatch"
            );
            assert!(c.data == expected_c.data, "{case}: second-pass RW mismatch");
            assert!(
                c.tail == expected_c.tail,
                "{case}: second-pass tail mismatch"
            );
        }
        eprintln!("Start source32c: B -> two 488-instruction passes on 2 lineages");
    }
}

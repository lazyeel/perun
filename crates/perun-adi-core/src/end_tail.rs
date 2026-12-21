// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Independent arithmetic for the 34-block transformation inside native End.
//!
//! [`TailState`] is an explicit semantic boundary, not a provisioning record or
//! a complete `ProvisioningEnd`. Genesis of the intermediate tail and the
//! surrounding header/trailer remains separate work. The circuit itself uses no
//! Apple image, capture read, libc call or native subprocess.

pub use crate::end_tail_core::{transform_tail, InvalidTailFrame, TailState};

/// Length of the output region transformed by the circuit.
pub const TAIL_LEN: usize = 0x220;

/// Output plus the 16-byte chaining/trailer input read by the circuit.
pub const TAIL_STATE_LEN: usize = 0x230;

/// Canonicalize the entry GP measured by zero mutations: preserve
/// RCX/RDX/RBP/R8/R9/R10/R11/R13/R14/R15 and zero the rest.
pub fn canonicalize_tail_registers(state: &mut TailState) {
    let (rcx, rdx, rbp, r8, r9, r10, r11, r13, r14, r15) = (
        state.registers[2],
        state.registers[3],
        state.registers[6],
        state.registers[8],
        state.registers[9],
        state.registers[10],
        state.registers[11],
        state.registers[13],
        state.registers[14],
        state.registers[15],
    );
    state.registers = [0; 16];
    state.registers[2] = rcx;
    state.registers[3] = rdx;
    state.registers[6] = rbp;
    state.registers[8] = r8;
    state.registers[9] = r9;
    state.registers[10] = r10;
    state.registers[11] = r11;
    state.registers[13] = r13;
    state.registers[14] = r14;
    state.registers[15] = r15;
}

pub const LIB_BASE: u64 = 0x7ffff7679000;
pub const HIGH_ADDRESS: u64 = 0x7ffff78c8000;
pub const TAIL_ADDRESS: u64 = 0x7ffff78335b5;

/// Canonicalize the entry memory to the measured read-before-write
/// subsets: frame 593 bytes in 24 ranges (pointer qwords derived from
/// layout) and RW only the four qwords at
/// `0x25a8/0x26c0/0x2c78/0x3058`. The heap (lineage-dependent read
/// ranges) and tail buffer (unwritten bytes pass through to the output)
/// are preserved.
pub fn canonicalize_tail_memory(state: &mut TailState) {
    let original_frame = state.frame.clone();
    let original_data = state.data;
    state.frame = vec![0; state.frame.len()];
    for (lo, hi) in [
        (0x180usize, 0x188usize),
        (0x190, 0x194),
        (0x198, 0x19c),
        (0x1a0, 0x1a4),
        (0x1a8, 0x1a9),
        (0x1b0, 0x1bc),
        (0x1c0, 0x1c4),
        (0x1c8, 0x1dc),
        (0x1e4, 0x228),
        (0x230, 0x238),
        (0x254, 0x26c),
        (0x2d8, 0x300),
        (0x304, 0x324),
        (0x330, 0x338),
        (0x340, 0x384),
        (0x388, 0x3c8),
        (0x3cc, 0x3fc),
        (0x400, 0x418),
        (0x420, 0x43c),
        (0x440, 0x448),
        (0x44c, 0x480),
        (0x488, 0x48c),
        (0x494, 0x4c0),
        (0x4c8, 0x4d8),
    ] {
        state.frame[lo..hi].copy_from_slice(&original_frame[lo..hi]);
    }
    for (offset, value) in [
        (0x180usize, TAIL_ADDRESS),
        (0x1c8, LIB_BASE + 0x350c0),
        (0x230, LIB_BASE + 0x43900),
        (0x2e0, LIB_BASE + 0x1b830),
        (0x360, LIB_BASE + 0x187f0),
        (0x3a0, HIGH_ADDRESS + 0x1a00),
        (0x3a8, HIGH_ADDRESS + 0x600),
        (0x4c8, HIGH_ADDRESS + 0x3300),
        (0x4d0, HIGH_ADDRESS + 0x2400),
    ] {
        state.frame[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    state.data = [0; 0x5000];
    for offset in [0x25a8usize, 0x26c0, 0x2c78, 0x3058] {
        state.data[offset..offset + 8].copy_from_slice(&original_data[offset..offset + 8]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(TailState::new(
            [0; 16],
            vec![0; 15],
            [0; 0x4000],
            [0; 0x5000],
            [0; TAIL_STATE_LEN]
        )
        .is_err());
    }
}

// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Independent arithmetic for the third 32-byte End source stage.
//!
//! [`Source32cState`] is an explicit semantic boundary, not a complete
//! `ProvisioningEnd`. No Apple image, capture read, libc call or native
//! subprocess is used.

pub use crate::end_source32c_core::{transform_source32c, InvalidSource32cFrame, Source32cState};

/// Number of output bytes produced by this stage.
pub const SOURCE32C_LEN: usize = 0x20;

/// Number of input bytes transformed by this stage.
pub const SOURCE32C_INPUT_LEN: usize = 0x20;

/// Canonicalize the entry GP measured by zero mutations: only RBP
/// (frame geometry) is required; every other GP may be zero.
pub fn canonicalize_source32c_registers(state: &mut Source32cState) {
    let rbp = state.registers[6];
    state.registers = [0; 16];
    state.registers[6] = rbp;
}

pub const LIB_BASE: u64 = 0x7ffff7679000;
pub const HIGH_ADDRESS: u64 = 0x7ffff78c8000;
pub const SOURCE_ADDRESS: u64 = 0x7ffff78a22a4;

/// Canonicalize the End entry memory to its measured read-before-write
/// subsets: frame 172 bytes in 14 ranges (layout pointer qwords
/// derived) and RW four qwords at `0x2648/0x2650/0x28e0/0x2cf0`.
/// Heap and source are preserved.
pub fn canonicalize_end_source32c_memory(state: &mut Source32cState) {
    let original_frame = state.frame.clone();
    let original_data = state.data;
    state.frame = vec![0; state.frame.len()];
    for (lo, hi) in [
        (0x2f0usize, 0x308usize),
        (0x30c, 0x320),
        (0x368, 0x36c),
        (0x380, 0x388),
        (0x3b0, 0x3b4),
        (0x3dc, 0x3e8),
        (0x3f8, 0x3fc),
        (0x41c, 0x424),
        (0x428, 0x438),
        (0x458, 0x460),
        (0x470, 0x480),
        (0x488, 0x49c),
        (0x4a0, 0x4b4),
        (0x4b8, 0x4c0),
    ] {
        state.frame[lo..hi].copy_from_slice(&original_frame[lo..hi]);
    }
    for (offset, value) in [
        (0x2f0usize, LIB_BASE + 0x11100),
        (0x300, LIB_BASE + 0x46f50),
        (0x380, SOURCE_ADDRESS),
        (0x428, HIGH_ADDRESS + 0x2400),
        (0x430, HIGH_ADDRESS + 0x600),
        (0x458, HIGH_ADDRESS + 0x1000),
        (0x488, HIGH_ADDRESS + 0x1f00),
        (0x490, HIGH_ADDRESS + 0x1500),
        (0x4a0, HIGH_ADDRESS + 0xb00),
        (0x4a8, HIGH_ADDRESS + 0x100),
        (0x4b8, HIGH_ADDRESS + 0x1a00),
    ] {
        state.frame[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    state.data = [0; 0x5000];
    for offset in [0x2648usize, 0x2650, 0x28e0, 0x2cf0] {
        state.data[offset..offset + 8].copy_from_slice(&original_data[offset..offset + 8]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(Source32cState::new(
            [0; 16],
            vec![0; 15],
            [0; 0x4000],
            [0; 0x5000],
            [0; SOURCE32C_INPUT_LEN],
            [0; SOURCE32C_LEN]
        )
        .is_err());
    }
}

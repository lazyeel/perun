// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Independent arithmetic for the first 32-byte End source stage.
//!
//! [`Source32aState`] is an explicit semantic boundary, not a complete
//! `ProvisioningEnd`. No Apple image, capture read, libc call or native
//! subprocess is used.

pub use crate::end_source32a_core::{transform_source32a, InvalidSource32aFrame, Source32aState};

/// Number of output bytes produced by this stage.
pub const SOURCE32A_LEN: usize = 0x20;

/// Number of independent source bytes consumed by this stage.
pub const SOURCE32A_INPUT_LEN: usize = 0x20;

pub const LIB_BASE: u64 = 0x7ffff7679000;

/// Canonicalize the entry GP measured by zero mutations on the cold
/// same-process lineages: preserve RBX/RCX/RBP/R9/R13, derive RDI as
/// `RBP+0x3f20`, install canonical R12/R15 pointers, zero the rest.
pub fn canonicalize_source32a_registers(state: &mut Source32aState) {
    let (rbx, rcx, rbp, r9, r13) = (
        state.registers[1],
        state.registers[2],
        state.registers[6],
        state.registers[9],
        state.registers[13],
    );
    state.registers = [0; 16];
    state.registers[1] = rbx;
    state.registers[2] = rcx;
    state.registers[5] = rbp.wrapping_add(0x3f20);
    state.registers[6] = rbp;
    state.registers[9] = r9;
    state.registers[12] = LIB_BASE + 0x184060;
    state.registers[13] = r13;
    state.registers[15] = LIB_BASE + 0x7fd0;
}

pub const SOURCE_ADDRESS: u64 = 0x7ffff780f2a4;
pub const DATA_ADDRESS: u64 = 0x7ffff77fb000;

/// Canonicalize the entry memory measured by aggregate zero mutations
/// and read-before-write: the heap is not read and is zeroed; the frame
/// is reduced to its two read-before-write qwords (at `0x4c0` preserved,
/// at `0x4428` derived as `SOURCE_ADDRESS`); RW is reduced to the
/// qwords at `0x2228/0x2248/0x2710` (preserved), `0x4108` (derived as
/// `DATA+0x4080`) and dwords at `0x4084/0x4158`. Source is preserved.
pub fn canonicalize_source32a_memory(state: &mut Source32aState) {
    let original_frame = state.frame.clone();
    let original_data = state.data;
    state.frame = vec![0; state.frame.len()];
    state.frame[0x4c0..0x4c8].copy_from_slice(&original_frame[0x4c0..0x4c8]);
    state.frame[0x4428..0x4430].copy_from_slice(&SOURCE_ADDRESS.to_le_bytes());
    state.data = [0; 0x5000];
    for offset in [0x2228usize, 0x2248, 0x2710] {
        state.data[offset..offset + 8].copy_from_slice(&original_data[offset..offset + 8]);
    }
    state.data[0x4108..0x4110].copy_from_slice(&(DATA_ADDRESS + 0x4080).to_le_bytes());
    for offset in [0x4084usize, 0x4158] {
        state.data[offset..offset + 4].copy_from_slice(&original_data[offset..offset + 4]);
    }
    state.heap = [0; 0x4000];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(Source32aState::new(
            [0; 16],
            vec![0; 15],
            [0; 0x4000],
            [0; 0x5000],
            [0; SOURCE32A_INPUT_LEN],
            [0; SOURCE32A_LEN]
        )
        .is_err());
    }
}

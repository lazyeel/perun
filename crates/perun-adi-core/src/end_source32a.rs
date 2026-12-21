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

/// Canonicalize the entry heap measured by aggregate zero mutation: the
/// heap does not affect the output and is zeroed.
pub fn canonicalize_source32a_memory(state: &mut Source32aState) {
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

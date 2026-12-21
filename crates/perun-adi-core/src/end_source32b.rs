// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Independent arithmetic for the second 32-byte End source stage.
//!
//! [`Source32bState`] is an explicit semantic boundary, not a complete
//! `ProvisioningEnd`. No Apple image, capture read, libc call or native
//! subprocess is used.

pub use crate::end_source32b_core::{transform_source32b, InvalidSource32bFrame, Source32bState};

/// Number of output bytes produced by this stage.
pub const SOURCE32B_LEN: usize = 0x20;

/// Number of input bytes transformed by this stage.
pub const SOURCE32B_INPUT_LEN: usize = 0x20;

/// Canonicalize the entry GP measured by zero mutations on the cold
/// same-process lineages: preserve RBX/RSI/RBP/R13/R14 and zero the rest.
pub fn canonicalize_source32b_registers(state: &mut Source32bState) {
    let (rbx, rsi, rbp, r13, r14) = (
        state.registers[1],
        state.registers[4],
        state.registers[6],
        state.registers[13],
        state.registers[14],
    );
    state.registers = [0; 16];
    state.registers[1] = rbx;
    state.registers[4] = rsi;
    state.registers[6] = rbp;
    state.registers[13] = r13;
    state.registers[14] = r14;
}

/// Canonicalize the entry memory measured by aggregate zero mutations:
/// heap and relocated RW do not affect the output and are zeroed.
pub fn canonicalize_source32b_memory(state: &mut Source32bState) {
    state.heap = [0; 0x4000];
    state.data = [0; 0x5000];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(Source32bState::new(
            [0; 16],
            vec![0; 15],
            [0; 0x4000],
            [0; 0x5000],
            [0; SOURCE32B_INPUT_LEN],
            [0; SOURCE32B_LEN]
        )
        .is_err());
    }
}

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

// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Independent arithmetic for the 544 one-byte iterations preceding End tail.
//!
//! [`PretailState`] is an explicit semantic boundary, not a complete
//! `ProvisioningEnd`. Genesis of this state and the following 34-block stage
//! remain separate work. The circuit uses no Apple image, capture read, libc
//! call or native subprocess.

pub use crate::end_pretail_core::{transform_pretail, InvalidPretailFrame, PretailState};

/// Length of the intermediate output region.
pub const PRETAIL_LEN: usize = 0x220;

/// Output plus sixteen following state bytes available to the circuit.
pub const PRETAIL_STATE_LEN: usize = 0x230;

/// Length of the independent read-only source region.
pub const PRETAIL_SOURCE_LEN: usize = 0x220;

pub const TAIL_ADDRESS: u64 = 0x7ffff78335b5;

/// Canonicalize the entry GP measured by zero mutations: preserve
/// RAX/RBX/RCX/RDX/RDI/RBP/R8/R12/R15, derive RSI=`TAIL_ADDRESS`,
/// and zero the rest.
pub fn canonicalize_pretail_registers(state: &mut PretailState) {
    let (rax, rbx, rcx, rdx, rdi, rbp, r8, r12, r15) = (
        state.registers[0],
        state.registers[1],
        state.registers[2],
        state.registers[3],
        state.registers[5],
        state.registers[6],
        state.registers[8],
        state.registers[12],
        state.registers[15],
    );
    state.registers = [0; 16];
    state.registers[0] = rax;
    state.registers[1] = rbx;
    state.registers[2] = rcx;
    state.registers[3] = rdx;
    state.registers[4] = TAIL_ADDRESS;
    state.registers[5] = rdi;
    state.registers[6] = rbp;
    state.registers[8] = r8;
    state.registers[12] = r12;
    state.registers[15] = r15;
}

/// Canonicalize the entry memory measured by aggregate zero mutations:
/// the heap, relocated RW and initial tail bytes do not affect the
/// output and are zeroed; frame and source are preserved.
pub fn canonicalize_pretail_memory(state: &mut PretailState) {
    state.heap = [0; 0x4000];
    state.data = [0; 0x5000];
    state.tail = [0; PRETAIL_STATE_LEN];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(PretailState::new(
            [0; 16],
            vec![0; 15],
            [0; 0x4000],
            [0; 0x5000],
            [0; PRETAIL_SOURCE_LEN],
            [0; PRETAIL_STATE_LEN]
        )
        .is_err());
    }
}

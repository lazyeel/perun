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

pub const SOURCE_ADDRESS: u64 = 0x7ffff7833800;

/// Canonicalize the entry memory measured by aggregate zero mutations
/// and read-before-write: the heap, relocated RW and initial tail bytes
/// do not affect the output and are zeroed. The frame is reduced to its
/// 20 read-before-write bytes — the qwords at `0x180`/`0x3d0` are derived
/// as `TAIL_ADDRESS`/`SOURCE_ADDRESS` and the dword at `0x4d0` is
/// preserved. The source buffer is preserved.
pub fn canonicalize_pretail_memory(state: &mut PretailState) {
    let mut dword_4d0 = [0u8; 4];
    dword_4d0.copy_from_slice(&state.frame[0x4d0..0x4d4]);
    state.frame = vec![0; state.frame.len()];
    state.frame[0x180..0x188].copy_from_slice(&TAIL_ADDRESS.to_le_bytes());
    state.frame[0x3d0..0x3d8].copy_from_slice(&SOURCE_ADDRESS.to_le_bytes());
    state.frame[0x4d0..0x4d4].copy_from_slice(&dword_4d0);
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

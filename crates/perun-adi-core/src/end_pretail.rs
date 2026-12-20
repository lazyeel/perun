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
/// 179 read-before-write bytes in 23 ranges; the qwords at
/// `0x180`/`0x3d0` are derived as `TAIL_ADDRESS`/`SOURCE_ADDRESS` and
/// the qword at `0x3a0` as the frame+0x170 address (`RBP-0x390`), the
/// remaining range bytes are preserved. The source buffer (all 544
/// bytes read) is preserved.
pub fn canonicalize_pretail_memory(state: &mut PretailState) {
    let rbp = state.registers[6];
    let original = state.frame.clone();
    state.frame = vec![0; state.frame.len()];
    for (lo, hi) in [
        (0x170usize, 0x173usize),
        (0x180, 0x188),
        (0x330, 0x33c),
        (0x3a0, 0x3ac),
        (0x3b0, 0x3b8),
        (0x3c0, 0x3c8),
        (0x3d0, 0x3dc),
        (0x3e0, 0x3e4),
        (0x3e8, 0x3f0),
        (0x400, 0x414),
        (0x418, 0x41c),
        (0x420, 0x424),
        (0x438, 0x440),
        (0x450, 0x458),
        (0x470, 0x474),
        (0x478, 0x47c),
        (0x480, 0x484),
        (0x488, 0x490),
        (0x494, 0x498),
        (0x4a0, 0x4a8),
        (0x4b0, 0x4bc),
        (0x4c0, 0x4cc),
        (0x4d0, 0x4d4),
    ] {
        state.frame[lo..hi].copy_from_slice(&original[lo..hi]);
    }
    state.frame[0x180..0x188].copy_from_slice(&TAIL_ADDRESS.to_le_bytes());
    state.frame[0x3a0..0x3a8].copy_from_slice(&rbp.wrapping_sub(0x390).to_le_bytes());
    state.frame[0x3d0..0x3d8].copy_from_slice(&SOURCE_ADDRESS.to_le_bytes());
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

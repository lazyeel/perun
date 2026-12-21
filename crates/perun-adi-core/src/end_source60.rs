// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Independent arithmetic for one 60-byte End source-generation stage.
//!
//! [`Source60State`] is an explicit semantic boundary, not a complete
//! `ProvisioningEnd`. The circuit uses no Apple image, capture read, libc call
//! or native subprocess.

pub use crate::end_source60_core::{transform_source60, InvalidSource60Frame, Source60State};

/// Number of output bytes produced by this stage.
pub const SOURCE60_LEN: usize = 0x3c;

/// Number of independent source bytes consumed by this stage.
pub const SOURCE60_INPUT_LEN: usize = 0x3c;

pub const LIB_BASE: u64 = 0x7ffff7679000;

/// Canonicalize the entry GP measured by zero mutations on the cold
/// same-process lineages: preserve the scalar registers and RBP, install
/// canonical R9/R14/R15 pointers, and zero RDI/RSP/R8/R13.
pub fn canonicalize_source60_registers(state: &mut Source60State) {
    let (rax, rbx, rcx, rdx, rsi, rbp, r10, r11, r12) = (
        state.registers[0],
        state.registers[1],
        state.registers[2],
        state.registers[3],
        state.registers[4],
        state.registers[6],
        state.registers[10],
        state.registers[11],
        state.registers[12],
    );
    state.registers = [0; 16];
    state.registers[0] = rax;
    state.registers[1] = rbx;
    state.registers[2] = rcx;
    state.registers[3] = rdx;
    state.registers[4] = rsi;
    state.registers[6] = rbp;
    state.registers[9] = LIB_BASE + 0x48c0;
    state.registers[10] = r10;
    state.registers[11] = r11;
    state.registers[12] = r12;
    state.registers[14] = LIB_BASE + 0x24a90;
    state.registers[15] = LIB_BASE + 0x44c20;
}

pub const DATA_ADDRESS: u64 = 0x7ffff77fb000;

/// Canonicalize the entry memory measured by aggregate zero mutations
/// and read-before-write: the heap is not read and is zeroed; the frame
/// (0x500 bytes) is reduced to its 48 read-before-write bytes — pointer
/// qwords at `0x290/0x2a8/0x2d8/0x498` derived from layout, the range at
/// `0x4b8..0x4c8` preserved; RW is reduced to the dword at `0x4084`,
/// the derived qword at `0x4108` (`DATA+0x4080`) and the dword at
/// `0x4158`. Source is preserved.
pub fn canonicalize_source60_memory(state: &mut Source60State) {
    let original_frame = state.frame.clone();
    let original_data = state.data;
    state.frame = vec![0; state.frame.len()];
    for (lo, hi) in [
        (0x290usize, 0x298usize),
        (0x2a8, 0x2b0),
        (0x2d8, 0x2e0),
        (0x498, 0x4a0),
        (0x4b8, 0x4c8),
    ] {
        state.frame[lo..hi].copy_from_slice(&original_frame[lo..hi]);
    }
    for (offset, value) in [
        (0x290usize, DATA_ADDRESS + 0x4158),
        (0x2a8, DATA_ADDRESS + 0x4108),
        (0x2d8, LIB_BASE + 0x14150),
        (0x498, LIB_BASE + 0xcde74),
    ] {
        state.frame[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    state.data = [0; 0x5000];
    state.data[0x4084..0x4088].copy_from_slice(&original_data[0x4084..0x4088]);
    state.data[0x4108..0x4110].copy_from_slice(&(DATA_ADDRESS + 0x4080).to_le_bytes());
    state.data[0x4158..0x415c].copy_from_slice(&original_data[0x4158..0x415c]);
    state.heap = [0; 0x4000];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(Source60State::new(
            [0; 16],
            vec![0; 15],
            [0; 0x4000],
            [0; 0x5000],
            [0; SOURCE60_INPUT_LEN],
            [0; SOURCE60_LEN]
        )
        .is_err());
    }
}

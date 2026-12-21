// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Independent arithmetic for the final 16-byte End tag serializer.
//!
//! [`TagFinalState`] is an explicit semantic boundary after the preceding tag
//! suffix stages. This is not the complete tag producer or `ProvisioningEnd`.
//! No Apple image, capture read, libc call or native subprocess is used.

pub use crate::end_tagfinal_core::{transform_tagfinal, InvalidTagFinalFrame, TagFinalState};

/// Number of bytes written by the final serializer.
pub const TAGFINAL_LEN: usize = 0x10;

/// Number of prior tag bytes held at the semantic boundary.
pub const TAGFINAL_INPUT_LEN: usize = 0x10;

/// Canonicalize the entry GP measured by zero mutations: preserve
/// RAX/RBX/RCX/RDX/RSI/RBP/R8/R10/R11/R14/R15 and zero the rest.
pub fn canonicalize_tagfinal_registers(state: &mut TagFinalState) {
    let (rax, rbx, rcx, rdx, rsi, rbp, r8, r10, r11, r14, r15) = (
        state.registers[0],
        state.registers[1],
        state.registers[2],
        state.registers[3],
        state.registers[4],
        state.registers[6],
        state.registers[8],
        state.registers[10],
        state.registers[11],
        state.registers[14],
        state.registers[15],
    );
    state.registers = [0; 16];
    state.registers[0] = rax;
    state.registers[1] = rbx;
    state.registers[2] = rcx;
    state.registers[3] = rdx;
    state.registers[4] = rsi;
    state.registers[6] = rbp;
    state.registers[8] = r8;
    state.registers[10] = r10;
    state.registers[11] = r11;
    state.registers[14] = r14;
    state.registers[15] = r15;
}

pub const HIGH_ADDRESS: u64 = 0x7ffff78c8000;
pub const TAG_ADDRESS: u64 = 0x7ffff78337d5;

/// Canonicalize the entry memory measured by aggregate zero mutations
/// and read-before-write: heap and the initial source/tail bytes do not
/// affect the output and are zeroed; the frame is reduced to its 36
/// read-before-write bytes (qwords at `0x188`/`0x6c0` derived as
/// `TAG_ADDRESS`/`HIGH+0x1500`); RW is reduced to the four qwords at
/// `0x2270/0x2900/0x2a88/0x2ba0`.
pub fn canonicalize_tagfinal_memory(state: &mut TagFinalState) {
    let original_frame = state.frame.clone();
    let original_data = state.data;
    state.frame = vec![0; state.frame.len()];
    for (lo, hi) in [
        (0x188usize, 0x190usize),
        (0x238, 0x240),
        (0x470, 0x474),
        (0x6c0, 0x6d0),
    ] {
        state.frame[lo..hi].copy_from_slice(&original_frame[lo..hi]);
    }
    state.frame[0x188..0x190].copy_from_slice(&TAG_ADDRESS.to_le_bytes());
    state.frame[0x6c0..0x6c8].copy_from_slice(&(HIGH_ADDRESS + 0x1500).to_le_bytes());
    state.data = [0; 0x5000];
    for offset in [0x2270usize, 0x2900, 0x2a88, 0x2ba0] {
        state.data[offset..offset + 8].copy_from_slice(&original_data[offset..offset + 8]);
    }
    state.heap = [0; 0x4000];
    state.source = [0; TAGFINAL_LEN];
    state.tail = [0; TAGFINAL_LEN];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(TagFinalState::new(
            [0; 16],
            vec![0; 15],
            [0; 0x4000],
            [0; 0x5000],
            [0; TAGFINAL_INPUT_LEN],
            [0; TAGFINAL_LEN]
        )
        .is_err());
    }
}

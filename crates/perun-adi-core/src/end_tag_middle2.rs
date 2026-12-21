// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Large straight-line middle-tag stage before prior-tag consumption.
//!
//! [`TagMiddle2State`] is an explicit semantic boundary. This is not the
//! complete tag producer or `ProvisioningEnd`; no Apple image, capture read or
//! native subprocess is used.

pub use crate::end_tag_middle2_core::{
    transform_tag_middle2, InvalidTagMiddle2StateFrame, TagMiddle2State,
};

/// Canonicalize the entry GP measured by zero mutations: preserve
/// RAX/RBX/RBP/R8/R9/R13/R14 and zero the rest. (Only RBP affects the tag
/// output; the others are preserved so the final frame is unchanged.)
pub fn canonicalize_tag_middle2_registers(state: &mut TagMiddle2State) {
    let (rax, rbx, rbp, r8, r9, r13, r14) = (
        state.registers[0],
        state.registers[1],
        state.registers[6],
        state.registers[8],
        state.registers[9],
        state.registers[13],
        state.registers[14],
    );
    state.registers = [0; 16];
    state.registers[0] = rax;
    state.registers[1] = rbx;
    state.registers[6] = rbp;
    state.registers[8] = r8;
    state.registers[9] = r9;
    state.registers[13] = r13;
    state.registers[14] = r14;
}

/// Canonicalize the entry memory measured by aggregate zero mutations:
/// frame, heap, RW and XMM do not affect the tag output and are zeroed;
/// the 16-byte tag is preserved.
pub fn canonicalize_tag_middle2_memory(state: &mut TagMiddle2State) {
    state.frame = vec![0; state.frame.len()];
    state.heap = [0; 0x4000];
    state.data = [0; 0x5000];
    state.xmm = [[0; 16]; 16];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(TagMiddle2State::new(
            [0; 16],
            [[0; 16]; 16],
            vec![0; 15],
            [0; 0x4000],
            [0; 0x5000],
            [0; 16],
        )
        .is_err());
    }
}

// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Initial limb/XOR mixing stage after End's repeated tag circuit.
//!
//! [`TagMiddle0State`] is an explicit semantic boundary. The function advances
//! it to the following masked/shift phase; it is not the complete tag producer
//! or `ProvisioningEnd`. No Apple image, capture read or native subprocess is
//! used.

pub use crate::end_tag_middle0_core::{
    transform_tag_middle0, InvalidTagMiddle0StateFrame, TagMiddle0State,
};

/// Canonicalize the entry GP measured by zero mutations: preserve
/// RDX/RBP and zero the rest. (Only RBP affects the tag output; RDX is
/// additionally preserved so the final frame is unchanged.)
pub fn canonicalize_tag_middle0_registers(state: &mut TagMiddle0State) {
    let (rdx, rbp) = (state.registers[3], state.registers[6]);
    state.registers = [0; 16];
    state.registers[3] = rdx;
    state.registers[6] = rbp;
}

/// Canonicalize the entry memory measured by aggregate zero mutations:
/// frame, heap, RW and XMM do not affect the tag output and are zeroed;
/// the 16-byte tag is preserved.
pub fn canonicalize_tag_middle0_memory(state: &mut TagMiddle0State) {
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
        assert!(TagMiddle0State::new(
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

// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Large straight-line middle-tag stage consuming prior-tag and buffer state.
//!
//! [`TagMiddle3State`] is an explicit semantic boundary. This is not the
//! complete tag producer or `ProvisioningEnd`; no Apple image, capture read or
//! native subprocess is used.

pub use crate::end_tag_middle3_core::{
    transform_tag_middle3, InvalidTagMiddle3StateFrame, TagMiddle3State,
};

pub const TAIL_ADDRESS: u64 = 0x7ffff78335b5;

/// Canonicalize the entry GP measured by zero mutations: preserve RBP,
/// derive RDI=`TAIL_ADDRESS+0x220`, and zero the rest.
pub fn canonicalize_tag_middle3_registers(state: &mut TagMiddle3State) {
    let rbp = state.registers[6];
    state.registers = [0; 16];
    state.registers[5] = TAIL_ADDRESS + 0x220;
    state.registers[6] = rbp;
}

/// Canonicalize the entry memory measured by aggregate zero mutations:
/// heap and XMM do not affect the tag output and are zeroed; frame, RW
/// and tag are preserved.
pub fn canonicalize_tag_middle3_memory(state: &mut TagMiddle3State) {
    state.heap = [0; 0x4000];
    state.xmm = [[0; 16]; 16];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(TagMiddle3State::new(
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

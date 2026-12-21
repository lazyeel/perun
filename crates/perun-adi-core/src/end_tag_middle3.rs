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
pub const LIB_BASE: u64 = 0x7ffff7679000;
pub const HIGH_ADDRESS: u64 = 0x7ffff78c8000;

/// Canonicalize the entry GP measured by zero mutations: preserve RBP,
/// derive RDI=`TAIL_ADDRESS+0x220`, and zero the rest.
pub fn canonicalize_tag_middle3_registers(state: &mut TagMiddle3State) {
    let rbp = state.registers[6];
    state.registers = [0; 16];
    state.registers[5] = TAIL_ADDRESS + 0x220;
    state.registers[6] = rbp;
}

/// Canonicalize the entry memory measured by aggregate zero mutations
/// and read-before-write: heap and XMM do not affect the tag output and
/// are zeroed; the frame is reduced to its 792 read-before-write bytes
/// in 77 ranges (five layout pointer qwords derived); RW is reduced to
/// the two qwords at `0x2880`/`0x2f30`; the tag is preserved.
pub fn canonicalize_tag_middle3_memory(state: &mut TagMiddle3State) {
    let original_frame = state.frame.clone();
    let original_data = state.data;
    state.frame = vec![0; state.frame.len()];
    for (lo, hi) in [
        (0xc8usize, 0xd0usize),
        (0x130, 0x160),
        (0x180, 0x188),
        (0x190, 0x1b0),
        (0x208, 0x20c),
        (0x214, 0x21c),
        (0x230, 0x234),
        (0x238, 0x240),
        (0x248, 0x24c),
        (0x250, 0x254),
        (0x258, 0x260),
        (0x280, 0x288),
        (0x28c, 0x294),
        (0x2a0, 0x2b4),
        (0x2b8, 0x2bc),
        (0x2c0, 0x2c8),
        (0x2cc, 0x2d4),
        (0x2d8, 0x2e4),
        (0x2ec, 0x2f8),
        (0x300, 0x304),
        (0x308, 0x334),
        (0x338, 0x33c),
        (0x340, 0x344),
        (0x348, 0x34c),
        (0x350, 0x35c),
        (0x360, 0x364),
        (0x368, 0x36c),
        (0x370, 0x374),
        (0x378, 0x37c),
        (0x380, 0x384),
        (0x388, 0x394),
        (0x3a0, 0x3a8),
        (0x3bc, 0x3cc),
        (0x3d0, 0x3d8),
        (0x3e8, 0x3ec),
        (0x3f0, 0x3f4),
        (0x3f8, 0x3fc),
        (0x400, 0x404),
        (0x410, 0x418),
        (0x420, 0x428),
        (0x430, 0x44c),
        (0x450, 0x454),
        (0x458, 0x45c),
        (0x460, 0x464),
        (0x468, 0x46c),
        (0x470, 0x474),
        (0x488, 0x4b4),
        (0x4b8, 0x4bc),
        (0x4c4, 0x4dc),
        (0x4e0, 0x4e4),
        (0x4e8, 0x4f4),
        (0x500, 0x504),
        (0x508, 0x50c),
        (0x510, 0x51c),
        (0x520, 0x524),
        (0x528, 0x538),
        (0x540, 0x544),
        (0x550, 0x554),
        (0x568, 0x574),
        (0x580, 0x58c),
        (0x590, 0x59c),
        (0x5a0, 0x5b0),
        (0x5b4, 0x5c4),
        (0x5d0, 0x5d4),
        (0x5dc, 0x5e4),
        (0x5e8, 0x604),
        (0x610, 0x614),
        (0x618, 0x61c),
        (0x620, 0x624),
        (0x638, 0x63c),
        (0x640, 0x648),
        (0x658, 0x65c),
        (0x660, 0x670),
        (0x678, 0x67c),
        (0x680, 0x6ac),
        (0x6b0, 0x6b4),
        (0x6c0, 0x6d4),
    ] {
        state.frame[lo..hi].copy_from_slice(&original_frame[lo..hi]);
    }
    for (offset, value) in [
        (0x130usize, LIB_BASE + 0x44a20),
        (0x190, LIB_BASE + 0x34ac0),
        (0x198, LIB_BASE + 0x33fc0),
        (0x1a0, LIB_BASE + 0x1dd30),
        (0x280, HIGH_ADDRESS + 0x1500),
    ] {
        state.frame[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    state.data = [0; 0x5000];
    for offset in [0x2880usize, 0x2f30] {
        state.data[offset..offset + 8].copy_from_slice(&original_data[offset..offset + 8]);
    }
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

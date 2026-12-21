// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Independent producer of the final four-byte native state word.
//!
//! The 28-instruction circuit runs exactly twenty times and produces a 20-byte
//! intermediate buffer whose last four bytes are copied by the measured
//! finalizer. [`Final4State`] is an explicit semantic boundary, not a complete
//! `ProvisioningEnd`. No Apple image, capture read or native subprocess is used.

pub use crate::end_final4_core::{transform_final4, Final4State, InvalidFinal4Frame};

/// Length of the intermediate output buffer.
pub const FINAL4_OUTPUT_LEN: usize = 20;

pub const LIB_BASE: u64 = 0x7ffff7679000;

/// Canonicalize the entry GP measured by zero mutations: preserve
/// RBX/RBP/R9, derive R11=`RBP-0x43b0` and R13=`RBP-0x43d0`, install
/// R12=`LIB+0x48c0`, and zero the rest.
pub fn canonicalize_final4_registers(state: &mut Final4State) {
    let (rbx, rbp, r9) = (state.registers[1], state.registers[6], state.registers[9]);
    state.registers = [0; 16];
    state.registers[1] = rbx;
    state.registers[6] = rbp;
    state.registers[9] = r9;
    state.registers[11] = rbp.wrapping_sub(0x43b0);
    state.registers[12] = LIB_BASE + 0x48c0;
    state.registers[13] = rbp.wrapping_sub(0x43d0);
}

/// Canonicalize the entry memory measured by aggregate mutations and
/// read-before-write over the exact segment: XMM and the initial tail
/// do not affect the output and are zeroed; the frame is reduced to its
/// 24 read-before-write bytes — three LIB pointer qwords at
/// `0x698`/`0x6b0`/`0x6c0`, all derived; the source (all 20 bytes read)
/// is preserved.
pub fn canonicalize_final4_memory(state: &mut Final4State) {
    state.frame = vec![0; state.frame.len()];
    for (offset, value) in [
        (0x698usize, LIB_BASE + 0x1660),
        (0x6b0, LIB_BASE + 0x34c0),
        (0x6c0, LIB_BASE + 0x48e80),
    ] {
        state.frame[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    state.xmm = [[0; 16]; 16];
    state.tail = [0; FINAL4_OUTPUT_LEN];
}

/// Return the four bytes consumed by the finalizer.
pub fn final4(output: &[u8; FINAL4_OUTPUT_LEN]) -> [u8; 4] {
    output[16..20].try_into().expect("the final four bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(Final4State::new([0; 16], [[0; 16]; 16], vec![0; 15], [0; 20], [0; 20],).is_err());
    }

    #[test]
    fn finalizer_uses_the_last_four_bytes() {
        let output = core::array::from_fn(|index| index as u8);
        assert_eq!(final4(&output), [16, 17, 18, 19]);
    }
}

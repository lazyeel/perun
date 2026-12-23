// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! D4 31-byte input generator over an explicit session-entry state.
//!
//! The lifted segment (records 734616..957355 of the unified cold
//! traces) runs eight identical 27,805-instruction word-generation
//! periods — per-byte writer at RVA `0xa5cf6` mixing each `r14d` word
//! into the stack buffer — then the copy setup and copy loop into the
//! allocator input buffer. Entry state (entry GP plus the
//! frame/heap/input read-before-write bytes at session entry) is an
//! explicit semantic boundary produced by earlier cold stages; its
//! genesis from SPIM/entropy remains separate work. No Apple image,
//! capture read or native subprocess is used.

pub use crate::d4_input_gen_core::{
    transform_d4_input_gen, D4InputGenState, InvalidD4InputGenFrame,
};

/// Length of the generator frame window (main frame plus callee slack).
pub const FRAME_LEN: usize = 0x44b0 + 0x800 + 0x50;
/// Length of the generator heap table buffer.
pub const HEAP_LEN: usize = 0x2000;
/// Length of the allocator input window (4 pre-bytes + 32 copied bytes).
pub const INPUT_LEN: usize = 36;
/// Offset of the 31-byte D4 input inside the input window.
pub const INPUT_OFFSET: usize = 4;

/// Generate the 31-byte D4 allocator input from a session-entry state.
pub fn generate_d4_input(state: &mut D4InputGenState) -> [u8; 31] {
    transform_d4_input_gen(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(D4InputGenState::new([0; 16], vec![0; 15], [0; HEAP_LEN], [0; INPUT_LEN]).is_err());
    }
}

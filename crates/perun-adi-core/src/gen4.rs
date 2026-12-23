// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Fourth generator region: eight generation periods interleaved with
//! the F8 insertion and the pre-planter dispatcher entry (records
//! 1954330..2177854 of the unified cold traces).
//!
//! One Bionic `malloc` call in the F8 insertion returns the 20-byte
//! buffer at `0x7ffff78a43c0` (explicit allocator sequence, length 1).
//! In-image callee calls at `0xa5e1c`/`0xa692e` are modeled as
//! push/pop. No conditional branches execute. Entry state genesis
//! remains an explicit boundary. No Apple image, capture read or
//! native subprocess is used.

pub use crate::gen4_core::{Gen4State, InvalidGen4Frame, MALLOC_CALLS, transform_gen4};

/// Length of the frame window (main frame plus callee slack).
pub const FRAME_LEN: usize = 0x44b0 + 0x800 + 0x50;
/// Length of the allocator arena window.
pub const ARENA_LEN: usize = 0x4000;
/// Length of the generator table window.
pub const TABLE_LEN: usize = 0x3000;
/// Length of the small heap window.
pub const HEAP64_LEN: usize = 0x200;
/// Length of the depot/source window.
pub const DEPOT_SRC_LEN: usize = 0x84;
/// Length of the input buffer window.
pub const INPUT_BUF_LEN: usize = 0x40;
/// Length of the cold buffer window.
pub const COLD_LEN: usize = 0xb0;
/// Length of the F8 insertion buffer window.
pub const F8_BUF_LEN: usize = 0x20;

#[allow(clippy::too_many_arguments)]
impl Gen4State {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        arena: [u8; ARENA_LEN],
        table: [u8; TABLE_LEN],
        heap64: [u8; HEAP64_LEN],
        depot_src: [u8; DEPOT_SRC_LEN],
        input_buf: [u8; INPUT_BUF_LEN],
        cold: [u8; COLD_LEN],
        f8_buf: [u8; F8_BUF_LEN],
        alloc_ptrs: [u64; MALLOC_CALLS],
    ) -> Result<Self, InvalidGen4Frame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidGen4Frame);
        }
        Ok(Self {
            registers,
            frame,
            arena,
            table,
            heap64,
            depot_src,
            input_buf,
            cold,
            f8_buf,
            alloc_ptrs,
            xmm: [[0; 16]; 16],
        })
    }
}

/// Execute the fourth generator region through the pre-planter dispatcher entry.
pub fn run_gen4(state: &mut Gen4State) {
    transform_gen4(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(
            Gen4State::new(
                [0; 16],
                vec![0; 15],
                [0; ARENA_LEN],
                [0; TABLE_LEN],
                [0; HEAP64_LEN],
                [0; DEPOT_SRC_LEN],
                [0; INPUT_BUF_LEN],
                [0; COLD_LEN],
                [0; F8_BUF_LEN],
                [0; MALLOC_CALLS],
            )
            .is_err()
        );
    }
}

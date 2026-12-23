// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! 0xd pre-planter dispatcher: from the 0xd entry (after the fourth
//! generator region) to the pre-planter checkpoint (records
//! 2177854..2320554 of the unified cold traces).
//!
//! Contains eight Bionic `malloc` calls (explicit allocator sequence,
//! length 8) and eight `free` calls (no-ops: dead caller-saved
//! clobbers), no conditional branches. Entry state genesis remains an
//! explicit boundary. No Apple image, capture read or native
//! subprocess is used.

pub use crate::seg9_core::{InvalidSeg9Frame, MALLOC_CALLS, Seg9State, transform_seg9};

/// Length of the frame window (main frame plus callee slack).
pub const FRAME_LEN: usize = 0x44b0 + 0x800 + 0x50;
/// Length of the allocator arena window.
pub const ARENA_LEN: usize = 0x4000;
/// Length of the generator table window.
pub const TABLE_LEN: usize = 0x3000;
/// Length of the small heap window.
pub const HEAP64_LEN: usize = 0x200;
/// Length of the depot/source window.
pub const DEPOT_SRC_LEN: usize = 0x68;
/// Length of the input buffer window.
pub const INPUT_BUF_LEN: usize = 0x40;
/// Length of the F8 insertion buffer window.
pub const F8_BUF_LEN: usize = 0x20;

#[allow(clippy::too_many_arguments)]
impl Seg9State {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        arena: [u8; ARENA_LEN],
        table: [u8; TABLE_LEN],
        heap64: [u8; HEAP64_LEN],
        depot_src: [u8; DEPOT_SRC_LEN],
        input_buf: [u8; INPUT_BUF_LEN],
        f8_buf: [u8; F8_BUF_LEN],
        alloc_ptrs: [u64; MALLOC_CALLS],
    ) -> Result<Self, InvalidSeg9Frame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidSeg9Frame);
        }
        Ok(Self {
            registers,
            frame,
            arena,
            table,
            heap64,
            depot_src,
            input_buf,
            f8_buf,
            alloc_ptrs,
            xmm: [[0; 16]; 16],
        })
    }
}

/// Execute the 0xd dispatcher through the pre-planter checkpoint.
pub fn run_seg9(state: &mut Seg9State) {
    transform_seg9(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(
            Seg9State::new(
                [0; 16],
                vec![0; 15],
                [0; ARENA_LEN],
                [0; TABLE_LEN],
                [0; HEAP64_LEN],
                [0; DEPOT_SRC_LEN],
                [0; INPUT_BUF_LEN],
                [0; F8_BUF_LEN],
                [0; MALLOC_CALLS],
            )
            .is_err()
        );
    }
}

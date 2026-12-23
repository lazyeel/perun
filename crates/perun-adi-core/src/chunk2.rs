// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Chunk 1 after source32b: second post-source32b pass ending with a
//! Bionic `malloc` call (records 1863441..1878237 of the unified cold
//! traces).
//!
//! The malloc is modeled by returning the arena pointer (and the
//! observed rdx/rdi clobbers) from the explicit allocator sequence in
//! [`Chunk2State`]. Entry state genesis
//! remains an explicit boundary. No Apple image, capture read or
//! native subprocess is used.

pub use crate::chunk2_core::{transform_chunk2, Chunk2State, InvalidChunk2Frame, MALLOC_CALLS};

/// Length of the frame window (sub-frame plus callee slack).
pub const FRAME_LEN: usize = 0x44b0 + 0x800 + 0x50;
/// Length of the allocator arena window.
pub const ARENA_LEN: usize = 0x4000;
/// Length of the generator table window.
pub const TABLE_LEN: usize = 0x3000;
/// Length of the small heap window.
pub const HEAP64_LEN: usize = 0x200;
/// Length of the depot/source window.
pub const DEPOT_SRC_LEN: usize = 0x68;
/// Length of the previous-session input buffer window.
pub const INPUT_BUF_LEN: usize = 0x40;

#[allow(clippy::too_many_arguments)]
impl Chunk2State {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        arena: [u8; ARENA_LEN],
        table: [u8; TABLE_LEN],
        heap64: [u8; HEAP64_LEN],
        depot_src: [u8; DEPOT_SRC_LEN],
        input_buf: [u8; INPUT_BUF_LEN],
        alloc_ptrs: [u64; MALLOC_CALLS],
        alloc_rdx: [u64; MALLOC_CALLS],
        alloc_rdi: [u64; MALLOC_CALLS],
    ) -> Result<Self, InvalidChunk2Frame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidChunk2Frame);
        }
        Ok(Self {
            registers,
            frame,
            arena,
            table,
            heap64,
            depot_src,
            input_buf,
            alloc_ptrs,
            alloc_rdx,
            alloc_rdi,
            xmm: [[0; 16]; 16],
        })
    }
}

/// Execute chunk 1 through the following chunk entry.
pub fn run_chunk2(state: &mut Chunk2State) {
    transform_chunk2(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(Chunk2State::new(
            [0; 16],
            vec![0; 15],
            [0; ARENA_LEN],
            [0; TABLE_LEN],
            [0; HEAP64_LEN],
            [0; DEPOT_SRC_LEN],
            [0; INPUT_BUF_LEN],
            [0; MALLOC_CALLS],
            [0; MALLOC_CALLS],
            [0; MALLOC_CALLS],
        )
        .is_err());
    }
}

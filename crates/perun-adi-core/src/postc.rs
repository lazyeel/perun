// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Post-source32c transition: second source32c pass end to the D4 entry
//! (records 1948667..1950122 of the unified cold traces).
//!
//! The eight Bionic `free` calls are no-ops on the modeled core state
//! (their caller-saved clobbers are dead: no post-call register is read
//! before being rewritten). The frame window is anchored at entry RBP
//! with the string-read buffer above it (`RBP-0x800`, length `0x4d00`).
//! Entry state genesis remains an explicit boundary. No Apple image,
//! capture read or native subprocess is used.

pub use crate::postc_core::{InvalidPostcFrame, MALLOC_CALLS, PostcState, transform_postc};

/// Length of the frame window (anchored at entry RBP-0x800).
pub const FRAME_LEN: usize = 0x800 + 0x4500;
/// Length of the allocator arena window.
pub const ARENA_LEN: usize = 0x4000;
/// Length of the generator table window.
pub const TABLE_LEN: usize = 0x3000;
/// Length of the small heap window.
pub const HEAP64_LEN: usize = 0x200;
/// Length of the depot/source window.
pub const DEPOT_SRC_LEN: usize = 0x68;
/// Length of the input buffer window.
pub const INPUT_BUF_LEN: usize = 0x60;
/// Length of the cold buffer window.
pub const COLD_LEN: usize = 0xb0;

#[allow(clippy::too_many_arguments)]
impl PostcState {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        arena: [u8; ARENA_LEN],
        table: [u8; TABLE_LEN],
        heap64: [u8; HEAP64_LEN],
        depot_src: [u8; DEPOT_SRC_LEN],
        input_buf: [u8; INPUT_BUF_LEN],
        cold: [u8; COLD_LEN],
    ) -> Result<Self, InvalidPostcFrame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidPostcFrame);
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
            alloc_ptrs: [0; MALLOC_CALLS],
            alloc_rdx: [0; MALLOC_CALLS],
            alloc_rdi: [0; MALLOC_CALLS],
            xmm: [[0; 16]; 16],
        })
    }
}

/// Execute the transition segment through the D4 entry.
pub fn run_postc(state: &mut PostcState) {
    transform_postc(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(
            PostcState::new(
                [0; 16],
                vec![0; 15],
                [0; ARENA_LEN],
                [0; TABLE_LEN],
                [0; HEAP64_LEN],
                [0; DEPOT_SRC_LEN],
                [0; INPUT_BUF_LEN],
                [0; COLD_LEN],
            )
            .is_err()
        );
    }
}

// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Segment D: the 0xb/0xc region between segment C and the third
//! generator session (records 1428633..1559665 of the unified cold
//! traces).
//!
//! The eight Bionic `malloc` calls are modeled by returning pointers
//! from the explicit allocator sequence in [`SegDState`]; the eight
//! `free` calls are no-ops (verified: no post-free register read
//! reaches a clobber). Conditional branches follow the measured path
//! (identical on both lineages). Entry state genesis remains an
//! explicit boundary. No Apple image, capture read or native
//! subprocess is used.

pub use crate::seg_d_core::{transform_seg_d, InvalidSegDFrame, SegDState, MALLOC_CALLS};

/// Length of the segment frame window (main frame plus callee slack).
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
impl SegDState {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        arena: [u8; ARENA_LEN],
        table: [u8; TABLE_LEN],
        heap64: [u8; HEAP64_LEN],
        depot_src: [u8; DEPOT_SRC_LEN],
        input_buf: [u8; INPUT_BUF_LEN],
        alloc_ptrs: [u64; MALLOC_CALLS],
    ) -> Result<Self, InvalidSegDFrame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidSegDFrame);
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
            xmm: [[0; 16]; 16],
        })
    }
}

/// Execute segment D through the third generator session entry.
pub fn run_seg_d(state: &mut SegDState) {
    transform_seg_d(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(SegDState::new(
            [0; 16],
            vec![0; 15],
            [0; ARENA_LEN],
            [0; TABLE_LEN],
            [0; HEAP64_LEN],
            [0; DEPOT_SRC_LEN],
            [0; INPUT_BUF_LEN],
            [0; MALLOC_CALLS],
        )
        .is_err());
    }
}

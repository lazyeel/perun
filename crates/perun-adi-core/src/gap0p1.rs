// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Gap0 phase 1: the libCoreADI block after the libstoreservicescore
//! wrapper (records 83209..230969 of the unified cold traces).
//!
//! Contains eight Bionic `malloc` calls (explicit allocator sequence,
//! length 8) and two `free` calls (no-ops: dead caller-saved clobbers),
//! plus four one-time conditional branches emitted on the measured
//! path. The frame window extends above RBP (`RBP-0x4cb0`, length
//! `0x44b0+0x800+0x5000`) because the segment reads harness buffers
//! there. Entry state genesis remains an explicit boundary. No Apple
//! image, capture read or native subprocess is used.

pub use crate::gap0p1_core::{Gap0p1State, InvalidGap0p1Frame, MALLOC_CALLS, transform_gap0p1};

/// Length of the frame window (anchored at entry RBP-0x4cb0).
pub const FRAME_LEN: usize = 0x44b0 + 0x800 + 0x5000;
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
impl Gap0p1State {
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
    ) -> Result<Self, InvalidGap0p1Frame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidGap0p1Frame);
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
            free_clobbers: Vec::new(),
            xmm: [[0; 16]; 16],
        })
    }
}

/// Execute gap0 phase 1 through its end.
pub fn run_gap0p1(state: &mut Gap0p1State) {
    transform_gap0p1(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(
            Gap0p1State::new(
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

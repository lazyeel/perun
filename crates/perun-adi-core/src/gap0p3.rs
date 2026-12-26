// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Gap0 phase 3: libCoreADI block between the phase-2 wrapper and the
//! first generator session (records 239186..405193 of the unified cold
//! traces).
//!
//! No conditional branches execute; nine Bionic `malloc` calls
//! (explicit allocator sequence, length 9) and eight `free` calls
//! (observed caller-saved clobbers reproduced from the trace). The
//! SPIM arena (`0x7ffff7814600`, 0xf0 bytes) and harness state
//! (`0x55555555d800`, 0x160 bytes) are modeled windows; depot/source
//! window is widened to 0xb0. Entry state genesis remains an explicit
//! boundary. No Apple image, capture read or native subprocess is
//! used.

pub use crate::gap0p3_core::{Gap0p3State, InvalidGap0p3Frame, MALLOC_CALLS, transform_gap0p3};

/// Length of the frame window (anchored at entry RBP-0x4cb0).
pub const FRAME_LEN: usize = 0x44b0 + 0x800 + 0x5000;
/// Length of the allocator arena window.
pub const ARENA_LEN: usize = 0x4000;
/// Length of the generator table window.
pub const TABLE_LEN: usize = 0x3000;
/// Length of the small heap window.
pub const HEAP64_LEN: usize = 0x200;
/// Length of the depot/source window.
pub const DEPOT_SRC_LEN: usize = 0xb0;
/// Length of the input buffer window.
pub const INPUT_BUF_LEN: usize = 0x40;
/// Length of the F8 insertion buffer window.
pub const F8_BUF_LEN: usize = 0x20;
/// Length of the SPIM arena window.
pub const SPIM_ARENA_LEN: usize = 0xf0;
/// Length of the harness state window.
pub const HARNESS_LEN: usize = 0x160;

#[allow(clippy::too_many_arguments)]
impl Gap0p3State {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        arena: [u8; ARENA_LEN],
        table: [u8; TABLE_LEN],
        heap64: [u8; HEAP64_LEN],
        depot_src: [u8; DEPOT_SRC_LEN],
        input_buf: [u8; INPUT_BUF_LEN],
        f8_buf: [u8; F8_BUF_LEN],
        spim_arena: [u8; SPIM_ARENA_LEN],
        harness: [u8; HARNESS_LEN],
        alloc_ptrs: [u64; MALLOC_CALLS],
        free_clobbers: Vec<[u64; 16]>,
    ) -> Result<Self, InvalidGap0p3Frame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidGap0p3Frame);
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
            spim_arena,
            harness,
            alloc_ptrs,
            free_clobbers,
            xmm: [[0; 16]; 16],
        })
    }
}

/// Execute gap0 phase 3 through the first generator-session entry.
pub fn run_gap0p3(state: &mut Gap0p3State) {
    transform_gap0p3(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(
            Gap0p3State::new(
                [0; 16],
                vec![0; 15],
                [0; ARENA_LEN],
                [0; TABLE_LEN],
                [0; HEAP64_LEN],
                [0; DEPOT_SRC_LEN],
                [0; INPUT_BUF_LEN],
                [0; F8_BUF_LEN],
                [0; SPIM_ARENA_LEN],
                [0; HARNESS_LEN],
                [0; MALLOC_CALLS],
                Vec::new(),
            )
            .is_err()
        );
    }
}

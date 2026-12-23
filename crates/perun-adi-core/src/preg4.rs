// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Source60 -> generator-4 transition with the frozen-time
//! `clock_gettime` boundary (records 1953047..1954330 of the unified
//! cold traces).
//!
//! The Bionic `clock_gettime` call is modeled by writing the explicit
//! `clock_sec` (tv_sec) and 0 (tv_nsec) into the caller's timespec and
//! returning 0 in RAX; only RAX is read after the call before being
//! rewritten. No conditional branches execute. Entry state genesis
//! remains an explicit boundary. No Apple image, capture read or
//! native subprocess is used.

pub use crate::preg4_core::{InvalidPreg4Frame, MALLOC_CALLS, Preg4State, transform_preg4};

/// Length of the frame window (anchored at entry RBP-0x4500).
pub const FRAME_LEN: usize = 0x4500 + 0x50;
/// Length of the allocator arena window.
pub const ARENA_LEN: usize = 0x4000;
/// Length of the generator table window.
pub const TABLE_LEN: usize = 0x3000;
/// Length of the small heap window.
pub const HEAP64_LEN: usize = 0x200;
/// Length of the depot/source window.
pub const DEPOT_SRC_LEN: usize = 0x84;
/// Length of the input buffer window.
pub const INPUT_BUF_LEN: usize = 0x60;
/// Length of the cold buffer window.
pub const COLD_LEN: usize = 0xb0;

#[allow(clippy::too_many_arguments)]
impl Preg4State {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        arena: [u8; ARENA_LEN],
        table: [u8; TABLE_LEN],
        heap64: [u8; HEAP64_LEN],
        depot_src: [u8; DEPOT_SRC_LEN],
        input_buf: [u8; INPUT_BUF_LEN],
        cold: [u8; COLD_LEN],
        clock_sec: u64,
    ) -> Result<Self, InvalidPreg4Frame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidPreg4Frame);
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
            clock_sec,
        })
    }
}

/// Execute the transition segment through the generator-4 period entry.
pub fn run_preg4(state: &mut Preg4State) {
    transform_preg4(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(
            Preg4State::new(
                [0; 16],
                vec![0; 15],
                [0; ARENA_LEN],
                [0; TABLE_LEN],
                [0; HEAP64_LEN],
                [0; DEPOT_SRC_LEN],
                [0; INPUT_BUF_LEN],
                [0; COLD_LEN],
                0,
            )
            .is_err()
        );
    }
}

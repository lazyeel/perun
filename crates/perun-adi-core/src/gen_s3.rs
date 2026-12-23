// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Third generator session: ten generation periods plus the
//! transition tail to the source32a checkpoint entry (records
//! 1559528..1839946 of the unified cold traces).
//!
//! The single Bionic `malloc` call in the tail is modeled by
//! returning the cold buffer pointer from the explicit allocator
//! sequence in [`GenS3State`]; the in-image call at the tail to the
//! source32a region is modeled as push/pop of the return address.
//! Entry state genesis remains an explicit boundary. No Apple image,
//! capture read or native subprocess is used.

pub use crate::gen_s3_core::{transform_gen_s3, GenS3State, InvalidGenS3Frame, MALLOC_CALLS};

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
/// Length of the previous-session input buffer window.
pub const INPUT_BUF_LEN: usize = 0x40;
/// Length of the cold buffer window.
pub const COLD_LEN: usize = 0xb0;

#[allow(clippy::too_many_arguments)]
impl GenS3State {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        arena: [u8; ARENA_LEN],
        table: [u8; TABLE_LEN],
        heap64: [u8; HEAP64_LEN],
        depot_src: [u8; DEPOT_SRC_LEN],
        input_buf: [u8; INPUT_BUF_LEN],
        cold: [u8; COLD_LEN],
        alloc_ptrs: [u64; MALLOC_CALLS],
    ) -> Result<Self, InvalidGenS3Frame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidGenS3Frame);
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
            alloc_ptrs,
            xmm: [[0; 16]; 16],
        })
    }
}

/// Execute the third generator session through source32a entry.
pub fn run_gen_s3(state: &mut GenS3State) {
    transform_gen_s3(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(GenS3State::new(
            [0; 16],
            vec![0; 15],
            [0; ARENA_LEN],
            [0; TABLE_LEN],
            [0; HEAP64_LEN],
            [0; DEPOT_SRC_LEN],
            [0; INPUT_BUF_LEN],
            [0; COLD_LEN],
            [0; MALLOC_CALLS],
        )
        .is_err());
    }
}

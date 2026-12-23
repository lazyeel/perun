// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Post-copy segment A: second generator session copy end to the
//! following segment entry (records 957355..1133417 of the unified
//! cold traces).
//!
//! All calls are in-image with callee bodies present in the measured
//! stream and are modeled as push/pop of the return address;
//! conditional branches follow the measured path (identical on both
//! lineages). Entry state genesis remains an explicit boundary. No
//! Apple image, capture read or native subprocess is used.

pub use crate::seg_a_core::{transform_seg_a, InvalidSegAFrame, SegAState};

/// Length of the segment frame window (main frame plus callee slack).
pub const FRAME_LEN: usize = 0x44b0 + 0x800 + 0x50;
/// Length of the generator table window.
pub const TABLE_LEN: usize = 0x3000;
/// Length of the small heap window.
pub const HEAP64_LEN: usize = 0x200;
/// Length of the previous-session input buffer window.
pub const INPUT_BUF_LEN: usize = 0x40;

impl SegAState {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        table: [u8; TABLE_LEN],
        heap64: [u8; HEAP64_LEN],
        input_buf: [u8; INPUT_BUF_LEN],
    ) -> Result<Self, InvalidSegAFrame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidSegAFrame);
        }
        Ok(Self {
            registers,
            frame,
            table,
            heap64,
            input_buf,
            xmm: [[0; 16]; 16],
        })
    }
}

/// Execute segment A through the following segment entry.
pub fn run_seg_a(state: &mut SegAState) {
    transform_seg_a(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(SegAState::new(
            [0; 16],
            vec![0; 15],
            [0; TABLE_LEN],
            [0; HEAP64_LEN],
            [0; INPUT_BUF_LEN]
        )
        .is_err());
    }
}

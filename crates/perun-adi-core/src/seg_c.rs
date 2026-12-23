// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Segment C: the 0x16c03f region between segments B and D
//! (records 1199998..1428633 of the unified cold traces).
//!
//! No conditional branches or calls execute in this segment; the
//! frame window is anchored at entry RSP covering the absolute stack
//! range across the three RBP values the segment passes through.
//! Entry state genesis remains an explicit boundary. No Apple image,
//! capture read or native subprocess is used.

pub use crate::seg_c_core::{transform_seg_c, InvalidSegCFrame, SegCState};

/// Length of the segment frame window (anchored at entry RSP-0x800).
pub const FRAME_LEN: usize = 0x5500;
/// Length of the generator table window.
pub const TABLE_LEN: usize = 0x3000;

impl SegCState {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        table: [u8; TABLE_LEN],
    ) -> Result<Self, InvalidSegCFrame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidSegCFrame);
        }
        Ok(Self {
            registers,
            frame,
            table,
            xmm: [[0; 16]; 16],
        })
    }
}

/// Execute segment C through segment D entry.
pub fn run_seg_c(state: &mut SegCState) {
    transform_seg_c(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(SegCState::new([0; 16], vec![0; 15], [0; TABLE_LEN]).is_err());
    }
}

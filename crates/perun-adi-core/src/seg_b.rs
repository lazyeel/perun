// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Segment B: the 0x170001 region between segments A and C
//! (records 1133417..1199998 of the unified cold traces).
//!
//! Executes in a sub-frame; the frame window is anchored at entry RSP
//! (the segment's absolute stack range is a 0x414-byte window around
//! it). The single in-image call is modeled as push/pop of the return
//! address; conditional branches follow the measured path (identical
//! on both lineages). Entry state genesis remains an explicit
//! boundary. No Apple image, capture read or native subprocess is used.

pub use crate::seg_b_core::{transform_seg_b, InvalidSegBFrame, SegBState};

/// Length of the segment frame window (anchored at entry RSP-0x800).
pub const FRAME_LEN: usize = 0x1000;
/// Length of the generator table window.
pub const TABLE_LEN: usize = 0x3000;

impl SegBState {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        table: [u8; TABLE_LEN],
    ) -> Result<Self, InvalidSegBFrame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidSegBFrame);
        }
        Ok(Self {
            registers,
            frame,
            table,
            xmm: [[0; 16]; 16],
        })
    }
}

/// Execute segment B through segment C entry.
pub fn run_seg_b(state: &mut SegBState) {
    transform_seg_b(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(SegBState::new([0; 16], vec![0; 15], [0; TABLE_LEN]).is_err());
    }
}

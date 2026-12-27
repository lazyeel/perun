// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Gap0 phase 2: wrapper block between gap0 phase 1 and gap0 phase 3
//! (records 230969..239186 of the unified cold traces).
//!
//! Contains 29 external libc spans (Bionic free, pthread rwlock
//! lock/unlock, lstat64, __errno, malloc) whose post-span register
//! files and modeled-window writes are captured from the trace as
//! explicit call-boundary effects, plus 18 conditional branches
//! forming exact counted loops on the measured path. One in-image
//! callee call at 0xa8d17 is emitted as push/pop with the body inline.
//! Two modeled windows carry the external compare data: `checkbuf`
//! and `tls_errno`. The TSC reads (`rdtsc`) are modeled with the
//! frozen `tsc`/`tsc_step` pair. Entry state genesis remains an
//! explicit boundary. No Apple image, capture read or native
//! subprocess is used.

pub use crate::gap0p2_core::{Gap0p2State, InvalidGap0p2Frame, transform_gap0p2};

/// Length of the frame window (anchored at entry RBP-0x5800).
pub const FRAME_LEN: usize = 0x5800 + 0x2000;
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
/// Length of the external compare buffer window.
pub const CHECKBUF_LEN: usize = 0x20;
/// Length of the TLS errno window.
pub const TLS_ERRNO_LEN: usize = 0x10;

#[allow(clippy::too_many_arguments)]
impl Gap0p2State {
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
        checkbuf: [u8; CHECKBUF_LEN],
        tls_errno: [u8; TLS_ERRNO_LEN],
        tsc: u64,
        tsc_step: u64,
        span_regs: Vec<[u64; 16]>,
        span_writes: Vec<Vec<(u64, u64, u64)>>,
    ) -> Result<Self, InvalidGap0p2Frame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidGap0p2Frame);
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
            checkbuf,
            tls_errno,
            tsc,
            tsc_step,
            span_regs,
            span_writes,
            xmm: [[0; 16]; 16],
        })
    }
}

/// Execute gap0 phase 2 through gap0 phase 3 entry.
pub fn run_gap0p2(state: &mut Gap0p2State) {
    transform_gap0p2(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(
            Gap0p2State::new(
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
                [0; CHECKBUF_LEN],
                [0; TLS_ERRNO_LEN],
                0,
                0,
                Vec::new(),
                Vec::new(),
            )
            .is_err()
        );
    }
}

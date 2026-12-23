// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for the post-source32c transition segment.
//! Compares the final GP file against the trace registers at D4 entry
//! and the final frame bytes that the segment wrote against the D4
//! checkpoint frame (window shift by RBP difference).

use perun_adi_core::postc::{
    ARENA_LEN, COLD_LEN, DEPOT_SRC_LEN, FRAME_LEN, HEAP64_LEN, INPUT_BUF_LEN, MALLOC_CALLS,
    PostcState, TABLE_LEN, run_postc,
};
use std::path::PathBuf;

const ENTRY_LEN: usize = 128
    + FRAME_LEN
    + ARENA_LEN
    + TABLE_LEN
    + HEAP64_LEN
    + DEPOT_SRC_LEN
    + INPUT_BUF_LEN
    + COLD_LEN
    + MALLOC_CALLS * 8 * 3;
const BUNDLE_LEN: usize = ENTRY_LEN + 128;
const D4_STATE_LEN: usize = 128 + 0x4500 + 0xb0 + 8 + 31;

fn registers(bytes: &[u8]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let at = index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    out
}

#[test]
fn postc_matches_d4_entry() {
    let Some(root) = std::env::var_os("PERUN_POSTC_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_POSTC_DIR unset -- skipping postc gate");
        return;
    };
    let Some(d4_root) = std::env::var_os("PERUN_COLD_D4_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_COLD_D4_DIR unset -- skipping postc gate");
        return;
    };
    for case in ["case1", "case2"] {
        let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
        assert_eq!(bytes.len(), BUNDLE_LEN);
        let frame_at = 128;
        let arena_at = frame_at + FRAME_LEN;
        let table_at = arena_at + ARENA_LEN;
        let heap_at = table_at + TABLE_LEN;
        let depot_at = heap_at + HEAP64_LEN;
        let input_at = depot_at + DEPOT_SRC_LEN;
        let cold_at = input_at + INPUT_BUF_LEN;
        let mut state = PostcState {
            registers: registers(&bytes),
            frame: bytes[frame_at..frame_at + FRAME_LEN].to_vec(),
            arena: bytes[arena_at..arena_at + ARENA_LEN].try_into().unwrap(),
            table: bytes[table_at..table_at + TABLE_LEN].try_into().unwrap(),
            heap64: bytes[heap_at..heap_at + HEAP64_LEN].try_into().unwrap(),
            depot_src: bytes[depot_at..depot_at + DEPOT_SRC_LEN]
                .try_into()
                .unwrap(),
            input_buf: bytes[input_at..input_at + INPUT_BUF_LEN]
                .try_into()
                .unwrap(),
            cold: bytes[cold_at..cold_at + COLD_LEN].try_into().unwrap(),
            alloc_ptrs: [0; MALLOC_CALLS],
            alloc_rdx: [0; MALLOC_CALLS],
            alloc_rdi: [0; MALLOC_CALLS],
            xmm: [[0; 16]; 16],
        };
        let expected = registers(&bytes[ENTRY_LEN..]);
        let entry_frame = state.frame.clone();
        run_postc(&mut state);
        assert!(
            state.registers == expected,
            "{case}: final GP diverged from trace at D4 entry"
        );
        // The D4 checkpoint frame window is [rbp-0x4500, rbp+0x0) of the
        // D4 bundle rbp; the postc window is [entry_rbp-0x800, +0x4d00).
        // Compare only bytes the segment wrote, at the overlapping shift.
        let d4 = std::fs::read(d4_root.join(format!("{case}.bin"))).unwrap();
        assert_eq!(d4.len(), 2 * D4_STATE_LEN);
        let d4_entry = &d4[..D4_STATE_LEN];
        let d4_regs = registers(d4_entry);
        let shift = (d4_regs[6] as i64 - entry_frame_rbp(&bytes) as i64 + 0x4500) as usize;
        let d4_frame = &d4_entry[128..128 + 0x4500];
        let mut mismatches = 0usize;
        for (off, &want) in d4_frame.iter().enumerate() {
            let got_off = off + shift;
            if got_off >= state.frame.len() {
                break;
            }
            if state.frame[got_off] != entry_frame[got_off] && state.frame[got_off] != want {
                mismatches += 1;
            }
        }
        assert_eq!(
            mismatches, 0,
            "{case}: written frame bytes diverged from D4 checkpoint"
        );
    }
    eprintln!("postc: final GP and written frame bytes matched D4 entry on 2 lineages");
}

fn entry_frame_rbp(bundle: &[u8]) -> u64 {
    registers(bundle)[6]
}

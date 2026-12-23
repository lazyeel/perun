// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for the lifted inter-session gap segment.
//!
//! Entry states are exported by `tools/transpile_gap_a.py` (registers
//! from the trace, memory = read-before-write bytes recovered from
//! first-load destination registers, plus the measured malloc pointer
//! sequence). The gate compares the final GP file against the trace
//! registers at the second-session entry, and the final frame/table
//! bytes at the offsets the D4 generator gate recovered as its entry
//! read-before-write set (the chaining boundary into session 2).

use perun_adi_core::gap_a::{
    run_gap_a, GapAState, ARENA_LEN, DEPOT_SRC_LEN, FRAME_LEN, HEAP64_LEN, INPUT_BUF_LEN,
    MALLOC_CALLS, TABLE_LEN,
};
use std::path::{Path, PathBuf};

const ALLOC_LEN: usize = MALLOC_CALLS * 8;
const ENTRY_LEN: usize = 128
    + FRAME_LEN
    + ARENA_LEN
    + TABLE_LEN
    + HEAP64_LEN
    + DEPOT_SRC_LEN
    + INPUT_BUF_LEN
    + ALLOC_LEN;
const BUNDLE_LEN: usize = ENTRY_LEN + 128;

fn registers(bytes: &[u8]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let at = index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    out
}

fn load_gap(root: &Path, case: &str) -> (GapAState, [u64; 16]) {
    let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
    assert_eq!(bytes.len(), BUNDLE_LEN);
    let frame_at = 128;
    let arena_at = frame_at + FRAME_LEN;
    let table_at = arena_at + ARENA_LEN;
    let heap64_at = table_at + TABLE_LEN;
    let depot_at = heap64_at + HEAP64_LEN;
    let input_at = depot_at + DEPOT_SRC_LEN;
    let alloc_at = input_at + INPUT_BUF_LEN;
    let mut alloc_ptrs = [0u64; MALLOC_CALLS];
    for (i, slot) in alloc_ptrs.iter_mut().enumerate() {
        let at = alloc_at + i * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    (
        GapAState {
            registers: registers(&bytes),
            frame: bytes[frame_at..frame_at + FRAME_LEN].to_vec(),
            arena: bytes[arena_at..arena_at + ARENA_LEN].try_into().unwrap(),
            table: bytes[table_at..table_at + TABLE_LEN].try_into().unwrap(),
            heap64: bytes[heap64_at..heap64_at + HEAP64_LEN].try_into().unwrap(),
            depot_src: bytes[depot_at..depot_at + DEPOT_SRC_LEN]
                .try_into()
                .unwrap(),
            input_buf: bytes[input_at..input_at + INPUT_BUF_LEN]
                .try_into()
                .unwrap(),
            alloc_ptrs,
            xmm: [[0; 16]; 16],
        },
        registers(&bytes[ENTRY_LEN..]),
    )
}

/// Bytes of the D4-generator entry bundle (frame 0x4d00 + heap 0x2000)
/// at offsets recovered there as nonzero entry bytes.
fn load_gen_entry(root: &Path, case: &str) -> (Vec<u8>, Vec<u8>) {
    let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
    let frame = bytes[128..128 + FRAME_LEN].to_vec();
    let heap = bytes[128 + FRAME_LEN..128 + FRAME_LEN + 0x2000].to_vec();
    (frame, heap)
}

#[test]
fn gap_a_matches_final_gp_and_session2_entry_bytes() {
    let Some(gap_root) = std::env::var_os("PERUN_GAP_A_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_GAP_A_DIR unset -- skipping gap-A gate");
        return;
    };
    let Some(gen_root) = std::env::var_os("PERUN_D4_INPUT_GEN_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_D4_INPUT_GEN_DIR unset -- skipping gap-A gate");
        return;
    };
    for case in ["case1", "case2"] {
        let (mut state, expected_regs) = load_gap(&gap_root, case);
        run_gap_a(&mut state);
        assert!(
            state.registers == expected_regs,
            "{case}: final GP diverged from trace at session2 entry"
        );
        let (gen_frame, gen_heap) = load_gen_entry(&gen_root, case);
        for (off, &want) in gen_frame.iter().enumerate() {
            if want != 0 {
                assert_eq!(
                    state.frame[off], want,
                    "{case}: frame[{off:#x}] vs gen entry"
                );
            }
        }
        for (off, &want) in gen_heap.iter().enumerate() {
            if want != 0 {
                assert_eq!(
                    state.table[off], want,
                    "{case}: table[{off:#x}] vs gen entry"
                );
            }
        }
    }
    eprintln!("gap-A: final GP and session-2 entry frame/table bytes matched on 2 lineages");
}

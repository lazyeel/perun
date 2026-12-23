// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for the lifted chunk-1 segment.
//!
//! Entry states are exported by `tools/transpile_chunk1.py`. The gate
//! compares the final GP file against the trace registers at the
//! following chunk entry.

use perun_adi_core::chunk1::{
    run_chunk1, Chunk1State, ARENA_LEN, DEPOT_SRC_LEN, FRAME_LEN, HEAP64_LEN, INPUT_BUF_LEN,
    MALLOC_CALLS, TABLE_LEN,
};
use std::path::{Path, PathBuf};

const ALLOC_LEN: usize = MALLOC_CALLS * 8 * 3;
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

fn load_chunk(root: &Path, case: &str) -> (Chunk1State, [u64; 16]) {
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
    let mut alloc_rdx = [0u64; MALLOC_CALLS];
    let mut alloc_rdi = [0u64; MALLOC_CALLS];
    for (i, slot) in alloc_ptrs.iter_mut().enumerate() {
        let at = alloc_at + i * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    for (i, slot) in alloc_rdx.iter_mut().enumerate() {
        let at = alloc_at + MALLOC_CALLS * 8 + i * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    for (i, slot) in alloc_rdi.iter_mut().enumerate() {
        let at = alloc_at + 2 * MALLOC_CALLS * 8 + i * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    (
        Chunk1State {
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
            alloc_rdx,
            alloc_rdi,
            xmm: [[0; 16]; 16],
        },
        registers(&bytes[ENTRY_LEN..]),
    )
}

#[test]
fn chunk1_matches_final_gp() {
    let Some(root) = std::env::var_os("PERUN_CHUNK1_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_CHUNK1_DIR unset -- skipping chunk-1 gate");
        return;
    };
    for case in ["case1", "case2"] {
        let (mut state, expected_regs) = load_chunk(&root, case);
        run_chunk1(&mut state);
        if state.registers != expected_regs {
            let diffs: Vec<usize> = (0..16)
                .filter(|&i| state.registers[i] != expected_regs[i])
                .collect();
            eprintln!("[chunk1] {case}: GP diff indices {diffs:?}");
        }
        assert!(
            state.registers == expected_regs,
            "{case}: final GP diverged from trace at following chunk entry"
        );
    }
    eprintln!("chunk1: final GP matched on 2 lineages");
}

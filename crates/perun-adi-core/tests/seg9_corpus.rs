// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for the 0xd pre-planter dispatcher.
//! Compares the final GP file against the trace registers at the
//! pre-planter checkpoint (0xdd511 entry).

use perun_adi_core::seg9::{
    ARENA_LEN, DEPOT_SRC_LEN, F8_BUF_LEN, FRAME_LEN, HEAP64_LEN, INPUT_BUF_LEN, MALLOC_CALLS,
    Seg9State, TABLE_LEN, run_seg9,
};
use std::path::PathBuf;

const ENTRY_LEN: usize = 128
    + FRAME_LEN
    + ARENA_LEN
    + TABLE_LEN
    + HEAP64_LEN
    + DEPOT_SRC_LEN
    + INPUT_BUF_LEN
    + F8_BUF_LEN
    + MALLOC_CALLS * 8;
const BUNDLE_LEN: usize = ENTRY_LEN + 128;

fn registers(bytes: &[u8]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let at = index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    out
}

#[test]
fn seg9_matches_preplanter_entry() {
    let Some(root) = std::env::var_os("PERUN_SEG9_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_SEG9_DIR unset -- skipping seg9 gate");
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
        let f8_at = input_at + INPUT_BUF_LEN;
        let alloc_at = f8_at + F8_BUF_LEN;
        let mut alloc_ptrs = [0u64; MALLOC_CALLS];
        for (i, slot) in alloc_ptrs.iter_mut().enumerate() {
            let at = alloc_at + i * 8;
            *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        }
        let mut state = Seg9State {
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
            f8_buf: bytes[f8_at..f8_at + F8_BUF_LEN].try_into().unwrap(),
            alloc_ptrs,
            xmm: [[0; 16]; 16],
        };
        let expected = registers(&bytes[ENTRY_LEN..]);
        run_seg9(&mut state);
        assert!(
            state.registers == expected,
            "{case}: final GP diverged from trace at pre-planter checkpoint"
        );
    }
    eprintln!("seg9: final GP matched pre-planter entry on 2 lineages");
}

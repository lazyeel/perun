// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for the D4->source60 transition segment.
//! Compares final GP against the trace registers at source60 entry and
//! the cold tail against the source60 checkpoint bundle tail.

use perun_adi_core::postd4::{
    ARENA_LEN, COLD_LEN, DEPOT_SRC_LEN, FRAME_LEN, HEAP64_LEN, INPUT_BUF_LEN, MALLOC_CALLS,
    Postd4State, TABLE_LEN, run_postd4,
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
const S60_STATE_LEN: usize = 128 + 0x500 + 0x4000 + 0x5000 + 0x3c + 0x3c;

fn registers(bytes: &[u8]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let at = index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    out
}

#[test]
fn postd4_matches_source60_entry() {
    let Some(root) = std::env::var_os("PERUN_POSTD4_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_POSTD4_DIR unset -- skipping postd4 gate");
        return;
    };
    let Some(chain_root) = std::env::var_os("PERUN_COLD_HEAP_CHAIN_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_COLD_HEAP_CHAIN_DIR unset -- skipping postd4 gate");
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
        let mut state = Postd4State {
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
        run_postd4(&mut state);
        assert!(
            state.registers == expected,
            "{case}: final GP diverged from trace at source60 entry"
        );
        let s60 = std::fs::read(chain_root.join(format!("{case}.source60.bin"))).unwrap();
        assert_eq!(s60.len(), S60_STATE_LEN);
        // source60 bundle tail = cold+0x48 for 0x3c bytes (source60 output)
        let tail = &s60[S60_STATE_LEN - 0x3c..];
        assert_eq!(
            &state.cold[0x48..0x48 + 0x3c],
            tail,
            "{case}: cold source60 region diverged from checkpoint"
        );
    }
    eprintln!("postd4: final GP and cold source60 region matched source60 entry on 2 lineages");
}

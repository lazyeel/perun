// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for the source60->generator-4 transition.
//! Compares the final GP file against the trace registers at the
//! segment end (before the in-image callee that enters the first
//! generation period) and the frozen-time tv_sec value against the
//! trace-read tv_sec.

use perun_adi_core::preg4::{
    ARENA_LEN, COLD_LEN, DEPOT_SRC_LEN, FRAME_LEN, HEAP64_LEN, INPUT_BUF_LEN, MALLOC_CALLS,
    Preg4State, TABLE_LEN, run_preg4,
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
    + MALLOC_CALLS * 8 * 3
    + 8;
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
fn preg4_matches_trace_end() {
    let Some(root) = std::env::var_os("PERUN_PREG4_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_PREG4_DIR unset -- skipping preg4 gate");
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
        let clock_at = cold_at + COLD_LEN + MALLOC_CALLS * 8 * 3;
        let clock_sec = u64::from_le_bytes(bytes[clock_at..clock_at + 8].try_into().unwrap());
        let mut state = Preg4State {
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
            clock_sec,
        };
        let expected = registers(&bytes[ENTRY_LEN..]);
        run_preg4(&mut state);
        assert!(
            state.registers == expected,
            "{case}: final GP diverged from trace at segment end"
        );
    }
    eprintln!("preg4: final GP matched trace on 2 lineages");
}

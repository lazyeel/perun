// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for chunk 8 after source32b (last pass
//! before the source32c checkpoint entry). Compares the final GP file
//! against the trace registers at source32c entry, and the cold tail
//! against the source32c checkpoint bundle `tail` field.

use perun_adi_core::chunk_n::chunk8::{
    ARENA_LEN, COLD_LEN, Chunk8State, DEPOT_SRC_LEN, FRAME_LEN, HEAP64_LEN, INPUT_BUF_LEN,
    MALLOC_CALLS, TABLE_LEN, transform_chunk8,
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
const S32C_STATE_LEN: usize = 128 + 0x4500 + 0x4000 + 0x5000 + 0x20 + 0x20;

fn registers(bytes: &[u8]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let at = index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    out
}

#[test]
fn chunk8_matches_source32c_entry() {
    let Some(root) = std::env::var_os("PERUN_CHUNK8_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_CHUNK8_DIR unset -- skipping chunk-8 gate");
        return;
    };
    let Some(chain_root) = std::env::var_os("PERUN_COLD_HEAP_CHAIN_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_COLD_HEAP_CHAIN_DIR unset -- skipping chunk-8 gate");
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
        let mut state = Chunk8State {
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
        transform_chunk8(&mut state);
        assert!(
            state.registers == expected,
            "{case}: final GP diverged from trace at source32c entry"
        );
        let c_bytes = std::fs::read(chain_root.join(format!("{case}.c.bin"))).unwrap();
        // The bundle holds both source32c passes (initial then middle).
        assert_eq!(c_bytes.len(), 2 * S32C_STATE_LEN);
        let tail = &c_bytes[S32C_STATE_LEN - 0x20..S32C_STATE_LEN];
        assert!(
            state.cold[4..36] == *tail,
            "{case}: cold tail diverged from source32c checkpoint"
        );
    }
    eprintln!("chunk8: final GP and cold tail matched source32c entry on 2 lineages");
}

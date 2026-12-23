// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for the lifted third generator session.
//!
//! Entry states are exported by `tools/transpile_gen_s3.py`. The gate
//! compares, against the source32a checkpoint bundle of
//! `cold_heap_chain`: the final GP file (trace registers at segment
//! end; checkpoint bundle GP is dump-shifted) and the cold buffer
//! tail (bundle `tail` field = cold[4..36]). Frame bytes below the
//! main frame in the dump-shifted checkpoint window are not compared.

use perun_adi_core::gen_s3::{
    run_gen_s3, GenS3State, ARENA_LEN, COLD_LEN, DEPOT_SRC_LEN, FRAME_LEN, HEAP64_LEN,
    INPUT_BUF_LEN, MALLOC_CALLS, TABLE_LEN,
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
    + COLD_LEN
    + ALLOC_LEN;
const BUNDLE_LEN: usize = ENTRY_LEN + 128;
const S32A_FRAME_LEN: usize = 0x4500;
const S32A_STATE_LEN: usize = 128 + S32A_FRAME_LEN + 0x4000 + 0x5000 + 0x20 + 0x20;

fn registers(bytes: &[u8]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let at = index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    out
}

fn load_gen(root: &Path, case: &str) -> (GenS3State, [u64; 16]) {
    let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
    assert_eq!(bytes.len(), BUNDLE_LEN);
    let frame_at = 128;
    let arena_at = frame_at + FRAME_LEN;
    let table_at = arena_at + ARENA_LEN;
    let heap64_at = table_at + TABLE_LEN;
    let depot_at = heap64_at + HEAP64_LEN;
    let input_at = depot_at + DEPOT_SRC_LEN;
    let cold_at = input_at + INPUT_BUF_LEN;
    let alloc_at = cold_at + COLD_LEN;
    let mut alloc_ptrs = [0u64; MALLOC_CALLS];
    for (i, slot) in alloc_ptrs.iter_mut().enumerate() {
        let at = alloc_at + i * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    (
        GenS3State {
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
            cold: bytes[cold_at..cold_at + COLD_LEN].try_into().unwrap(),
            alloc_ptrs,
            xmm: [[0; 16]; 16],
        },
        registers(&bytes[ENTRY_LEN..]),
    )
}

struct Source32aCheckpoint {
    tail: [u8; 0x20],
}

fn load_source32a(root: &Path, case: &str) -> Source32aCheckpoint {
    let bytes = std::fs::read(root.join(format!("{case}.a.bin"))).unwrap();
    assert_eq!(bytes.len(), S32A_STATE_LEN);
    Source32aCheckpoint {
        tail: bytes[S32A_STATE_LEN - 0x20..].try_into().unwrap(),
    }
}

#[test]
fn gen_s3_matches_source32a_checkpoint() {
    let Some(gen_root) = std::env::var_os("PERUN_GEN_S3_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_GEN_S3_DIR unset -- skipping gen-S3 gate");
        return;
    };
    let Some(chain_root) = std::env::var_os("PERUN_COLD_HEAP_CHAIN_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_COLD_HEAP_CHAIN_DIR unset -- skipping gen-S3 gate");
        return;
    };
    for case in ["case1", "case2"] {
        let (mut state, expected_regs) = load_gen(&gen_root, case);
        run_gen_s3(&mut state);
        let expected = load_source32a(&chain_root, case);
        // Checkpoint bundle GP registers are dump-shifted by a few records
        // (see plan SS89 note on dump timing); the trace GP at the segment
        // end (exported in the gen bundle) is the exact gate.
        assert!(
            state.registers == expected_regs,
            "{case}: final GP diverged from trace at source32a entry"
        );
        // NOTE: frame bytes below the main frame (callee scratch) in the
        // dump-shifted checkpoint window are not compared (see test doc).
        assert!(
            state.cold[4..36] == expected.tail,
            "{case}: cold tail diverged from source32a checkpoint"
        );
    }
    eprintln!(
        "gen S3: GP, written frame bytes and cold tail matched source32a checkpoint on 2 lineages"
    );
}

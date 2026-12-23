// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for the lifted post-copy segment A.
//!
//! Entry states are exported by `tools/transpile_seg_a.py` (registers
//! from the trace, memory = read-before-write bytes recovered from
//! first-load destination registers, merged with pass-through bytes of
//! the following segment). The gate compares the final GP file against
//! the trace registers at the following segment entry.

use perun_adi_core::seg_a::{
    run_seg_a, SegAState, FRAME_LEN, HEAP64_LEN, INPUT_BUF_LEN, TABLE_LEN,
};
use std::path::{Path, PathBuf};

const ENTRY_LEN: usize = 128 + FRAME_LEN + TABLE_LEN + HEAP64_LEN + INPUT_BUF_LEN;
const BUNDLE_LEN: usize = ENTRY_LEN + 128;

fn registers(bytes: &[u8]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let at = index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    out
}

fn load_seg(root: &Path, case: &str) -> (SegAState, [u64; 16]) {
    let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
    assert_eq!(bytes.len(), BUNDLE_LEN);
    let frame_at = 128;
    let table_at = frame_at + FRAME_LEN;
    let heap64_at = table_at + TABLE_LEN;
    let input_at = heap64_at + HEAP64_LEN;
    (
        SegAState {
            registers: registers(&bytes),
            frame: bytes[frame_at..frame_at + FRAME_LEN].to_vec(),
            table: bytes[table_at..table_at + TABLE_LEN].try_into().unwrap(),
            heap64: bytes[heap64_at..heap64_at + HEAP64_LEN].try_into().unwrap(),
            input_buf: bytes[input_at..input_at + INPUT_BUF_LEN]
                .try_into()
                .unwrap(),
            xmm: [[0; 16]; 16],
        },
        registers(&bytes[ENTRY_LEN..]),
    )
}

#[test]
fn seg_a_matches_final_gp() {
    let Some(root) = std::env::var_os("PERUN_SEG_A_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_SEG_A_DIR unset -- skipping segment-A gate");
        return;
    };
    for case in ["case1", "case2"] {
        let (mut state, expected_regs) = load_seg(&root, case);
        run_seg_a(&mut state);
        assert!(
            state.registers == expected_regs,
            "{case}: final GP diverged from trace at following segment entry"
        );
    }
    eprintln!("segment A: final GP matched on 2 lineages");
}

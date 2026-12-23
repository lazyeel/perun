// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for the lifted segment C.
//!
//! Entry states are exported by `tools/transpile_seg_c.py` (registers
//! from the trace, memory = read-before-write bytes recovered from
//! first-load destination registers, RMW-chain inversion, cmp/test
//! look-ahead and backward resolution, merged with pass-through bytes
//! of the following segment). The gate compares the final GP file
//! against the trace registers at segment D entry.

use perun_adi_core::seg_c::{run_seg_c, SegCState, FRAME_LEN, TABLE_LEN};
use std::path::{Path, PathBuf};

const ENTRY_LEN: usize = 128 + FRAME_LEN + TABLE_LEN;
const BUNDLE_LEN: usize = ENTRY_LEN + 128;

fn registers(bytes: &[u8]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let at = index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    out
}

fn load_seg(root: &Path, case: &str) -> (SegCState, [u64; 16]) {
    let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
    assert_eq!(bytes.len(), BUNDLE_LEN);
    let frame_at = 128;
    let table_at = frame_at + FRAME_LEN;
    (
        SegCState {
            registers: registers(&bytes),
            frame: bytes[frame_at..frame_at + FRAME_LEN].to_vec(),
            table: bytes[table_at..table_at + TABLE_LEN].try_into().unwrap(),
            xmm: [[0; 16]; 16],
        },
        registers(&bytes[ENTRY_LEN..]),
    )
}

#[test]
fn seg_c_matches_final_gp() {
    let Some(root) = std::env::var_os("PERUN_SEG_C_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_SEG_C_DIR unset -- skipping segment-C gate");
        return;
    };
    for case in ["case1", "case2"] {
        let (mut state, expected_regs) = load_seg(&root, case);
        run_seg_c(&mut state);
        assert!(
            state.registers == expected_regs,
            "{case}: final GP diverged from trace at segment D entry"
        );
    }
    eprintln!("segment C: final GP matched on 2 lineages");
}

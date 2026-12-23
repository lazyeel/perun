// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for the lifted D4 input generator.
//!
//! Entry states are exported by `tools/transpile_d4_input_gen.py`
//! (registers from the trace, memory = read-before-write bytes recovered
//! from first-load destination registers). The generated 31 bytes are
//! compared against the D4 bundle input of `cold_stages`, and the final
//! GP file against the trace registers at segment end.

use perun_adi_core::cold_stages::{transform_cold_d4, ColdStageState};
use perun_adi_core::d4_input_gen::{
    generate_d4_input, D4InputGenState, FRAME_LEN, HEAP_LEN, INPUT_LEN,
};
use std::path::{Path, PathBuf};

const ENTRY_LEN: usize = 128 + FRAME_LEN + HEAP_LEN + INPUT_LEN;
const BUNDLE_LEN: usize = ENTRY_LEN + 128;

fn registers(bytes: &[u8]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let at = index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    out
}

fn load_gen(root: &Path, case: &str) -> (D4InputGenState, [u64; 16]) {
    let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
    assert_eq!(bytes.len(), BUNDLE_LEN);
    let frame_at = 128;
    let heap_at = frame_at + FRAME_LEN;
    let input_at = heap_at + HEAP_LEN;
    (
        D4InputGenState {
            registers: registers(&bytes),
            frame: bytes[frame_at..frame_at + FRAME_LEN].to_vec(),
            heap: bytes[heap_at..heap_at + HEAP_LEN].try_into().unwrap(),
            input: bytes[input_at..input_at + INPUT_LEN].try_into().unwrap(),
        },
        registers(&bytes[ENTRY_LEN..]),
    )
}

fn load_d4_pair(root: &Path, case: &str) -> (ColdStageState, ColdStageState) {
    const COLD_FRAME_LEN: usize = 0x4500;
    const COLD_LEN: usize = 0xb0;
    const STATE_LEN: usize = 128 + COLD_FRAME_LEN + COLD_LEN + 8 + 31;
    let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
    assert_eq!(bytes.len(), 2 * STATE_LEN);
    let parse = |chunk: &[u8]| ColdStageState {
        registers: registers(chunk),
        frame: chunk[128..128 + COLD_FRAME_LEN].to_vec(),
        cold: chunk[128 + COLD_FRAME_LEN..128 + COLD_FRAME_LEN + COLD_LEN]
            .try_into()
            .unwrap(),
        input_address: u64::from_le_bytes(
            chunk[128 + COLD_FRAME_LEN + COLD_LEN..128 + COLD_FRAME_LEN + COLD_LEN + 8]
                .try_into()
                .unwrap(),
        ),
        input: chunk[STATE_LEN - 31..].try_into().unwrap(),
    };
    (parse(&bytes[..STATE_LEN]), parse(&bytes[STATE_LEN..]))
}

fn load_d4_input(root: &Path, case: &str) -> [u8; 31] {
    // ColdStageState layout (see cold_stages tests): registers + frame
    // (0x4500) + cold (0xb0) + input_address (8) + input (31), paired.
    const STATE_LEN: usize = 128 + 0x4500 + 0xb0 + 8 + 31;
    let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
    assert_eq!(bytes.len(), 2 * STATE_LEN);
    bytes[STATE_LEN - 31..STATE_LEN].try_into().unwrap()
}

#[test]
fn d4_input_generator_matches_native_input_and_final_gp() {
    let Some(gen_root) = std::env::var_os("PERUN_D4_INPUT_GEN_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_D4_INPUT_GEN_DIR unset -- skipping D4 input generator gate");
        return;
    };
    let Some(d4_root) = std::env::var_os("PERUN_COLD_D4_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_COLD_D4_DIR unset -- skipping D4 input generator gate");
        return;
    };
    for case in ["case1", "case2"] {
        let (mut state, expected_regs) = load_gen(&gen_root, case);
        let generated = generate_d4_input(&mut state);
        let expected = load_d4_input(&d4_root, case);
        assert!(
            generated == expected,
            "{case}: generated D4 input diverged from native bundle"
        );
        assert!(
            state.registers == expected_regs,
            "{case}: final GP diverged from trace at copy end"
        );

        // Composition: generated input feeds the lifted D4 circuit from
        // its bundle entry state (generated input substituted) and must
        // reproduce the native D4 output checkpoint.
        let (mut d4_state, d4_expected) = load_d4_pair(&d4_root, case);
        d4_state.input = generated;
        transform_cold_d4(&mut d4_state);
        assert!(
            d4_state.cold == d4_expected.cold && d4_state.frame == d4_expected.frame,
            "{case}: generated input -> D4 output diverged"
        );
    }
    eprintln!(
        "d4 input generator: 8 periods + copy reproduced 31-byte input and final GP on 2 lineages"
    );
}

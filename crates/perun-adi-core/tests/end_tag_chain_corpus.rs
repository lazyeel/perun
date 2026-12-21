// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for the linked End tag chain library entry.

use perun_adi_core::end_tag_chain::transform_tag_chain;
use perun_adi_core::end_tag_round::{TagRoundState, TAG_ROUND_OUTPUT_LEN};
use perun_adi_core::end_tagfinal::TagFinalState;
use std::path::{Path, PathBuf};

const REGISTERS_LEN: usize = 128;
const XMM_LEN: usize = 256;
const FRAME_LEN: usize = 0x700;
const HEAP_LEN: usize = 0x4000;
const DATA_LEN: usize = 0x5000;
const STATE_LEN: usize = REGISTERS_LEN + XMM_LEN + FRAME_LEN + HEAP_LEN + DATA_LEN + 16;

fn registers(bytes: &[u8]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let at = index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    out
}

fn xmm(bytes: &[u8]) -> [[u8; 16]; 16] {
    let mut out = [[0u8; 16]; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let at = REGISTERS_LEN + index * 16;
        slot.copy_from_slice(&bytes[at..at + 16]);
    }
    out
}

fn load_round(
    path: &Path,
) -> (
    TagRoundState,
    [u8; TAG_ROUND_OUTPUT_LEN],
    [u8; TAG_ROUND_OUTPUT_LEN],
) {
    let bytes = std::fs::read(path).expect("read private tag-round bundle");
    let round_state_len = STATE_LEN - 16;
    assert_eq!(
        bytes.len(),
        round_state_len + 2 * TAG_ROUND_OUTPUT_LEN,
        "private tag-round bundle length"
    );
    let xmm_end = REGISTERS_LEN + XMM_LEN;
    let frame_end = xmm_end + FRAME_LEN;
    let heap_end = frame_end + HEAP_LEN;
    let data_end = heap_end + DATA_LEN;
    let expected_a_end = data_end + TAG_ROUND_OUTPUT_LEN;
    let state = TagRoundState {
        registers: registers(&bytes),
        xmm: xmm(&bytes),
        frame: bytes[xmm_end..frame_end].to_vec(),
        heap: bytes[frame_end..heap_end].try_into().unwrap(),
        data: bytes[heap_end..data_end].try_into().unwrap(),
    };
    let expected_a = bytes[data_end..expected_a_end].try_into().unwrap();
    let expected_b = bytes[expected_a_end..].try_into().unwrap();
    (state, expected_a, expected_b)
}

fn load_middle0_initial_tag(path: &Path) -> [u8; 16] {
    let bytes = std::fs::read(path).expect("read private middle-0 bundle");
    assert_eq!(bytes.len(), 2 * STATE_LEN, "private middle-0 bundle length");
    let data_end = REGISTERS_LEN + XMM_LEN + FRAME_LEN + HEAP_LEN + DATA_LEN;
    bytes[data_end..data_end + 16].try_into().unwrap()
}

fn load_tagfinal(path: &Path) -> (TagFinalState, [u8; 16]) {
    let bytes = std::fs::read(path).expect("read private tag-final bundle");
    let frame_end = 128 + FRAME_LEN;
    let heap_end = frame_end + HEAP_LEN;
    let data_end = heap_end + DATA_LEN;
    let source_end = data_end + 16;
    let tail_end = source_end + 16;
    assert_eq!(
        bytes.len(),
        tail_end + 16,
        "private tag-final bundle length"
    );
    let state = TagFinalState {
        registers: registers(&bytes),
        frame: bytes[128..frame_end].to_vec(),
        heap: bytes[frame_end..heap_end].try_into().unwrap(),
        data: bytes[heap_end..data_end].try_into().unwrap(),
        source: bytes[data_end..source_end].try_into().unwrap(),
        tail: bytes[source_end..tail_end].try_into().unwrap(),
    };
    let expected = bytes[tail_end..].try_into().unwrap();
    (state, expected)
}

#[test]
fn tag_chain_library_matches_flat_same_process_chain() {
    let Some(round_root) = std::env::var_os("PERUN_END_TAG_ROUND_FLAT_DIR").map(PathBuf::from)
    else {
        eprintln!("PERUN_END_TAG_ROUND_FLAT_DIR unset -- skipping tag-chain library gate");
        return;
    };
    let Some(middle0_root) = std::env::var_os("PERUN_END_TAG_MIDDLE0_FLAT_DIR").map(PathBuf::from)
    else {
        eprintln!("PERUN_END_TAG_MIDDLE0_FLAT_DIR unset -- skipping tag-chain library gate");
        return;
    };
    let Some(final_root) = std::env::var_os("PERUN_END_TAGFINAL_FLAT_DIR").map(PathBuf::from)
    else {
        eprintln!("PERUN_END_TAGFINAL_FLAT_DIR unset -- skipping tag-chain library gate");
        return;
    };

    for case in ["case1", "case2"] {
        let (mut round, expected_a, expected_b) =
            load_round(&round_root.join(format!("{case}.bin")));
        let initial_tag = load_middle0_initial_tag(&middle0_root.join(format!("{case}.bin")));
        let (_final_boundary, expected_tag) =
            load_tagfinal(&final_root.join(format!("{case}.bin")));

        let output = transform_tag_chain(&mut round, initial_tag);

        assert!(
            output.round_a == expected_a && output.round_b == expected_b,
            "{case}: tag-round buffers diverged"
        );
        assert!(output.tag == expected_tag, "{case}: produced tag diverged");
        assert!(
            output.state.tail == expected_tag,
            "{case}: final state tail diverged"
        );
    }
    eprintln!("End tag chain library: round -> middles -> tagfinal matched on 2 flat states");
}

// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Linked End-chain gate: pre-tail -> tail -> tag-round -> tag chain over
//! the measured same-lineage flat bundles. The pre-tail entry state and
//! the tail/tag boundary files (glue outputs between lifted circuits)
//! are the explicit semantic inputs documented in `end_chain`; the
//! pre-tail tail buffer is the one genuinely chained handoff. Every
//! stage output is compared against its native expected value.

use perun_adi_core::end_chain::{
    assemble_provisioning_state, transform_end_chain, EndChainBoundary,
};
use perun_adi_core::end_header::end_header;
use perun_adi_core::end_pretail::{
    PretailState, PRETAIL_LEN, PRETAIL_SOURCE_LEN, PRETAIL_STATE_LEN,
};
use std::path::{Path, PathBuf};

fn registers(bytes: &[u8]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let at = index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    out
}

fn load_pretail(path: &Path) -> (PretailState, [u8; PRETAIL_LEN]) {
    let bytes = std::fs::read(path).expect("read private End pre-tail bundle");
    let frame_end = 128 + 0x500;
    let heap_end = frame_end + 0x4000;
    let data_end = heap_end + 0x5000;
    let source_end = data_end + PRETAIL_SOURCE_LEN;
    let tail_end = source_end + PRETAIL_STATE_LEN;
    assert_eq!(bytes.len(), tail_end + PRETAIL_LEN);
    (
        PretailState {
            registers: registers(&bytes),
            frame: bytes[128..frame_end].to_vec(),
            heap: bytes[frame_end..heap_end].try_into().unwrap(),
            data: bytes[heap_end..data_end].try_into().unwrap(),
            source: bytes[data_end..source_end].try_into().unwrap(),
            tail: bytes[source_end..tail_end].try_into().unwrap(),
        },
        bytes[tail_end..].try_into().unwrap(),
    )
}

#[allow(clippy::type_complexity)]
fn load_tail_boundary(path: &Path) -> ([u64; 16], Vec<u8>, [u8; 0x4000], [u8; 0x5000]) {
    let bytes = std::fs::read(path).expect("read private End tail bundle");
    let frame_end = 128 + 0x500;
    let heap_end = frame_end + 0x4000;
    let data_end = heap_end + 0x5000;
    assert_eq!(bytes.len(), data_end + 0x230 + 0x220);
    (
        registers(&bytes),
        bytes[128..frame_end].to_vec(),
        bytes[frame_end..heap_end].try_into().unwrap(),
        bytes[heap_end..data_end].try_into().unwrap(),
    )
}

#[allow(clippy::type_complexity)]
fn load_round_boundary(
    path: &Path,
) -> (
    [u64; 16],
    [[u8; 16]; 16],
    Vec<u8>,
    [u8; 0x4000],
    [u8; 0x5000],
) {
    let bytes = std::fs::read(path).expect("read private tag-round bundle");
    let xmm_end = 128 + 256;
    let frame_end = xmm_end + 0x700;
    let heap_end = frame_end + 0x4000;
    let data_end = heap_end + 0x5000;
    assert_eq!(bytes.len(), data_end + 2048);
    let mut xmm = [[0u8; 16]; 16];
    for (index, slot) in xmm.iter_mut().enumerate() {
        let at = 128 + index * 16;
        slot.copy_from_slice(&bytes[at..at + 16]);
    }
    (
        registers(&bytes),
        xmm,
        bytes[xmm_end..frame_end].to_vec(),
        bytes[frame_end..heap_end].try_into().unwrap(),
        bytes[heap_end..data_end].try_into().unwrap(),
    )
}

fn load_tail_expected(path: &Path) -> [u8; 0x220] {
    let bytes = std::fs::read(path).expect("read private End tail bundle");
    let tail_end = 128 + 0x500 + 0x4000 + 0x5000 + 0x230;
    assert_eq!(bytes.len(), tail_end + 0x220);
    bytes[tail_end..].try_into().unwrap()
}

fn load_round_expected(path: &Path) -> ([u8; 1024], [u8; 1024]) {
    let bytes = std::fs::read(path).expect("read private tag-round bundle");
    let data_end = 128 + 256 + 0x700 + 0x4000 + 0x5000;
    let a_end = data_end + 1024;
    assert_eq!(bytes.len(), a_end + 1024);
    (
        bytes[data_end..a_end].try_into().unwrap(),
        bytes[a_end..].try_into().unwrap(),
    )
}

fn load_middle0_tag(path: &Path) -> [u8; 16] {
    let bytes = std::fs::read(path).expect("read private middle0 bundle");
    let state_len = 128 + 256 + 0x700 + 0x4000 + 0x5000 + 16;
    assert_eq!(bytes.len(), 2 * state_len);
    bytes[state_len - 16..state_len].try_into().unwrap()
}

fn load_final4_word(path: &Path) -> [u8; 4] {
    let bytes = std::fs::read(path).expect("read private final4 bundle");
    const STATE_LEN: usize = 128 + 256 + 0x700 + 40;
    assert_eq!(bytes.len(), 2 * STATE_LEN + 4);
    bytes[2 * STATE_LEN..].try_into().unwrap()
}

fn load_tagfinal_expected(path: &Path) -> [u8; 16] {
    let bytes = std::fs::read(path).expect("read private tag-final bundle");
    let tail_end = 128 + 0x700 + 0x4000 + 0x5000 + 32;
    assert_eq!(bytes.len(), tail_end + 16);
    bytes[tail_end..].try_into().unwrap()
}

#[test]
fn end_chain_matches_linked_native_outputs() {
    let Some(pretail_root) = std::env::var_os("PERUN_END_PRETAIL_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_END_PRETAIL_DIR unset -- skipping End chain gate");
        return;
    };
    let Some(tail_root) = std::env::var_os("PERUN_END_TAIL_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_END_TAIL_DIR unset -- skipping End chain gate");
        return;
    };
    let Some(round_root) = std::env::var_os("PERUN_END_TAG_ROUND_FLAT_DIR").map(PathBuf::from)
    else {
        eprintln!("PERUN_END_TAG_ROUND_FLAT_DIR unset -- skipping End chain gate");
        return;
    };
    let Some(middle0_root) = std::env::var_os("PERUN_END_TAG_MIDDLE0_FLAT_DIR").map(PathBuf::from)
    else {
        eprintln!("PERUN_END_TAG_MIDDLE0_FLAT_DIR unset -- skipping End chain gate");
        return;
    };
    let Some(final_root) = std::env::var_os("PERUN_END_TAGFINAL_FLAT_DIR").map(PathBuf::from)
    else {
        eprintln!("PERUN_END_TAGFINAL_FLAT_DIR unset -- skipping End chain gate");
        return;
    };

    for case in ["case1", "case2"] {
        let (mut pretail, expected_pretail) =
            load_pretail(&pretail_root.join(format!("{case}.bin")));
        let expected_tail = load_tail_expected(&tail_root.join(format!("{case}.bin")));
        let (expected_a, expected_b) = load_round_expected(&round_root.join(format!("{case}.bin")));
        let initial_tag = load_middle0_tag(&middle0_root.join(format!("{case}.bin")));
        let expected_tag = load_tagfinal_expected(&final_root.join(format!("{case}.bin")));

        let (tail_registers, tail_frame, tail_heap, tail_data) =
            load_tail_boundary(&tail_root.join(format!("{case}.bin")));
        let (tag_registers, tag_xmm, tag_frame, tag_heap, tag_data) =
            load_round_boundary(&round_root.join(format!("{case}.bin")));
        let boundary = EndChainBoundary {
            tail_registers,
            tail_frame,
            tail_heap,
            tail_data,
            tag_registers,
            tag_xmm,
            tag_frame,
            tag_heap,
            tag_data,
            initial_tag,
        };
        let output = transform_end_chain(&mut pretail, &boundary);

        assert!(
            output.pretail_output == expected_pretail,
            "{case}: pre-tail output diverged in chain"
        );
        assert!(
            output.tail_output == expected_tail,
            "{case}: tail output diverged in chain"
        );
        assert!(
            output.tag_chain.round_a == expected_a && output.tag_chain.round_b == expected_b,
            "{case}: tag-round buffers diverged in chain"
        );
        assert!(
            output.tag_chain.tag == expected_tag,
            "{case}: tag-chain tag diverged in chain"
        );
        assert!(output.header == end_header(), "{case}: header mismatch");

        // Full 617-byte assembly vs the native post-End snapshot, when the
        // snapshot corpus is configured (final4 word is the measured
        // boundary input of the assembly).
        if let Some(header_root) = std::env::var_os("PERUN_END_HEADER_DIR").map(PathBuf::from) {
            let Some(final4_root) = std::env::var_os("PERUN_END_FINAL4_DIR").map(PathBuf::from)
            else {
                eprintln!("PERUN_END_FINAL4_DIR unset -- skipping 617-byte assembly assert");
                continue;
            };
            let snapshot =
                std::fs::read(header_root.join(format!("{case}.bin"))).expect("native state");
            assert_eq!(snapshot.len(), 617);
            let final_word = load_final4_word(&final4_root.join(format!("{case}.bin")));
            let assembled =
                assemble_provisioning_state(&output.tail_output, &output.tag_chain.tag, final_word);
            assert!(
                assembled.as_slice() == snapshot.as_slice(),
                "{case}: assembled 617-byte provisioning state diverged"
            );
            eprintln!("{case}: assembled 617-byte provisioning state matched");
        }
    }
    eprintln!("linked End chain: pretail -> tail -> tag-round -> tag chain matched on 2 states");
}

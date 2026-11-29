// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Same-process differential gate for every post-planter genesis boundary.
//! Raw semantic checkpoints and reference CPIMs remain in a private directory.

use perun_adi_core::mixer::body_a;
use perun_adi_core::mixer_bridge::transform_bridge;
use perun_adi_core::mixer_genesis::{
    transform_post_planter, MixerGenesisState, DATA_LEN, DEPOT_LEN, FRAME_LEN, HEAP_LEN,
};
use perun_adi_core::mixer_loop415::transform_loop415;
use perun_adi_core::mixer_loop759::transform_loop759;
use perun_adi_core::mixer_prefix::transform_prefix;
use perun_adi_core::mixer_tail::transform_tail;
use std::path::{Path, PathBuf};

const STATE_LEN: usize = 128 + FRAME_LEN + HEAP_LEN + DEPOT_LEN + DATA_LEN;
const CHECKPOINTS: usize = 6;

fn load_state(bytes: &[u8], checkpoint: usize) -> MixerGenesisState {
    let start = checkpoint * STATE_LEN;
    let bytes = &bytes[start..start + STATE_LEN];
    let mut registers = [0u64; 16];
    for (slot, chunk) in registers.iter_mut().zip(bytes[..128].as_chunks::<8>().0) {
        *slot = u64::from_le_bytes(*chunk);
    }
    let frame_at = 128;
    let heap_at = frame_at + FRAME_LEN;
    let depot_at = heap_at + HEAP_LEN;
    let data_at = depot_at + DEPOT_LEN;
    MixerGenesisState::new(
        registers,
        bytes[frame_at..heap_at].to_vec(),
        bytes[heap_at..depot_at]
            .try_into()
            .expect("176-byte genesis heap"),
        bytes[depot_at..data_at].try_into().expect("192-byte depot"),
        bytes[data_at..].try_into().expect("relocated RW state"),
    )
    .expect("private mixer-genesis frame length")
}

fn assert_same_state(actual: &MixerGenesisState, expected: &MixerGenesisState, label: &str) {
    assert_eq!(actual.registers, expected.registers, "{label}: registers");
    assert_eq!(actual.frame, expected.frame, "{label}: frame");
    assert_eq!(
        actual.heap.as_slice(),
        expected.heap.as_slice(),
        "{label}: heap"
    );
    assert_eq!(
        actual.depot.as_slice(),
        expected.depot.as_slice(),
        "{label}: depot"
    );
    assert_eq!(
        actual.data.as_slice(),
        expected.data.as_slice(),
        "{label}: relocated RW"
    );
}

fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

#[test]
fn five_genesis_circuits_match_same_process_checkpoints_and_feed_the_mixer() {
    let Some(root) = std::env::var_os("PERUN_MIXER_GENESIS_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_MIXER_GENESIS_DIR unset -- skipping the private mixer-genesis gate");
        return;
    };
    let stages = [
        (transform_prefix as fn(&mut MixerGenesisState), "prefix"),
        (transform_loop759, "loop759"),
        (transform_bridge, "bridge"),
        (transform_loop415, "loop415"),
        (transform_tail, "tail"),
    ];
    for case_name in ["case1", "case2"] {
        let bytes = read(&root.join(format!("{case_name}.bin")));
        assert_eq!(bytes.len(), STATE_LEN * CHECKPOINTS);
        let initial = load_state(&bytes, 0);
        let mut state = initial.clone();
        for (index, (transform, stage_name)) in stages.into_iter().enumerate() {
            transform(&mut state);
            let expected = load_state(&bytes, index + 1);
            assert_same_state(&state, &expected, &format!("{case_name}/{stage_name}"));
        }

        let mut chained = initial;
        transform_post_planter(&mut chained);
        assert_same_state(&chained, &state, &format!("{case_name}/combined"));

        let cpim = read(&root.join(format!("{case_name}.cpim.bin")));
        assert_eq!(cpim.len(), 0x114);
        let mut mixer = chained.to_mixer_state();
        let actual = body_a(&mut mixer);
        assert!(
            actual.as_slice() == &cpim[0x18..0xB8],
            "{case_name}: genesis -> ten-round mixer diverged"
        );
    }
    eprintln!(
        "pure-Rust mixer genesis: 2 cases, 5/5 checkpointed stages, complete state parity, 160/160 body-A bytes"
    );
}

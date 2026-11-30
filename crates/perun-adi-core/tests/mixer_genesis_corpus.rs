// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Same-process differential gate for every post-planter genesis boundary.
//! Raw semantic checkpoints and reference CPIMs remain in a private directory.

use perun_adi_core::mixer::body_a;
use perun_adi_core::mixer_bridge::transform_bridge;
use perun_adi_core::mixer_genesis::{
    transform_from_pre_planter, transform_planter, transform_post_planter, MixerGenesisState,
    DATA_LEN, DEPOT_LEN, FRAME_LEN, HEAP_LEN,
};
use perun_adi_core::mixer_loop415::transform_loop415;
use perun_adi_core::mixer_loop759::transform_loop759;
use perun_adi_core::mixer_prefix::transform_prefix;
use perun_adi_core::mixer_tail::transform_tail;
use perun_adi_core::spim::Spim;
use std::path::{Path, PathBuf};

const STATE_LEN: usize = 128 + FRAME_LEN + HEAP_LEN + DEPOT_LEN + DATA_LEN;
const CHECKPOINTS: usize = 6;
// External prologue-call scratch outside the measured post-planter initial-read
// set. The linked gate also requires exact body-A; these bytes are not claimed
// as reconstructed native state.
const UNMODELLED_PROLOGUE_SCRATCH: &[(usize, usize)] = &[
    (0xAF8, 6),
    (0xB08, 0x16),
    (0xB20, 2),
    (0xB28, 2),
    (0x3E58, 6),
    (0x41E1, 5),
    (0x43CC, 2),
    (0x4C08, 4),
    (0x4C98, 8),
    (0x4D04, 4),
    (0x4F98, 4),
];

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
    assert!(
        actual.registers == expected.registers,
        "{label}: registers diverged"
    );
    let different_offsets: Vec<usize> = actual
        .frame
        .iter()
        .zip(&expected.frame)
        .enumerate()
        .filter_map(|(index, (left, right))| (left != right).then_some(index))
        .collect();
    assert!(
        actual.frame == expected.frame,
        "{label}: frame diverged at {} positions; offsets {:x?}",
        different_offsets.len(),
        different_offsets
    );
    assert!(actual.heap == expected.heap, "{label}: heap diverged");
    assert!(actual.depot == expected.depot, "{label}: depot diverged");
    assert!(
        actual.data == expected.data,
        "{label}: relocated RW diverged"
    );
}

fn assert_projected_state(actual: &MixerGenesisState, expected: &MixerGenesisState, label: &str) {
    assert!(
        actual.registers == expected.registers
            && actual.heap == expected.heap
            && actual.depot == expected.depot
            && actual.data == expected.data,
        "{label}: non-frame semantic state diverged"
    );
    let unexpected: Vec<usize> = actual
        .frame
        .iter()
        .zip(&expected.frame)
        .enumerate()
        .filter_map(|(index, (left, right))| (left != right).then_some(index))
        .filter(|index| {
            !UNMODELLED_PROLOGUE_SCRATCH
                .iter()
                .any(|(start, length)| (*start..*start + *length).contains(index))
        })
        .collect();
    assert!(
        unexpected.is_empty(),
        "{label}: downstream-visible frame offsets diverged: {unexpected:x?}"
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

#[test]
fn complete_planter_chains_into_genesis_without_a_post_planter_oracle_state() {
    let Some(root) = std::env::var_os("PERUN_MIXER_GENESIS_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_MIXER_GENESIS_DIR unset -- skipping the private pre-planter gate");
        return;
    };
    if !root.join("case1.pre.bin").exists() {
        eprintln!("no pre-planter states in this corpus -- skipping the linked planter gate");
        return;
    }
    for case_name in ["case1", "case2"] {
        let pre_bytes = read(&root.join(format!("{case_name}.pre.bin")));
        assert_eq!(pre_bytes.len(), STATE_LEN);
        let expected_bytes = read(&root.join(format!("{case_name}.bin")));
        assert_eq!(expected_bytes.len(), STATE_LEN * CHECKPOINTS);
        let spim_bytes = read(&root.join(format!("{case_name}.spim.bin")));
        let spim = Spim::parse(&spim_bytes).expect("valid private SPIM");

        let pre = load_state(&pre_bytes, 0);
        let mut planted = pre.clone();
        transform_planter(&mut planted, &spim);
        let expected_planted = load_state(&expected_bytes, 0);
        assert_projected_state(&planted, &expected_planted, &format!("{case_name}/planter"));

        let mut combined = pre;
        transform_from_pre_planter(&mut combined, &spim);
        let expected_final = load_state(&expected_bytes, CHECKPOINTS - 1);
        assert_projected_state(
            &combined,
            &expected_final,
            &format!("{case_name}/pre-to-mixer"),
        );

        let cpim = read(&root.join(format!("{case_name}.cpim.bin")));
        let mut mixer = combined.to_mixer_state();
        let actual = body_a(&mut mixer);
        assert!(
            actual.as_slice() == &cpim[0x18..0xB8],
            "{case_name}: pre-planter -> planter -> genesis -> mixer diverged"
        );
    }
    eprintln!(
        "pure-Rust linked planter: 2 cases, downstream-visible state parity, 160/160 body-A bytes"
    );
}

#[test]
fn extended_native_matrix_matches_both_rust_paths_and_body_a() {
    let Some(root) = std::env::var_os("PERUN_MIXER_MATRIX_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_MIXER_MATRIX_DIR unset -- skipping the extended mixer matrix");
        return;
    };
    let names = [
        "seq",
        "a5",
        "ff",
        "one",
        "reverse",
        "prng",
        "spim-end2",
        "spim-serial1",
        "spim-prov1",
        "spim-prov2",
    ];
    let mut checked = 0usize;
    for case_name in names {
        let states = read(&root.join(format!("{case_name}.bin")));
        assert_eq!(states.len(), 3 * STATE_LEN, "{case_name}: state count");
        let spim_bytes = read(&root.join(format!("{case_name}.spim.bin")));
        let spim = Spim::parse(&spim_bytes).expect("valid matrix SPIM");
        let expected_final = load_state(&states, 2);

        let mut post = load_state(&states, 1);
        transform_post_planter(&mut post);
        assert_same_state(&post, &expected_final, &format!("{case_name}/post-planter"));

        let mut combined = load_state(&states, 0);
        transform_from_pre_planter(&mut combined, &spim);
        assert_projected_state(
            &combined,
            &expected_final,
            &format!("{case_name}/pre-planter"),
        );

        let cpim = read(&root.join(format!("{case_name}.cpim.bin")));
        assert_eq!(cpim.len(), 0x114);
        let mut mixer = combined.to_mixer_state();
        let actual = body_a(&mut mixer);
        assert!(
            actual.as_slice() == &cpim[0x18..0xB8],
            "{case_name}: extended-matrix body-A diverged"
        );
        checked += 1;
    }
    assert_eq!(checked, 10);
    eprintln!(
        "pure-Rust extended mixer matrix: {checked} cases, both paths, 160/160 body-A bytes each"
    );
}

#[test]
fn extreme_arena_matrix_matches_native_state_and_body_a() {
    let Some(root) = std::env::var_os("PERUN_MIXER_ARENA_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_MIXER_ARENA_DIR unset -- skipping the extreme arena matrix");
        return;
    };
    let mut checked = 0usize;
    for case_name in ["arena-zero", "arena-ff", "arena-prng"] {
        let states = read(&root.join(format!("{case_name}.bin")));
        assert_eq!(states.len(), 2 * STATE_LEN);
        let spim_bytes = read(&root.join(format!("{case_name}.spim.bin")));
        let spim = Spim::parse(&spim_bytes).expect("structurally valid arena variant");
        let expected_final = load_state(&states, 1);
        let mut combined = load_state(&states, 0);
        transform_from_pre_planter(&mut combined, &spim);
        assert_projected_state(&combined, &expected_final, case_name);

        let mut expected_mixer = expected_final.to_mixer_state();
        let expected = body_a(&mut expected_mixer);
        let mut actual_mixer = combined.to_mixer_state();
        let actual = body_a(&mut actual_mixer);
        assert_eq!(actual, expected, "{case_name}: body-A diverged");
        checked += 1;
    }
    assert_eq!(checked, 3);
    eprintln!("pure-Rust extreme arena matrix: {checked} cases, 160/160 body-A bytes each");
}

// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Independent warm-source and direct-copy generation from explicit End semantics.
//!
//! [`WarmSourceState`] starts at the first measured producer store. Its own
//! genesis from earlier provisioning stages remains a separate boundary. The
//! arithmetic uses no Apple image, capture read, native subprocess or expected
//! output. Source and tail workspaces are never read by the measured generator.

pub use crate::warm_source_core::{
    generate_warm_direct_copy, generate_warm_source, InvalidWarmSourceFrame, WarmSourceState,
    DIRECT_FULL_ROUNDS, DIRECT_TAIL_LEN, FRAME_LEN, FULL_ROUNDS, OUTPUT_LEN, PTM_LEN,
    RW_WORD_COUNT, TAIL_LEN,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::warm_source_core::{direct_prefix_for_test, final_round_for_test, round_for_test};
    use std::path::PathBuf;

    const HEADER_LEN: usize = RW_WORD_COUNT * 8 + PTM_LEN;
    const STATE_LEN: usize = 128 + FRAME_LEN + OUTPUT_LEN + TAIL_LEN;
    const SOURCE_CHECKPOINTS: usize = FULL_ROUNDS + 2;
    const DIRECT_CHECKPOINTS: usize = DIRECT_FULL_ROUNDS + 2;
    const DIRECT_TAIL_WRITES: [usize; 13] = [0, 1, 2, 3, 4, 6, 7, 8, 10, 12, 13, 14, 15];

    fn registers(bytes: &[u8]) -> [u64; 16] {
        let mut out = [0u64; 16];
        for (index, slot) in out.iter_mut().enumerate() {
            let at = index * 8;
            *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        }
        out
    }

    fn state_at(bytes: &[u8], index: usize, checkpoints: usize, direct: bool) -> WarmSourceState {
        let expected_len =
            HEADER_LEN + checkpoints * STATE_LEN + if direct { OUTPUT_LEN } else { 0 };
        assert_eq!(bytes.len(), expected_len);
        let mut rw = [0u64; RW_WORD_COUNT];
        for (index, slot) in rw.iter_mut().enumerate() {
            let at = index * 8;
            *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        }
        let ptm = bytes[RW_WORD_COUNT * 8..HEADER_LEN].try_into().unwrap();
        let at = HEADER_LEN + index * STATE_LEN;
        let state = &bytes[at..at + STATE_LEN];
        let mut out = WarmSourceState::new(
            registers(state),
            state[128..128 + FRAME_LEN].to_vec(),
            rw,
            ptm,
        )
        .unwrap();
        out.source = state[128 + FRAME_LEN..128 + FRAME_LEN + OUTPUT_LEN]
            .try_into()
            .unwrap();
        out.tail = state[128 + FRAME_LEN + OUTPUT_LEN..].try_into().unwrap();
        out
    }

    fn assert_state(
        actual: &WarmSourceState,
        expected: &WarmSourceState,
        case: &str,
        round: usize,
    ) {
        assert!(
            actual.registers == expected.registers,
            "{case}: round {round} GP mismatch"
        );
        assert!(
            actual.frame == expected.frame,
            "{case}: round {round} frame mismatch"
        );
        assert!(
            actual.source == expected.source,
            "{case}: round {round} source mismatch"
        );
        assert!(
            actual.tail == expected.tail,
            "{case}: round {round} tail mismatch"
        );
    }

    fn assert_direct_window(state: &WarmSourceState, expected: &[u8], case: &str) {
        assert_eq!(expected.len(), OUTPUT_LEN);
        assert!(state.source[DIRECT_TAIL_LEN..] == expected[..OUTPUT_LEN - DIRECT_TAIL_LEN]);
        assert!(state.tail[..DIRECT_TAIL_LEN] == expected[OUTPUT_LEN - DIRECT_TAIL_LEN..]);
        assert!(
            state.source.len() == OUTPUT_LEN,
            "{case}: source length mismatch"
        );
    }

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(
            WarmSourceState::new([0; 16], vec![0; 15], [0; RW_WORD_COUNT], [0; PTM_LEN],).is_err()
        );
    }

    #[test]
    fn complete_native_source_checkpoint_chains_and_zero_workspace_match() {
        let Some(root) = std::env::var_os("PERUN_WARM_SOURCE_DIR").map(PathBuf::from) else {
            eprintln!("PERUN_WARM_SOURCE_DIR unset -- skipping warm-source checkpoint gate");
            return;
        };
        for case in ["case1", "case2"] {
            let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
            let initial = state_at(&bytes, 0, SOURCE_CHECKPOINTS, false);
            let mut chained = initial.clone();
            for round in 0..=FULL_ROUNDS {
                if round < FULL_ROUNDS {
                    round_for_test(&mut chained);
                } else {
                    final_round_for_test(&mut chained);
                }
                let expected = state_at(&bytes, round + 1, SOURCE_CHECKPOINTS, false);
                assert_state(&chained, &expected, case, round);
            }

            let mut zero_workspace = initial;
            zero_workspace.source = [0; OUTPUT_LEN];
            let output = generate_warm_source(&mut zero_workspace);
            let expected = state_at(&bytes, FULL_ROUNDS + 1, SOURCE_CHECKPOINTS, false);
            assert_state(&zero_workspace, &expected, case, FULL_ROUNDS);
            assert!(
                output == expected.source,
                "{case}: returned source mismatch"
            );
        }
        eprintln!("warm source: 2 lineages, 25 checkpoints each, zero-workspace final parity");
    }

    #[test]
    fn complete_native_direct_checkpoint_chains_and_zero_workspace_match() {
        let Some(root) = std::env::var_os("PERUN_WARM_DIRECT_DIR").map(PathBuf::from) else {
            eprintln!("PERUN_WARM_DIRECT_DIR unset -- skipping warm direct-copy checkpoint gate");
            return;
        };
        for case in ["case1", "case2"] {
            let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
            let initial = state_at(&bytes, 0, DIRECT_CHECKPOINTS, true);
            let mut chained = initial.clone();
            for round in 0..=DIRECT_FULL_ROUNDS {
                if round < DIRECT_FULL_ROUNDS {
                    round_for_test(&mut chained);
                } else {
                    direct_prefix_for_test(&mut chained);
                }
                let expected = state_at(&bytes, round + 1, DIRECT_CHECKPOINTS, true);
                assert_state(&chained, &expected, case, round);
            }
            let native_direct_at = HEADER_LEN + DIRECT_CHECKPOINTS * STATE_LEN;
            let native_direct = &bytes[native_direct_at..];
            assert_eq!(native_direct.len(), OUTPUT_LEN);
            assert_direct_window(&chained, native_direct, case);

            let mut zero_workspace = initial;
            zero_workspace.source = [0; OUTPUT_LEN];
            zero_workspace.tail = [0; TAIL_LEN];
            let output = generate_warm_direct_copy(&mut zero_workspace);
            let expected = state_at(&bytes, DIRECT_FULL_ROUNDS + 1, DIRECT_CHECKPOINTS, true);
            assert!(
                zero_workspace.registers == expected.registers,
                "{case}: direct GP mismatch"
            );
            assert!(
                zero_workspace.frame == expected.frame,
                "{case}: direct frame mismatch"
            );
            assert!(
                zero_workspace.source == expected.source,
                "{case}: direct source mismatch"
            );
            for index in DIRECT_TAIL_WRITES {
                assert!(
                    zero_workspace.tail[index] == expected.tail[index],
                    "{case}: tail write {index} mismatch"
                );
            }
            assert!(output == native_direct, "{case}: direct output mismatch");
        }
        eprintln!(
            "warm direct copy: 2 lineages, 26 checkpoints each, zero-workspace native-copy parity"
        );
    }
}

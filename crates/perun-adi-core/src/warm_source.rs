// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Independent 384-byte warm-source generation from explicit End semantics.
//!
//! [`WarmSourceState`] starts at the first measured producer store. Its own
//! genesis from earlier provisioning stages remains a separate boundary. The
//! arithmetic uses no Apple image, capture read, native subprocess or expected
//! output. The source workspace is never read and is completely overwritten.

pub use crate::warm_source_core::{
    generate_warm_source, InvalidWarmSourceFrame, WarmSourceState, FRAME_LEN, FULL_ROUNDS,
    OUTPUT_LEN, PTM_LEN, RW_WORD_COUNT,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::warm_source_core::{final_round_for_test, round_for_test};
    use std::path::PathBuf;

    const CHECKPOINTS: usize = FULL_ROUNDS + 2;
    const HEADER_LEN: usize = RW_WORD_COUNT * 8 + PTM_LEN;
    const STATE_LEN: usize = 128 + FRAME_LEN + OUTPUT_LEN;
    const BUNDLE_LEN: usize = HEADER_LEN + CHECKPOINTS * STATE_LEN;

    fn registers(bytes: &[u8]) -> [u64; 16] {
        let mut out = [0u64; 16];
        for (index, slot) in out.iter_mut().enumerate() {
            let at = index * 8;
            *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        }
        out
    }

    fn state_at(bytes: &[u8], index: usize) -> WarmSourceState {
        assert_eq!(bytes.len(), BUNDLE_LEN);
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
        out.source = state[128 + FRAME_LEN..].try_into().unwrap();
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
    }

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(
            WarmSourceState::new([0; 16], vec![0; 15], [0; RW_WORD_COUNT], [0; PTM_LEN],).is_err()
        );
    }

    #[test]
    fn complete_native_checkpoint_chains_and_zero_workspace_match() {
        let Some(root) = std::env::var_os("PERUN_WARM_SOURCE_DIR").map(PathBuf::from) else {
            eprintln!("PERUN_WARM_SOURCE_DIR unset -- skipping warm-source checkpoint gate");
            return;
        };
        for case in ["case1", "case2"] {
            let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
            let initial = state_at(&bytes, 0);
            let mut chained = initial.clone();
            for round in 0..=FULL_ROUNDS {
                if round < FULL_ROUNDS {
                    round_for_test(&mut chained);
                } else {
                    final_round_for_test(&mut chained);
                }
                let expected = state_at(&bytes, round + 1);
                assert_state(&chained, &expected, case, round);
            }

            let mut zero_workspace = initial;
            zero_workspace.source = [0; OUTPUT_LEN];
            let output = generate_warm_source(&mut zero_workspace);
            let expected = state_at(&bytes, FULL_ROUNDS + 1);
            assert_state(&zero_workspace, &expected, case, FULL_ROUNDS);
            assert!(
                output == expected.source,
                "{case}: returned source mismatch"
            );
        }
        eprintln!("warm source: 2 lineages, 25 checkpoints each, zero-workspace final parity");
    }
}

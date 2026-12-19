// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Three independent Start source-32 stages over explicit semantic boundaries.
//!
//! The measured source buffer is linked across the stages, but the native gaps
//! that establish each stage's GP/frame state remain separate work. No Apple
//! image, capture read or native subprocess is used by these arithmetic cores.

pub use crate::warm_source32_final_core::transform_source32_final;
pub use crate::warm_source32_initial_core::transform_source32_initial;
pub use crate::warm_source32_two_pass_core::transform_source32_two_pass;

pub const FRAME_LEN: usize = 0x4500;
pub const LOW_HEAP_LEN: usize = 0x200;
pub const HIGH_HEAP_LEN: usize = 0x2800;
pub const RW_WORD_COUNT: usize = 5;
pub const SOURCE32_LEN: usize = 32;

/// Semantic state consumed and produced by each measured source-32 stage.
#[derive(Clone)]
pub struct WarmSource32State {
    pub registers: [u64; 16],
    pub frame: Vec<u8>,
    pub low_heap: [u8; LOW_HEAP_LEN],
    pub high_heap: [u8; HIGH_HEAP_LEN],
    pub rw: [u64; RW_WORD_COUNT],
    pub source: [u8; SOURCE32_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidWarmSource32Frame;

impl core::fmt::Display for InvalidWarmSource32Frame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "source-32 frame must be exactly {FRAME_LEN} bytes")
    }
}

impl std::error::Error for InvalidWarmSource32Frame {}

/// Execute all three measured stages and return the independent 32-byte field.
/// GP/frame/RW boundaries stay explicit; only the computed source is linked.
pub fn generate_warm_source32(
    initial: &mut WarmSource32State,
    two_pass: &mut WarmSource32State,
    final_state: &mut WarmSource32State,
) -> [u8; SOURCE32_LEN] {
    let first = transform_source32_initial(initial);
    two_pass.source = first;
    let second = transform_source32_two_pass(two_pass);
    final_state.source = second;
    transform_source32_final(final_state)
}

impl WarmSource32State {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        low_heap: [u8; LOW_HEAP_LEN],
        high_heap: [u8; HIGH_HEAP_LEN],
        rw: [u64; RW_WORD_COUNT],
        source: [u8; SOURCE32_LEN],
    ) -> Result<Self, InvalidWarmSource32Frame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidWarmSource32Frame);
        }
        Ok(Self {
            registers,
            frame,
            low_heap,
            high_heap,
            rw,
            source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    const STATE_LEN: usize =
        128 + FRAME_LEN + LOW_HEAP_LEN + HIGH_HEAP_LEN + RW_WORD_COUNT * 8 + SOURCE32_LEN;

    fn parse(bytes: &[u8]) -> WarmSource32State {
        assert_eq!(bytes.len(), STATE_LEN);
        let mut registers = [0u64; 16];
        for (index, slot) in registers.iter_mut().enumerate() {
            let at = index * 8;
            *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        }
        let mut at = 128;
        let frame = bytes[at..at + FRAME_LEN].to_vec();
        at += FRAME_LEN;
        let low_heap = bytes[at..at + LOW_HEAP_LEN].try_into().unwrap();
        at += LOW_HEAP_LEN;
        let high_heap = bytes[at..at + HIGH_HEAP_LEN].try_into().unwrap();
        at += HIGH_HEAP_LEN;
        let mut rw = [0u64; RW_WORD_COUNT];
        for slot in &mut rw {
            *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
            at += 8;
        }
        let source = bytes[at..at + SOURCE32_LEN].try_into().unwrap();
        WarmSource32State {
            registers,
            frame,
            low_heap,
            high_heap,
            rw,
            source,
        }
    }

    fn load_pair(root: &Path, case: &str, stage: &str) -> (WarmSource32State, WarmSource32State) {
        let bytes = std::fs::read(root.join(format!("{case}-{stage}.bin"))).unwrap();
        assert_eq!(bytes.len(), 2 * STATE_LEN);
        (parse(&bytes[..STATE_LEN]), parse(&bytes[STATE_LEN..]))
    }

    fn assert_state(
        actual: &WarmSource32State,
        expected: &WarmSource32State,
        case: &str,
        stage: &str,
    ) {
        assert!(
            actual.registers == expected.registers,
            "{case}/{stage}: GP mismatch"
        );
        assert!(
            actual.frame == expected.frame,
            "{case}/{stage}: frame mismatch"
        );
        assert!(
            actual.low_heap == expected.low_heap,
            "{case}/{stage}: low heap mismatch"
        );
        assert!(
            actual.high_heap == expected.high_heap,
            "{case}/{stage}: high heap mismatch"
        );
        assert!(actual.rw == expected.rw, "{case}/{stage}: RW mismatch");
        assert!(
            actual.source == expected.source,
            "{case}/{stage}: source mismatch"
        );
    }

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(WarmSource32State::new(
            [0; 16],
            vec![0; 15],
            [0; LOW_HEAP_LEN],
            [0; HIGH_HEAP_LEN],
            [0; RW_WORD_COUNT],
            [0; SOURCE32_LEN],
        )
        .is_err());
    }

    #[test]
    fn all_three_stages_match_native_checkpoints_and_link_the_source() {
        let Some(root) = std::env::var_os("PERUN_WARM_SOURCE32_DIR").map(PathBuf::from) else {
            eprintln!("PERUN_WARM_SOURCE32_DIR unset -- skipping source-32 stage gate");
            return;
        };
        for case in ["case1", "case2"] {
            let (mut initial, expected_initial) = load_pair(&root, case, "initial");
            initial.source = [0; SOURCE32_LEN];
            let initial_output = transform_source32_initial(&mut initial);
            assert_state(&initial, &expected_initial, case, "initial");
            assert!(initial_output == expected_initial.source);

            let (two_input, expected_two) = load_pair(&root, case, "two_pass");
            assert!(
                initial_output == two_input.source,
                "{case}: initial/two-pass source boundary"
            );
            let mut two = two_input;
            let two_output = transform_source32_two_pass(&mut two);
            assert_state(&two, &expected_two, case, "two_pass");
            assert!(two_output == expected_two.source);

            let (final_input, expected_final) = load_pair(&root, case, "final");
            assert!(
                two_output == final_input.source,
                "{case}: two-pass/final source boundary"
            );
            let mut final_state = final_input;
            let final_output = transform_source32_final(&mut final_state);
            assert_state(&final_state, &expected_final, case, "final");
            assert!(final_output == expected_final.source);
        }
        eprintln!("Start source32: 3 stages, 2 lineages, full checkpoints and linked source");
    }
}

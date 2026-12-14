// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Complete 149-instruction producer of the 32-byte digest zone.
//!
//! The circuit starts at `0xFBDDE`, executes all 32 byte stores through
//! `0xFC15F`, and stops before `0xFC162`. It uses no static lookup pages,
//! Apple image, capture read or native subprocess.

pub use crate::digest_stage_core::transform_digest_stage;

pub const FRAME_LEN: usize = 0x6000;
pub const DEPOT_ADDRESS: u64 = 0x7ffff780f300;
pub const DEPOT_LEN: usize = 192;
pub const DIGEST_LEN: usize = 32;

/// Generate body A, install its complete depot at the digest-stage boundary,
/// and execute all 32 digest stores. Digest-stage GP/frame genesis remains an
/// explicit semantic input; no captured depot or store-time tape is consumed.
pub fn generate_body_and_digest(
    mixer: &mut crate::mixer::MixerState,
    stage: &mut DigestStageState,
) -> ([u8; 160], [u8; DIGEST_LEN]) {
    let body = crate::mixer::body_a(mixer);
    stage.depot = mixer.depot;
    let digest = transform_digest_stage(stage);
    (body, digest)
}

/// Compact entry ABI for callers that have the eight digest channel words.
/// Every other stage register/frame byte is initialized to zero.
pub fn generate_body_and_digest_from_inputs(
    mixer: &mut crate::mixer::MixerState,
    inputs: &crate::digest::DigestInputs,
    rbp: u64,
) -> ([u8; 160], [u8; DIGEST_LEN]) {
    let mut stage = DigestStageState::from_digest_inputs(inputs, rbp);
    generate_body_and_digest(mixer, &mut stage)
}

#[derive(Clone)]
pub struct DigestStageState {
    pub registers: [u64; 16],
    pub frame: Vec<u8>,
    pub depot: [u8; DEPOT_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidDigestStageFrame;

impl core::fmt::Display for InvalidDigestStageFrame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "digest-stage frame must be exactly {FRAME_LEN} bytes")
    }
}

impl std::error::Error for InvalidDigestStageFrame {}

impl DigestStageState {
    /// Construct the complete stage state from the eight digest channel words.
    /// RBP controls only frame geometry. The depot starts empty and is normally
    /// replaced by `generate_body_and_digest`; unrelated GP/frame bytes are zero.
    pub fn from_digest_inputs(inputs: &crate::digest::DigestInputs, rbp: u64) -> Self {
        fn store(frame: &mut [u8], displacement: usize, value: u64) {
            let at = 0x5000 - displacement;
            frame[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        let mut registers = [0u64; 16];
        registers[2] = u64::from(inputs.a0);
        registers[3] = u64::from(inputs.a4);
        registers[6] = rbp;
        registers[8] = u64::from(inputs.bc);
        registers[14] = u64::from(inputs.ac);
        let mut frame = vec![0; FRAME_LEN];
        let encoded_depot = DEPOT_ADDRESS
            .wrapping_add(0xa5)
            .wrapping_sub(0xa879_896b_fa03_9870);
        store(&mut frame, 0x368, encoded_depot);
        store(&mut frame, 0xc0, u64::from(inputs.a8));
        store(&mut frame, 0xb8, u64::from(inputs.b0));
        store(&mut frame, 0x68, u64::from(inputs.b8));
        store(&mut frame, 0x40, u64::from(inputs.b4));
        Self {
            registers,
            frame,
            depot: [0; DEPOT_LEN],
        }
    }

    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        depot: [u8; DEPOT_LEN],
    ) -> Result<Self, InvalidDigestStageFrame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidDigestStageFrame);
        }
        Ok(Self {
            registers,
            frame,
            depot,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::DigestInputs;
    use crate::mixer::MixerState;
    use std::path::{Path, PathBuf};

    const STATE_LEN: usize = 128 + FRAME_LEN + DEPOT_LEN;
    const MIXER_STATE_LEN: usize = 128 + FRAME_LEN + 0xa0;

    fn registers(bytes: &[u8]) -> [u64; 16] {
        let mut result = [0u64; 16];
        for (slot, chunk) in result.iter_mut().zip(bytes[..128].as_chunks::<8>().0) {
            *slot = u64::from_le_bytes(*chunk);
        }
        result
    }

    fn parse(bytes: &[u8]) -> DigestStageState {
        assert_eq!(bytes.len(), STATE_LEN);
        DigestStageState {
            registers: registers(bytes),
            frame: bytes[128..128 + FRAME_LEN].to_vec(),
            depot: bytes[128 + FRAME_LEN..].try_into().unwrap(),
        }
    }

    fn load_pair(root: &Path, case: &str) -> (DigestStageState, DigestStageState) {
        let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
        assert_eq!(bytes.len(), 2 * STATE_LEN);
        (parse(&bytes[..STATE_LEN]), parse(&bytes[STATE_LEN..]))
    }

    fn load_mixer(root: &Path, case: &str) -> MixerState {
        let bytes = std::fs::read(root.join(format!("{case}.mixer.bin"))).unwrap();
        assert_eq!(bytes.len(), MIXER_STATE_LEN);
        MixerState::new(
            registers(&bytes),
            bytes[128..128 + FRAME_LEN].to_vec(),
            bytes[128 + FRAME_LEN..].try_into().unwrap(),
        )
        .unwrap()
    }

    fn assert_state(actual: &DigestStageState, expected: &DigestStageState, case: &str) {
        assert!(
            actual.registers == expected.registers,
            "{case}: GP mismatch"
        );
        assert!(actual.frame == expected.frame, "{case}: frame mismatch");
        assert!(actual.depot == expected.depot, "{case}: depot mismatch");
    }

    fn native_digest_inputs(state: &DigestStageState) -> DigestInputs {
        let word = |displacement: usize| {
            let at = 0x5000 - displacement;
            u64::from_le_bytes(state.frame[at..at + 8].try_into().unwrap()) as u32
        };
        DigestInputs {
            a0: state.registers[2] as u32,
            a4: state.registers[3] as u32,
            a8: word(0xc0),
            ac: state.registers[14] as u32,
            b0: word(0xb8),
            b4: word(0x40),
            b8: word(0x68),
            bc: state.registers[8] as u32,
        }
    }

    #[test]
    fn canonical_inputs_match_the_compact_digest_formula() {
        let inputs = DigestInputs {
            a0: 0x0102_0304,
            a4: 0x1111_1111,
            a8: 0x1212_1212,
            ac: 0x1313_1313,
            b0: 0x1414_1414,
            b4: 0x1515_1515,
            b8: 0x1616_1616,
            bc: 0x1717_1717,
        };
        let mut state = DigestStageState::from_digest_inputs(&inputs, 0x7fff_ffff_8000);
        let actual = transform_digest_stage(&mut state);
        assert_eq!(actual, crate::digest::generate_digest(&inputs));
    }

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(DigestStageState::new([0; 16], vec![0; 15], [0; DEPOT_LEN]).is_err());
    }

    #[test]
    fn generated_body_a_depot_feeds_all_32_digest_stores() {
        let Some(root) = std::env::var_os("PERUN_DIGEST_STAGE_DIR").map(PathBuf::from) else {
            eprintln!("PERUN_DIGEST_STAGE_DIR unset -- skipping digest-stage gate");
            return;
        };
        for case in ["case1", "case2"] {
            let cpim = std::fs::read(root.join(format!("{case}.cpim.bin"))).unwrap();
            assert_eq!(cpim.len(), 0x114);
            let mut mixer = load_mixer(&root, case);
            let (mut state, expected) = load_pair(&root, case);
            let inputs = native_digest_inputs(&state);
            let rbp = state.registers[6];
            let canonical = DigestStageState::from_digest_inputs(&inputs, rbp);
            for index in [2usize, 3, 8, 14] {
                assert_eq!(
                    canonical.registers[index], state.registers[index],
                    "{case}: compact digest GP[{index}] boundary"
                );
            }
            for (displacement, width) in [(0x368usize, 8usize), (0xc0, 16), (0x68, 8), (0x40, 8)] {
                let at = 0x5000 - displacement;
                assert!(
                    canonical.frame[at..at + width] == state.frame[at..at + width],
                    "{case}: compact digest frame boundary at {displacement:#x}"
                );
            }
            let native_depot = state.depot;
            state.depot = [0; DEPOT_LEN];
            let (body, digest) = generate_body_and_digest(&mut mixer, &mut state);
            assert!(
                native_depot[..0xa0] == body,
                "{case}: generated body-A/native digest-input depot boundary"
            );
            assert_eq!(&native_depot[0xa0..], &[0; 0x20]);
            assert!(
                body.as_slice() == &cpim[0x18..0xb8],
                "{case}: body-A mismatch"
            );
            assert_state(&state, &expected, case);
            assert!(digest == expected.depot[0xa0..0xc0]);
            assert!(
                digest.as_slice() == &cpim[0xb8..0xd8],
                "{case}: digest mismatch"
            );

            let mut compact_mixer = load_mixer(&root, case);
            let (compact_body, compact_digest) =
                generate_body_and_digest_from_inputs(&mut compact_mixer, &inputs, rbp);
            assert!(compact_body == body, "{case}: compact body-A mismatch");
            assert!(
                compact_digest == digest,
                "{case}: compact digest ABI mismatch"
            );
        }
        eprintln!(
            "digest stage: 2 lineages, generated body-A depot, 32/32 stores and full checkpoints"
        );
    }
}

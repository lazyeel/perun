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
        }
        eprintln!(
            "digest stage: 2 lineages, generated body-A depot, 32/32 stores and full checkpoints"
        );
    }
}

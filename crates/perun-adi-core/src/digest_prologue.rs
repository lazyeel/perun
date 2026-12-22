// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Digest prologue: derive the eight digest channel words from the
//! post-body-A mixer state instead of taking them as an explicit bundle.
//!
//! The lifted segment runs from the tenth mixer-round entry (record
//! 22914 of the unified digest traces; the native round diverges into
//! the prologue during its first 321 instructions) to the digest-stage
//! entry at `0xFBDDE`. Its input is the mixer registers/frame/depot
//! after nine complete rounds. The 200-byte aux heap buffer at
//! `0x7ffff78c2100` is segment-local scratch (fully written before any
//! read, as the transpiler census proves), so it starts zeroed. No
//! Apple image, capture read or native subprocess is used.

use crate::digest::DigestInputs;
use crate::mixer::MixerState;

pub use crate::digest_prologue_core::{
    transform_digest_prologue, DigestPrologueState, InvalidDigestPrologueFrame,
};

/// Length of the aux heap buffer read/written by the prologue.
pub const AUX_LEN: usize = 200;

/// Extract the eight digest channel words from a prologue-final state
/// (the same slots the digest-stage ABI consumes).
pub fn digest_inputs(state: &DigestPrologueState) -> DigestInputs {
    fn word(frame: &[u8], displacement: usize) -> u32 {
        let at = 0x5000 - displacement;
        u64::from_le_bytes(frame[at..at + 8].try_into().unwrap()) as u32
    }
    DigestInputs {
        a0: state.registers[2] as u32,
        a4: state.registers[3] as u32,
        a8: word(&state.frame, 0xc0),
        ac: state.registers[14] as u32,
        b0: word(&state.frame, 0xb8),
        b4: word(&state.frame, 0x40),
        b8: word(&state.frame, 0x68),
        bc: state.registers[8] as u32,
    }
}

/// Build the prologue entry state from a nine-round mixer state. The aux
/// buffer is segment-local scratch and starts zeroed. RSP is restored to
/// its measured layout offset `RBP-0x44d0` (constant across both digest
/// lineages): the canonical cold genesis zeroes RSP, but the prologue
/// setup derives a stack pointer (R8) from it before any write.
pub fn prologue_state_from_mixer(mixer: &MixerState) -> DigestPrologueState {
    let mut registers = mixer.registers;
    registers[7] = registers[6].wrapping_sub(0x44d0);
    DigestPrologueState {
        registers,
        frame: mixer.frame.clone(),
        depot: mixer.depot,
        aux: [0; AUX_LEN],
    }
}

/// Run the prologue over a nine-round mixer state and return the final
/// state (digest channel words plus the completed depot).
pub fn run_prologue(mixer: &MixerState) -> DigestPrologueState {
    let mut state = prologue_state_from_mixer(mixer);
    transform_digest_prologue(&mut state);
    state
}

/// Run the prologue over a nine-round mixer state and return the eight
/// digest channel words for the digest stage.
pub fn digest_inputs_after_nine_rounds(mixer: &MixerState) -> DigestInputs {
    digest_inputs(&run_prologue(mixer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(DigestPrologueState::new([0; 16], vec![0; 15], [0; 192], [0; AUX_LEN]).is_err());
    }

    #[test]
    fn digest_inputs_extract_the_abi_slots() {
        let mut state =
            DigestPrologueState::new([0; 16], vec![0; 0x6000], [0; 192], [0; AUX_LEN]).unwrap();
        state.registers[2] = 0x1_0000_0001;
        state.registers[3] = 0x2_0000_0002;
        state.registers[8] = 0x3_0000_0003;
        state.registers[14] = 0x4_0000_0004;
        let put = |frame: &mut [u8], displacement: usize, value: u64| {
            let at = 0x5000 - displacement;
            frame[at..at + 8].copy_from_slice(&value.to_le_bytes());
        };
        put(&mut state.frame, 0xc0, 0x5_0000_0005);
        put(&mut state.frame, 0xb8, 0x6_0000_0006);
        put(&mut state.frame, 0x40, 0x7_0000_0007);
        put(&mut state.frame, 0x68, 0x8_0000_0008);
        let inputs = digest_inputs(&state);
        assert_eq!(
            inputs,
            DigestInputs {
                a0: 1,
                a4: 2,
                a8: 5,
                ac: 4,
                b0: 6,
                b4: 7,
                b8: 8,
                bc: 3,
            }
        );
    }
}

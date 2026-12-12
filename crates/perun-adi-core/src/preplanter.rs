// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Genesis of the 52 pre-planter frame bytes read by the measured Start chain.
//!
//! The remaining frame bytes are semantically inert for that chain and may stay
//! zero. Six small stores are reconstructed from entropy and an explicit memory
//! layout; no native frame, Apple image, Bionic executable or subprocess is
//! consulted. Pointer values are layout inputs because allocator and relocation
//! addresses are not universal secrets.

use crate::cold_heap::COLD_HEAP_LEN;
use crate::mixer_genesis::MixerGenesisState;
use crate::session::{session16_from_entropy, ENTROPY_LEN};

/// Number of initial pre-planter frame bytes consumed before any write by the
/// complete measured pre-planter→first-mixer path.
pub const REQUIRED_FRAME_LEN: usize = 52;
/// Frame-base-relative segments initialized by [`apply_frame_genesis`].
pub const REQUIRED_FRAME_SEGMENTS: &[(usize, usize)] = &[
    (0x0b30, 0x10),
    (0x49b0, 0x08),
    (0x4890, 0x04),
    (0x4200, 0x08),
    (0x3e28, 0x08),
    (0x4e98, 0x08),
];

/// Relocated addresses used as opaque values by the measured arithmetic.
/// They select no host call and do not load or execute a native library.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PrePlanterLayout {
    pub cold_heap_address: u64,
    pub malloc_entry: u64,
}

impl PrePlanterLayout {
    /// Canonical no-ASLR Android development layout. Other lineages can supply
    /// their own addresses without changing the frame-generation algorithm.
    pub const CANONICAL_ANDROID: Self = Self {
        cold_heap_address: 0x7fff_f78a_22a0,
        malloc_entry: 0x7fff_f7b7_6630,
    };
}

fn store_frame(frame: &mut [u8], displacement: usize, bytes: &[u8]) {
    let offset = 0x5000usize
        .checked_sub(displacement)
        .expect("pre-planter displacement is inside the frame");
    frame[offset..offset + bytes.len()].copy_from_slice(bytes);
}

/// Initialize every required pre-planter frame byte in an existing semantic
/// state. The state's RBP supplies the frame geometry; all unrelated bytes are
/// preserved exactly.
pub fn apply_frame_genesis(
    state: &mut MixerGenesisState,
    entropy: &[u8; ENTROPY_LEN],
    layout: PrePlanterLayout,
) {
    let rbp = state.registers[6];
    let session_address = rbp.wrapping_sub(0x44d0);
    let session = session16_from_entropy(*entropy);
    store_frame(&mut state.frame, 0x44d0, &session);

    // At the allocation site the size argument is 0xA0. The other scalar is
    // formed with an opcode immediate differing by 0x78324AC5; it is not a
    // captured random word.
    let allocation_word = (COLD_HEAP_LEN as u32).wrapping_add(0x7832_4ac5);
    store_frame(
        &mut state.frame,
        0x650,
        &u64::from(allocation_word).to_le_bytes(),
    );
    store_frame(&mut state.frame, 0x770, &0x03d7_fb3au32.to_le_bytes());
    store_frame(&mut state.frame, 0xe00, &session_address.to_le_bytes());
    store_frame(
        &mut state.frame,
        0x11d8,
        &layout.cold_heap_address.to_le_bytes(),
    );
    store_frame(
        &mut state.frame,
        0x168,
        &layout.malloc_entry.to_le_bytes(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mixer_genesis::{DATA_LEN, DEPOT_LEN, FRAME_LEN, HEAP_LEN};

    #[test]
    fn genesis_covers_exactly_the_measured_segments() {
        assert_eq!(
            REQUIRED_FRAME_SEGMENTS
                .iter()
                .map(|(_, length)| *length)
                .sum::<usize>(),
            REQUIRED_FRAME_LEN
        );
        let rbp = 0x7fff_ffff_8ec0;
        let mut registers = [0u64; 16];
        registers[6] = rbp;
        let mut state = MixerGenesisState::new(
            registers,
            vec![0; FRAME_LEN],
            [0; HEAP_LEN],
            [0; DEPOT_LEN],
            [0; DATA_LEN],
        )
        .unwrap();
        let entropy = [0xa5; ENTROPY_LEN];
        apply_frame_genesis(&mut state, &entropy, PrePlanterLayout::CANONICAL_ANDROID);
        for (index, &byte) in state.frame.iter().enumerate() {
            let required = REQUIRED_FRAME_SEGMENTS
                .iter()
                .any(|(start, length)| (*start..*start + *length).contains(&index));
            if !required {
                assert_eq!(byte, 0, "unexpected frame write at {index:#x}");
            }
        }
        assert_eq!(&state.frame[0xb30..0xb40], &session16_from_entropy(entropy));
        assert_eq!(&state.frame[0x4200..0x4208], &(rbp - 0x44d0).to_le_bytes());
        assert_eq!(
            &state.frame[0x3e28..0x3e30],
            &PrePlanterLayout::CANONICAL_ANDROID
                .cold_heap_address
                .to_le_bytes()
        );
        assert_eq!(
            &state.frame[0x4e98..0x4ea0],
            &PrePlanterLayout::CANONICAL_ANDROID
                .malloc_entry
                .to_le_bytes()
        );
    }
}

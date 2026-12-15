// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Genesis of the 52 pre-planter frame bytes and 224 relocated RW bytes read by
//! the measured Start chain.
//!
//! The remaining frame/RW bytes are semantically inert for that chain and may
//! stay zero. Frame stores use entropy and explicit layout pointers; RW words
//! are reconstructed from `R_X86_64_RELATIVE` addends and the layout load base.
//! No native frame/RW, Apple image, Bionic executable or subprocess is consulted.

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
/// Number of relocated RW bytes read by the same combined path.
pub const REQUIRED_RW_LEN: usize = 224;
/// `(RW offset, R_X86_64_RELATIVE addend)` for every required RW word.
/// Runtime values are `layout.core_adi_base + addend`, not captured pointers.
pub const RELOCATED_RW_WORDS: &[(usize, u64)] = &[
    (0x20c8, 0x36d762b2),
    (0x2128, 0x19960726),
    (0x21c8, 0x137bd3c2),
    (0x21f8, 0x04da11e2),
    (0x2318, 0x2d1428be),
    (0x2428, 0x2f8271a6),
    (0x2430, 0x02653b37),
    (0x2490, 0x6525152b),
    (0x26d8, 0x08789c46),
    (0x2768, 0x5c97186e),
    (0x27c0, 0x6c6e79df),
    (0x27f8, 0x30b156d2),
    (0x28a0, 0x7d7b5983),
    (0x2930, 0x51975357),
    (0x2a18, 0x358b91de),
    (0x2b68, 0x4f25aa5e),
    (0x2bd0, 0x04c5fa13),
    (0x2c28, 0x14a0a0a6),
    (0x2c30, 0x67856957),
    (0x2d08, 0x25b07caa),
    (0x2de8, 0x36be05ee),
    (0x2df0, 0x09a2491f),
    (0x2e58, 0x3f46eff6),
    (0x2ef0, 0x6645dd3f),
    (0x2f20, 0x57a65ea3),
    (0x2f80, 0x3a63b4c7),
    (0x2ff0, 0x42eb2b3f),
    (0x3048, 0x52c25352),
];

/// Relocated addresses used as opaque values by the measured arithmetic.
/// They select no host call and do not load or execute a native library.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PrePlanterLayout {
    pub cold_heap_address: u64,
    pub malloc_entry: u64,
    pub core_adi_base: u64,
}

impl PrePlanterLayout {
    /// Canonical no-ASLR Android development layout. Other lineages can supply
    /// their own addresses without changing the frame-generation algorithm.
    pub const CANONICAL_ANDROID: Self = Self {
        cold_heap_address: 0x7fff_f78a_22a0,
        malloc_entry: 0x7fff_f7b7_6630,
        core_adi_base: 0x7fff_f767_9000,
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
    store_frame(&mut state.frame, 0x168, &layout.malloc_entry.to_le_bytes());
}

/// Reconstruct every required relocated RW word for the supplied load base.
/// Unrelated RW bytes are preserved exactly.
pub fn apply_rw_genesis(state: &mut MixerGenesisState, layout: PrePlanterLayout) {
    for &(offset, addend) in RELOCATED_RW_WORDS {
        let value = layout.core_adi_base.wrapping_add(addend);
        state.data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
}

/// Initialize both required semantic regions without consulting native state.
pub fn apply_genesis(
    state: &mut MixerGenesisState,
    entropy: &[u8; ENTROPY_LEN],
    layout: PrePlanterLayout,
) {
    apply_frame_genesis(state, entropy, layout);
    apply_rw_genesis(state, layout);
}

/// Canonicalize the pre-planter GP ABI measured by independent zero mutations.
/// Only RBP is required for downstream body-A; RSP and all other GP values may
/// be zero. This does not claim equality of the final native register file.
pub fn canonicalize_entry_registers(state: &mut MixerGenesisState) {
    let rbp = state.registers[6];
    state.registers = [0; 16];
    state.registers[6] = rbp;
}

/// Initialize all required semantic inputs and use the minimal entry GP ABI.
pub fn apply_canonical_genesis(
    state: &mut MixerGenesisState,
    entropy: &[u8; ENTROPY_LEN],
    layout: PrePlanterLayout,
) {
    apply_genesis(state, entropy, layout);
    canonicalize_entry_registers(state);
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

    #[test]
    fn canonical_gp_abi_preserves_only_rbp() {
        let mut state = MixerGenesisState::new(
            [0x55; 16],
            vec![0; FRAME_LEN],
            [0; HEAP_LEN],
            [0; DEPOT_LEN],
            [0; DATA_LEN],
        )
        .unwrap();
        canonicalize_entry_registers(&mut state);
        for (index, &value) in state.registers.iter().enumerate() {
            assert_eq!(value, if index == 6 { 0x55 } else { 0 });
        }
    }

    #[test]
    fn rw_genesis_uses_the_supplied_load_base() {
        assert_eq!(RELOCATED_RW_WORDS.len() * 8, REQUIRED_RW_LEN);
        let mut state = MixerGenesisState::new(
            [0; 16],
            vec![0; FRAME_LEN],
            [0; HEAP_LEN],
            [0; DEPOT_LEN],
            [0; DATA_LEN],
        )
        .unwrap();
        let layout = PrePlanterLayout {
            core_adi_base: 0x1000,
            ..PrePlanterLayout::CANONICAL_ANDROID
        };
        apply_rw_genesis(&mut state, layout);
        for &(offset, addend) in RELOCATED_RW_WORDS {
            assert_eq!(
                &state.data[offset..offset + 8],
                &0x1000u64.wrapping_add(addend).to_le_bytes()
            );
        }
        for (index, &byte) in state.data.iter().enumerate() {
            let required = RELOCATED_RW_WORDS
                .iter()
                .any(|(start, _)| (*start..*start + 8).contains(&index));
            if !required {
                assert_eq!(byte, 0, "unexpected RW write at {index:#x}");
            }
        }
    }
}

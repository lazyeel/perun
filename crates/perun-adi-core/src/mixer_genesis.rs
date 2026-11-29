// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Semantic state for the measured path from the planter tail to the first
//! mixer read. This is separate from the subsequent ten-round mixer circuit.

use crate::mixer::MixerState;

/// Length of the mixer frame captured at the first mixer read.
pub const FRAME_LEN: usize = 0x6000;
/// Length of relocated CoreADI RW state.
pub const DATA_LEN: usize = 0x5000;
/// Length of the genesis heap, including its sixteen-byte header.
pub const HEAP_LEN: usize = 0xB0;
/// Offset of the 160-byte mixer heap inside the genesis heap.
pub const MIXER_HEAP_OFFSET: usize = 0x10;
/// Length of the mixer depot.
pub const DEPOT_LEN: usize = 192;

/// Explicit semantic state used by the measured mixer-genesis components.
#[derive(Clone)]
pub struct MixerGenesisState {
    /// Sixteen general-purpose registers.
    pub registers: [u64; 16],
    /// Frame and key material.
    pub frame: Vec<u8>,
    /// The 160-byte mixer heap and its measured sixteen-byte header.
    pub heap: [u8; HEAP_LEN],
    /// The 192-byte depot.
    pub depot: [u8; DEPOT_LEN],
    /// Relocated CoreADI RW bytes, per input state.
    pub data: [u8; DATA_LEN],
}

impl MixerGenesisState {
    /// Validate the measured frame boundary.
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        heap: [u8; HEAP_LEN],
        depot: [u8; DEPOT_LEN],
        data: [u8; DATA_LEN],
    ) -> Result<Self, InvalidMixerGenesisFrame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidMixerGenesisFrame);
        }
        Ok(Self {
            registers,
            frame,
            heap,
            depot,
            data,
        })
    }

    /// Convert to the state consumed by the subsequent ten-round mixer.
    /// This consumes no capture; the initial post-planter state remains an
    /// explicit input until its own SPIM/entropy producer is connected.
    pub fn to_mixer_state(&self) -> MixerState {
        let heap = self.heap[MIXER_HEAP_OFFSET..]
            .try_into()
            .expect("the genesis heap ends with the 160-byte mixer heap");
        MixerState::new(self.registers, self.frame.clone(), heap)
            .expect("the genesis frame has the measured length")
    }
}

/// Execute the complete measured planter over an explicit pre-planter state.
/// The SPIM supplies the 240-byte arena; every frame/register field consumed
/// by the following circuits is retained. Scratch written only by two external
/// prologue calls is outside that downstream-visible semantic projection.
/// No post-planter state is read.
pub fn transform_planter(state: &mut MixerGenesisState, spim: &crate::spim::Spim) {
    let arena = crate::planter::arena_from_spim(spim);
    crate::planter_core::transform_mixer_genesis(state, &arena);
}

/// Execute the measured post-planter path through all five circuits. The loop
/// bounds are fixed by the two independent native streams: 159 and 256 rounds.
/// No instruction after the first mixer-read boundary is executed here.
pub fn transform_post_planter(state: &mut MixerGenesisState) {
    crate::mixer_prefix::transform_prefix(state);
    crate::mixer_loop759::transform_loop759(state);
    crate::mixer_bridge::transform_bridge(state);
    crate::mixer_loop415::transform_loop415(state);
    crate::mixer_tail::transform_tail(state);
}

/// Run the linked planter and post-planter circuits from one explicit
/// pre-planter state. This removes the native post-planter checkpoint input
/// and preserves the semantic projection consumed by the ten-round mixer;
/// genesis of the pre-planter state itself remains a separate boundary.
pub fn transform_from_pre_planter(state: &mut MixerGenesisState, spim: &crate::spim::Spim) {
    transform_planter(state, spim);
    transform_post_planter(state);
}

/// Frame-length validation error for mixer genesis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidMixerGenesisFrame;

impl core::fmt::Display for InvalidMixerGenesisFrame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "mixer-genesis frame must be exactly {FRAME_LEN} bytes")
    }
}

impl std::error::Error for InvalidMixerGenesisFrame {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(MixerGenesisState::new(
            [0; 16],
            vec![0; 15],
            [0; HEAP_LEN],
            [0; DEPOT_LEN],
            [0; DATA_LEN],
        )
        .is_err());
    }
}

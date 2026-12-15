// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Capture-free CPIM assembly from explicit semantic Start state.
//!
//! This is not the old oracle-backed packer: no reference CPIM, zone tape,
//! depot dump or native process is read. SPIM and entropy are direct inputs;
//! the mixer and digest states are explicit semantic boundaries with their own
//! separately tracked genesis.

use crate::cold_heap::{assemble_cold_heap, ColdHeapFields};
use crate::cpim::CpimLayout;
use crate::digest::{generate_digest, DigestInputs};
use crate::digest_stage::generate_body_and_digest_from_inputs;
use crate::mixer::{body_a, MixerState};
use crate::mixer_genesis::{transform_from_pre_planter, MixerGenesisState};
use crate::preplanter::{apply_canonical_genesis, PrePlanterLayout};
use crate::session::{session16_from_entropy, ENTROPY_LEN};
use crate::spim::Spim;

/// Inputs required by the independent CPIM producer.
#[derive(Clone)]
pub struct StartInputs {
    /// The structurally validated 347-byte server input.
    pub spim: Spim,
    /// The controlled 40-byte native entropy draw.
    pub entropy: [u8; ENTROPY_LEN],
    /// Semantic state at the first mixer read.
    pub mixer: MixerState,
    /// Eight digest channel words from the subsequent digest stage.
    pub digest: DigestInputs,
}

/// Generate the full 276-byte CPIM without reading any oracle artifact.
pub fn generate_cpim_from_state(inputs: StartInputs) -> [u8; 0x114] {
    let StartInputs {
        spim,
        entropy,
        mut mixer,
        digest,
    } = inputs;
    let body_a = body_a(&mut mixer);
    let body_a_digest = generate_digest(&digest);
    let session = session16_from_entropy(entropy);
    CpimLayout::from_spim(&spim, session, body_a, body_a_digest)
        .to_bytes()
        .try_into()
        .expect("the CPIM layout is always 276 bytes")
}

/// Inputs for the linked cold-Start path. The heap is assembled from computed
/// fields, while the eight digest channel words and earlier field genesis stay
/// explicit rather than being loaded from an oracle artifact.
#[derive(Clone)]
pub struct ColdStartInputs {
    pub spim: Spim,
    pub entropy: [u8; ENTROPY_LEN],
    pub layout: PrePlanterLayout,
    pub mixer: MixerGenesisState,
    pub fields: ColdHeapFields,
    pub epoch: u32,
    pub digest: DigestInputs,
}

/// Generate a complete CPIM through generated cold fields, canonical
/// pre-planter state, mixer genesis, body A and the full digest-stage circuit.
pub fn generate_cpim_from_cold_state(inputs: ColdStartInputs) -> [u8; 0x114] {
    let ColdStartInputs {
        spim,
        entropy,
        layout,
        mut mixer,
        fields,
        epoch,
        digest,
    } = inputs;
    mixer.heap = assemble_cold_heap(&fields, epoch);
    apply_canonical_genesis(&mut mixer, &entropy, layout);
    transform_from_pre_planter(&mut mixer, &spim);
    let mut mixer = mixer.to_mixer_state();
    let rbp = mixer.registers[6];
    let (body, digest) = generate_body_and_digest_from_inputs(&mut mixer, &digest, rbp);
    let session = session16_from_entropy(entropy);
    CpimLayout::from_spim(&spim, session, body, digest)
        .to_bytes()
        .try_into()
        .expect("the CPIM layout is always 276 bytes")
}

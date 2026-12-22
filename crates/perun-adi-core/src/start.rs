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
use crate::digest_prologue::{digest_inputs, run_prologue};
use crate::digest_stage::{transform_digest_stage, DigestStageState};
use crate::mixer::{body_a, execute_rounds, MixerState};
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
/// fields, and the eight digest channel words plus the completed body A are
/// derived by the lifted digest prologue from the nine-round mixer state;
/// only earlier cold-field genesis stays explicit rather than being loaded
/// from an oracle artifact.
#[derive(Clone)]
pub struct ColdStartInputs {
    pub spim: Spim,
    pub entropy: [u8; ENTROPY_LEN],
    pub layout: PrePlanterLayout,
    pub mixer: MixerGenesisState,
    pub fields: ColdHeapFields,
    pub epoch: u32,
}

/// Derive the four mixer-entry frame slots whose native producers live in
/// the external dispatcher region between the post-planter circuits and
/// the first mixer read (cold-trace writers at RVAs 0xdd511, 0xdd798,
/// 0xdd81a, 0xdd83b; that region also performs external calls and is not
/// lifted). The laid-over values are input-independent: identical across
/// the a5/seq digest lineages and the cold unified capture (three
/// different SPIM/entropy inputs), and exactly the slots the lifted
/// digest prologue reads before writing (284-byte frame RBW subset; the
/// other 280 bytes already match through the genesis chain).
fn apply_mixer_entry_frame_slots(state: &mut MixerGenesisState) {
    fn put(frame: &mut [u8], displacement: usize, value: u64) {
        let at = 0x5000 - displacement;
        frame[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    let rbp = state.registers[6];
    // [rbp-0x11a8] = RSP+0x10 with RSP at RBP-0x44d0 (stack layout offset).
    put(&mut state.frame, 0x11a8, rbp.wrapping_sub(0x44c0));
    // [rbp-0x3f8] = aux heap buffer address (allocator layout constant).
    put(&mut state.frame, 0x3f8, 0x7ffff78c2100);
    // [rbp-0x68] qword scalar computed from dispatcher immediates.
    put(&mut state.frame, 0x68, 0x128f_ae56);
    // [rbp-0x2fc] dword scalar computed from dispatcher immediates.
    let at = 0x5000 - 0x2fc;
    state.frame[at..at + 4].copy_from_slice(&0x45e5_a5a2u32.to_le_bytes());
}

/// Generate a complete CPIM through generated cold fields, canonical
/// pre-planter state, mixer genesis, body A, the digest prologue and the
/// full digest-stage circuit.
pub fn generate_cpim_from_cold_state(inputs: ColdStartInputs) -> [u8; 0x114] {
    let ColdStartInputs {
        spim,
        entropy,
        layout,
        mut mixer,
        fields,
        epoch,
    } = inputs;
    mixer.heap = assemble_cold_heap(&fields, epoch);
    apply_canonical_genesis(&mut mixer, &entropy, layout);
    // The canonical genesis zeroes RSP, but the planter/post-planter
    // circuits store RSP-derived stack pointers into frame slots that the
    // digest prologue later loads (e.g. [rbp-0x11a8] = RSP+0x10). RSP sits
    // at the measured layout offset RBP-0x44d0 throughout Start; no
    // planter/post-planter/mixer circuit accesses memory via RSP, so
    // restoring it here only fixes those derived slot values.
    let rbp = mixer.registers[6];
    mixer.registers[7] = rbp.wrapping_sub(0x44d0);
    transform_from_pre_planter(&mut mixer, &spim);
    apply_mixer_entry_frame_slots(&mut mixer);
    let mut mixer = mixer.to_mixer_state();
    let rbp = mixer.registers[6];
    // Nine complete rounds, then the lifted prologue (which contains the
    // divergent tenth-round prefix) completes body A in the depot and
    // derives the eight digest channel words.
    execute_rounds(&mut mixer, 9);
    let prologue_state = run_prologue(&mixer);
    let body: [u8; 160] = prologue_state.depot[..160]
        .try_into()
        .expect("160-byte body A");
    let digest_inputs: DigestInputs = digest_inputs(&prologue_state);
    let mut stage = DigestStageState::from_digest_inputs(&digest_inputs, rbp);
    stage.depot = prologue_state.depot;
    let digest = transform_digest_stage(&mut stage);
    debug_assert_eq!(digest, generate_digest(&digest_inputs));
    let session = session16_from_entropy(entropy);
    CpimLayout::from_spim(&spim, session, body, digest)
        .to_bytes()
        .try_into()
        .expect("the CPIM layout is always 276 bytes")
}

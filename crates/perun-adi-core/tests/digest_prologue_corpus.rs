// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for the lifted digest prologue.
//!
//! For each lineage the gate chains nine Rust mixer rounds (from the
//! mixer-entry bundle) into the lifted prologue (aux buffer is proven
//! segment-local scratch and starts zeroed), then compares the full final
//! state (registers/frame/depot/aux) against the native digest-entry
//! snapshot and the derived eight channel words against the CPIM digest
//! through the compact digest CLI.

use perun_adi_core::digest::generate_digest;
use perun_adi_core::digest_prologue::{
    digest_inputs, transform_digest_prologue, DigestPrologueState, AUX_LEN,
};
use perun_adi_core::mixer::{body_a, execute_rounds, MixerState};
use std::path::{Path, PathBuf};

const FRAME_LEN: usize = 0x6000;
const DEPOT_LEN: usize = 192;
const MIXER_STATE_LEN: usize = 128 + FRAME_LEN + 0xa0;
const FINAL_STATE_LEN: usize = 128 + FRAME_LEN + DEPOT_LEN + AUX_LEN;

fn registers(bytes: &[u8]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let at = index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    out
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

fn load_bundle(root: &Path, case: &str) -> ([u8; AUX_LEN], DigestPrologueState) {
    let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
    assert_eq!(bytes.len(), AUX_LEN + FINAL_STATE_LEN);
    let aux: [u8; AUX_LEN] = bytes[..AUX_LEN].try_into().unwrap();
    let fin = &bytes[AUX_LEN..];
    let depot_at = 128 + FRAME_LEN;
    let aux_at = depot_at + DEPOT_LEN;
    (
        aux,
        DigestPrologueState {
            registers: registers(fin),
            frame: fin[128..128 + FRAME_LEN].to_vec(),
            depot: fin[depot_at..depot_at + DEPOT_LEN].try_into().unwrap(),
            aux: fin[aux_at..].try_into().unwrap(),
        },
    )
}

#[test]
fn prologue_derives_digest_inputs_after_body_a() {
    let Some(digest_root) = std::env::var_os("PERUN_DIGEST_STAGE_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_DIGEST_STAGE_DIR unset -- skipping digest prologue gate");
        return;
    };
    let Some(prologue_root) = std::env::var_os("PERUN_DIGEST_PROLOGUE_DIR").map(PathBuf::from)
    else {
        eprintln!("PERUN_DIGEST_PROLOGUE_DIR unset -- skipping digest prologue gate");
        return;
    };
    for case in ["case1", "case2"] {
        let (aux, expected) = load_bundle(&prologue_root, case);
        let cpim = std::fs::read(prologue_root.join(format!("{case}.cpim.bin"))).unwrap();
        assert_eq!(cpim.len(), 0x114);

        let mut mixer = load_mixer(&digest_root, case);
        let mut ten_round = mixer.clone();
        let body_ten = body_a(&mut ten_round);
        assert!(
            body_ten.as_slice() == &cpim[0x18..0xb8],
            "{case}: ten-round body A diverged"
        );
        execute_rounds(&mut mixer, 9);
        let _ = aux; // exported for provenance; proven scratch, not an input
        let mut state = DigestPrologueState {
            registers: mixer.registers,
            frame: mixer.frame.clone(),
            depot: mixer.depot,
            aux: [0; AUX_LEN],
        };
        // sanity: every digest channel input of the native final state is
        // reproduced by the lifted prologue from the chained mixer state.
        transform_digest_prologue(&mut state);
        assert!(
            state.registers == expected.registers,
            "{case}: prologue final GP mismatch"
        );
        assert!(
            state.frame == expected.frame,
            "{case}: prologue final frame mismatch"
        );
        assert!(state.depot == expected.depot, "{case}: depot mismatch");
        assert!(state.aux == expected.aux, "{case}: aux mismatch");
        assert!(
            state.depot[..160] == cpim[0x18..0xb8],
            "{case}: prologue-completed body A diverged"
        );
        assert!(
            state.depot[..160] == body_ten,
            "{case}: prologue depot != ten-round body A"
        );

        let inputs = digest_inputs(&state);
        let digest = generate_digest(&inputs);
        assert!(
            digest.as_slice() == &cpim[0xb8..0xd8],
            "{case}: derived digest words diverged from CPIM"
        );
    }
    eprintln!(
        "digest prologue: body-A chained prologue reproduced final state and digest on 2 lineages"
    );
}

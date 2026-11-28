// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for compact WarmState construction.

use perun_adi_core::identity::Identity;
use perun_adi_core::otp::run_otp;
use perun_adi_core::state::{self, ProvisioningRecord};
use perun_adi_core::warm::WarmState;
use perun_adi_core::warmvm::{CaseBundle, Program};
use std::path::PathBuf;

const CASES: [(&str, u64); 7] = [
    ("tM", 1794862800),
    ("tI", 1794864600),
    ("tE1794862200", 1794862200),
    ("tE1794863400", 1794863400),
    ("tE1794865200", 1794865200),
    ("tb-end1", 1794862800),
    ("tb-end2", 1794862800),
];

fn fields(case: &str, target: &CaseBundle) -> WarmState {
    let root =
        PathBuf::from(std::env::var_os("PERUN_WARM_SPARSE_OUT").expect("PERUN_WARM_SPARSE_OUT"));
    let heap = std::fs::read(root.join(case).join("heap.bin")).unwrap();
    let direct_copy = heap[0xda180..0xda300].try_into().unwrap();
    let (source32, auxiliary_a, auxiliary_b) = if case == "tb-end2" {
        (
            Some(heap[0x102a4..0x102c4].try_into().unwrap()),
            Some(heap[0x78d48..0x78d4b].try_into().unwrap()),
            Some(heap[0x78d7f..0x78d96].try_into().unwrap()),
        )
    } else {
        (None, None, None)
    };
    WarmState {
        registers: target.gpr,
        xmm: target.xmm,
        direct_copy,
        source32,
        auxiliary_a,
        auxiliary_b,
    }
}

fn read_or_zero(path: PathBuf, len: usize) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|_| vec![0; len])
}

fn record_with_warm_state(case: &str, target: &CaseBundle) -> (Identity, ProvisioningRecord) {
    let root = PathBuf::from("/home/admin/rig/cases");
    let identifier = Identity::from_bytes(
        std::fs::read(root.join(case).join("adi_identifier"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let session = std::fs::read(root.join(case).join("cap/session.bin"))
        .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
        .unwrap_or(0);
    let provisioned_at = std::fs::read(root.join(case).join("cap/provisioned-at.bin"))
        .map(|bytes| u64::from_le_bytes(bytes[..8].try_into().unwrap()))
        .unwrap_or(0);
    let record = ProvisioningRecord::from_apple_capture(
        &identifier,
        session,
        provisioned_at,
        &read_or_zero(root.join(case).join("cap/cpim.bin"), state::CPIM_LEN),
        &read_or_zero(root.join(case).join("cap/ptm.bin"), state::PTM_LEN),
        &read_or_zero(root.join(case).join("cap/tk.bin"), state::TK_LEN),
        root.join(case)
            .join("cap/spim.bin")
            .exists()
            .then(|| std::fs::read(root.join(case).join("cap/spim.bin")).unwrap())
            .as_deref(),
    )
    .unwrap()
    .with_warm_state(fields(case, target));
    (identifier, record)
}

#[test]
fn compact_warm_state_matches_on_all_seven_states() {
    let Some(root) = std::env::var_os("PERUN_OTP_LIFT").map(PathBuf::from) else {
        eprintln!("PERUN_OTP_LIFT unset -- skipping compact WarmState gate");
        return;
    };
    if std::env::var_os("PERUN_WARM_SPARSE_OUT").is_none() {
        eprintln!("PERUN_WARM_SPARSE_OUT unset -- skipping compact WarmState gate");
        return;
    }
    for (case, epoch) in CASES {
        let target = CaseBundle::load(root.join(format!("case_{case}.bin")).to_str().unwrap())
            .expect("load target state");
        let (identifier, record) = record_with_warm_state(case, &target);
        let sealed = state::seal(&record).unwrap();
        let opened = state::open(&sealed, &identifier).unwrap();
        assert!(
            opened == record,
            "{case}: PERUNST warm-state round-trip failed"
        );
        let bundle = opened.warm.unwrap().to_case_bundle();
        let program = Program::load(root.join("program.bin").to_str().unwrap()).unwrap();
        let actual = run_otp(program, &bundle, epoch).expect("compact WarmState execution");
        assert!(
            actual == target.otp,
            "{case}: compact WarmState OTP mismatch"
        );
    }
    eprintln!("compact WarmState: 7 states matched without full heap/RW dumps");
}

#[test]
fn debug_output_is_redacted() {
    let state = WarmState {
        registers: [0x1122334455667788; 16],
        xmm: [[0xaa; 16]; 16],
        direct_copy: [0xbb; 384],
        source32: Some([0xcc; 32]),
        auxiliary_a: Some([0xdd; 3]),
        auxiliary_b: Some([0xee; 23]),
    };
    let rendered = format!("{state:?}");
    assert!(rendered.contains("direct_copy_len: 384"));
    assert!(!rendered.contains("1122334455667788"));
    assert!(!rendered.contains("aa"));
    assert!(!rendered.contains("bb"));
    assert!(!rendered.contains("cc"));
}

// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Development-only measurement of entry GP/XMM necessity, not a production gate.

use perun_adi_core::otp::run_otp;
use perun_adi_core::warmvm::{CaseBundle, Program};
use std::path::{Path, PathBuf};

const CASES: [(&str, u64); 7] = [
    ("tM", 1794862800),
    ("tI", 1794864600),
    ("tE1794862200", 1794862200),
    ("tE1794863400", 1794863400),
    ("tE1794865200", 1794865200),
    ("tb-end1", 1794862800),
    ("tb-end2", 1794862800),
];

fn load(root: &Path, case: &str) -> CaseBundle {
    let mut bundle = CaseBundle::load(root.join(format!("case_{case}.bin")).to_str().unwrap())
        .expect("private warm case");
    bundle.stop_rec = 0;
    bundle.stubs.clear();
    bundle.mem.clear();
    bundle.otp.fill(0);
    bundle
}

#[test]
#[ignore = "development-only entry-register necessity census"]
fn zero_each_entry_register_independently() {
    let root = PathBuf::from(std::env::var_os("PERUN_OTP_LIFT").expect("PERUN_OTP_LIFT"));
    for index in 0..16 {
        let mut failures = Vec::new();
        for (case, epoch) in CASES {
            let expected =
                CaseBundle::load(root.join(format!("case_{case}.bin")).to_str().unwrap())
                    .expect("private warm case")
                    .otp;
            let mut bundle = load(&root, case);
            bundle.gpr[index] = 0;
            let program = Program::load(root.join("program.bin").to_str().unwrap()).unwrap();
            if !matches!(run_otp(program, &bundle, epoch), Ok(actual) if actual == expected) {
                failures.push(case);
            }
        }
        eprintln!("GP[{index}] zero-output-failures={failures:?}");
    }
    for index in 0..16 {
        let mut failures = Vec::new();
        for (case, epoch) in CASES {
            let expected =
                CaseBundle::load(root.join(format!("case_{case}.bin")).to_str().unwrap())
                    .expect("private warm case")
                    .otp;
            let mut bundle = load(&root, case);
            bundle.xmm[index] = [0; 16];
            let program = Program::load(root.join("program.bin").to_str().unwrap()).unwrap();
            if !matches!(run_otp(program, &bundle, epoch), Ok(actual) if actual == expected) {
                failures.push(case);
            }
        }
        eprintln!("XMM[{index}] zero-output-failures={failures:?}");
    }
}

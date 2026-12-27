// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Hermetic check that the standalone warm artifact carries its IR program.

use perun_warm::warmvm::Program;

#[test]
fn embedded_warm_program_parses_without_external_files() {
    let program = Program::embedded().expect("embedded warm program");
    assert_eq!(program.insns.len(), 65_755);
    assert_eq!(program.modules.len(), 3);
    assert!(program.locate(0x7ffff75f13c0).is_some());
}

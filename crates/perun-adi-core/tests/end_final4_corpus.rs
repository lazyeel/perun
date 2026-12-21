// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private full-state differential gate for the final-four producer.

use perun_adi_core::end_final4::{
    canonicalize_final4_memory, canonicalize_final4_registers, final4, transform_final4,
    Final4State, FINAL4_OUTPUT_LEN,
};
use std::path::{Path, PathBuf};

const REGISTERS_LEN: usize = 128;
const XMM_LEN: usize = 256;
const FRAME_LEN: usize = 0x700;
const STATE_LEN: usize = REGISTERS_LEN + XMM_LEN + FRAME_LEN + 2 * FINAL4_OUTPUT_LEN;

fn registers(bytes: &[u8]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let at = index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    out
}

fn load_state(bytes: &[u8]) -> Final4State {
    assert_eq!(bytes.len(), STATE_LEN);
    let xmm_end = REGISTERS_LEN + XMM_LEN;
    let frame_end = xmm_end + FRAME_LEN;
    let source_end = frame_end + FINAL4_OUTPUT_LEN;
    let mut xmm = [[0u8; 16]; 16];
    for (index, slot) in xmm.iter_mut().enumerate() {
        let at = REGISTERS_LEN + index * 16;
        slot.copy_from_slice(&bytes[at..at + 16]);
    }
    Final4State {
        registers: registers(bytes),
        xmm,
        frame: bytes[xmm_end..frame_end].to_vec(),
        source: bytes[frame_end..source_end].try_into().unwrap(),
        tail: bytes[source_end..].try_into().unwrap(),
    }
}

fn load(path: &Path) -> (Final4State, Final4State, [u8; 4]) {
    let bytes = std::fs::read(path).expect("read private final-four bundle");
    assert_eq!(
        bytes.len(),
        2 * STATE_LEN + 4,
        "private final-four bundle length"
    );
    let state = load_state(&bytes[..STATE_LEN]);
    let expected = load_state(&bytes[STATE_LEN..2 * STATE_LEN]);
    let final4 = bytes[2 * STATE_LEN..].try_into().unwrap();
    (state, expected, final4)
}

fn assert_state_eq(actual: &Final4State, expected: &Final4State, case: &str) {
    assert!(
        actual.registers == expected.registers,
        "{case}: GP mismatch"
    );
    assert!(actual.xmm == expected.xmm, "{case}: XMM mismatch");
    assert!(actual.frame == expected.frame, "{case}: frame mismatch");
    assert!(actual.source == expected.source, "{case}: source mismatch");
    assert!(actual.tail == expected.tail, "{case}: output mismatch");
}

#[test]
fn final4_producer_matches_two_complete_native_checkpoint_states() {
    let Some(root) = std::env::var_os("PERUN_END_FINAL4_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_END_FINAL4_DIR unset -- skipping final-four gate");
        return;
    };
    for case in ["case1", "case2"] {
        let (mut state, expected, expected_final4) = load(&root.join(format!("{case}.bin")));
        let actual = transform_final4(&mut state);
        assert_state_eq(&state, &expected, case);
        assert!(actual == state.tail, "{case}: returned output mismatch");
        assert!(
            final4(&actual) == expected_final4,
            "{case}: final-four word mismatch"
        );
        let (mut canonical, canonical_expected, _) = load(&root.join(format!("{case}.bin")));
        canonicalize_final4_registers(&mut canonical);
        let generated = transform_final4(&mut canonical);
        assert!(
            generated == canonical_expected.tail && canonical.frame == canonical_expected.frame,
            "{case}: canonical GP output/frame diverged"
        );
        let (mut canonical, canonical_expected, _) = load(&root.join(format!("{case}.bin")));
        canonicalize_final4_registers(&mut canonical);
        canonicalize_final4_memory(&mut canonical);
        let generated = transform_final4(&mut canonical);
        assert!(
            generated == canonical_expected.tail,
            "{case}: canonical GP/memory output diverged"
        );

        if std::env::var_os("PERUN_END_FINAL4_GP_CENSUS").is_some() {
            let previous_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            for index in 0..16 {
                let (mut probe, probe_expected, _) = load(&root.join(format!("{case}.bin")));
                probe.registers[index] = 0;
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let generated = transform_final4(&mut probe);
                    (generated, probe)
                }));
                let outcome = match result {
                    Ok((generated, final_state))
                        if generated == probe_expected.tail
                            && final_state.frame == probe_expected.frame =>
                    {
                        "output+frame match"
                    }
                    Ok((generated, _)) if generated == probe_expected.tail => "output-only match",
                    Ok(_) => "mismatch",
                    Err(_) => "panic",
                };
                eprintln!("{case}/final4: zero GP[{index}] -> {outcome}");
            }
            std::panic::set_hook(previous_hook);
        }

        if std::env::var_os("PERUN_END_FINAL4_MEMORY_CENSUS").is_some() {
            let previous_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            for class in ["frame", "xmm", "source", "tail"] {
                let (mut probe, probe_expected, _) = load(&root.join(format!("{case}.bin")));
                canonicalize_final4_registers(&mut probe);
                match class {
                    "frame" => probe.frame = vec![0; probe.frame.len()],
                    "xmm" => probe.xmm = [[0; 16]; 16],
                    "source" => probe.source = [0; FINAL4_OUTPUT_LEN],
                    _ => probe.tail = [0; FINAL4_OUTPUT_LEN],
                }
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let generated = transform_final4(&mut probe);
                    (generated, probe)
                }));
                let outcome = match result {
                    Ok((generated, final_state))
                        if generated == probe_expected.tail
                            && final_state.frame == probe_expected.frame =>
                    {
                        "output+frame match"
                    }
                    Ok((generated, _)) if generated == probe_expected.tail => "output-only match",
                    Ok(_) => "mismatch",
                    Err(_) => "panic",
                };
                eprintln!("{case}/final4: zero {class} -> {outcome}");
            }
            std::panic::set_hook(previous_hook);
        }

        if std::env::var_os("PERUN_END_FINAL4_FRAME_CENSUS").is_some() {
            let previous_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            let mut needed: Vec<usize> = Vec::new();
            for offset in 0..FRAME_LEN {
                let (mut probe, probe_expected, _) = load(&root.join(format!("{case}.bin")));
                canonicalize_final4_registers(&mut probe);
                probe.frame[offset] ^= 0xff;
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let generated = transform_final4(&mut probe);
                    (generated, probe)
                }));
                let is_needed = match result {
                    Ok((generated, _final_state)) => generated != probe_expected.tail,
                    Err(_) => true,
                };
                if is_needed {
                    needed.push(offset);
                }
            }
            std::panic::set_hook(previous_hook);
            let mut ranges: Vec<(usize, usize)> = Vec::new();
            for offset in needed {
                if let Some(last) = ranges.last_mut() {
                    if last.1 == offset {
                        last.1 = offset + 1;
                        continue;
                    }
                }
                ranges.push((offset, offset + 1));
            }
            eprintln!("{case}/final4 frame needed ranges: {ranges:?}");
        }
    }
    eprintln!("independent End final-four: 2 complete states and 20 output bytes matched");
}

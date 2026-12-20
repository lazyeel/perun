// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for the independent 544-iteration End pre-tail.

use perun_adi_core::end_pretail::{
    canonicalize_pretail_memory, canonicalize_pretail_registers, transform_pretail, PretailState,
    PRETAIL_LEN, PRETAIL_SOURCE_LEN, PRETAIL_STATE_LEN,
};
use std::path::PathBuf;

const FRAME_LEN: usize = 0x500;
const HEAP_LEN: usize = 0x4000;
const DATA_LEN: usize = 0x5000;
const BUNDLE_LEN: usize =
    128 + FRAME_LEN + HEAP_LEN + DATA_LEN + PRETAIL_SOURCE_LEN + PRETAIL_STATE_LEN + PRETAIL_LEN;

fn load(path: PathBuf) -> (PretailState, [u8; PRETAIL_LEN]) {
    let bytes = std::fs::read(path).expect("read private End pre-tail bundle");
    assert_eq!(
        bytes.len(),
        BUNDLE_LEN,
        "private End pre-tail bundle length"
    );
    let mut registers = [0u64; 16];
    for (index, slot) in registers.iter_mut().enumerate() {
        let at = index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    let frame_end = 128 + FRAME_LEN;
    let heap_end = frame_end + HEAP_LEN;
    let data_end = heap_end + DATA_LEN;
    let source_end = data_end + PRETAIL_SOURCE_LEN;
    let tail_end = source_end + PRETAIL_STATE_LEN;
    let state = PretailState {
        registers,
        frame: bytes[128..frame_end].to_vec(),
        heap: bytes[frame_end..heap_end].try_into().unwrap(),
        data: bytes[heap_end..data_end].try_into().unwrap(),
        source: bytes[data_end..source_end].try_into().unwrap(),
        tail: bytes[source_end..tail_end].try_into().unwrap(),
    };
    let expected = bytes[tail_end..].try_into().unwrap();
    (state, expected)
}

#[test]
fn pretail_matches_two_independent_native_states() {
    let Some(root) = std::env::var_os("PERUN_END_PRETAIL_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_END_PRETAIL_DIR unset -- skipping the independent End pre-tail gate");
        return;
    };
    for case in ["case1", "case2"] {
        let (mut state, expected) = load(root.join(format!("{case}.bin")));
        canonicalize_pretail_registers(&mut state);
        canonicalize_pretail_memory(&mut state);
        let actual = transform_pretail(&mut state);
        let mismatches = actual
            .iter()
            .zip(&expected)
            .filter(|(left, right)| left != right)
            .count();
        let first = actual
            .iter()
            .zip(&expected)
            .position(|(left, right)| left != right);
        assert!(
            mismatches == 0,
            "{case}: {mismatches} pre-tail mismatches; first={first:?}"
        );
        assert!(
            state.tail[..PRETAIL_LEN] == expected,
            "{case}: returned state differs from the output"
        );

        if std::env::var_os("PERUN_END_PRETAIL_GP_CENSUS").is_some() {
            let previous_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            for index in 0..16 {
                let (mut probe, probe_expected) = load(root.join(format!("{case}.bin")));
                probe.registers[index] = 0;
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    transform_pretail(&mut probe)
                }));
                let outcome = match result {
                    Ok(generated) if generated == probe_expected => "output match",
                    Ok(_) => "mismatch",
                    Err(_) => "panic",
                };
                eprintln!("{case}/pretail: zero GP[{index}] -> {outcome}");
            }
            std::panic::set_hook(previous_hook);
        }

        if std::env::var_os("PERUN_END_PRETAIL_MEMORY_CENSUS").is_some() {
            let previous_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            for class in ["frame", "heap", "data", "source", "tail"] {
                let (mut probe, probe_expected) = load(root.join(format!("{case}.bin")));
                canonicalize_pretail_registers(&mut probe);
                match class {
                    "frame" => probe.frame = vec![0; probe.frame.len()],
                    "heap" => probe.heap = [0; HEAP_LEN],
                    "data" => probe.data = [0; DATA_LEN],
                    "source" => probe.source = [0; PRETAIL_SOURCE_LEN],
                    _ => probe.tail = [0; PRETAIL_STATE_LEN],
                }
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    transform_pretail(&mut probe)
                }));
                let outcome = match result {
                    Ok(generated) if generated == probe_expected => "output match",
                    Ok(_) => "mismatch",
                    Err(_) => "panic",
                };
                eprintln!("{case}/pretail: zero {class} -> {outcome}");
            }
            std::panic::set_hook(previous_hook);
        }
    }
    eprintln!("independent End pre-tail: 2 states and 544 bytes per state matched");
}

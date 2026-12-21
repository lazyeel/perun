// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for the independent 34-block End tail circuit.

use perun_adi_core::end_tail::{
    canonicalize_tail_memory, canonicalize_tail_registers, transform_tail, TailState, TAIL_LEN,
    TAIL_STATE_LEN,
};
use std::path::PathBuf;

const FRAME_LEN: usize = 0x500;
const HEAP_LEN: usize = 0x4000;
const DATA_LEN: usize = 0x5000;
const BUNDLE_LEN: usize = 128 + FRAME_LEN + HEAP_LEN + DATA_LEN + TAIL_STATE_LEN + TAIL_LEN;

fn load(path: PathBuf) -> (TailState, [u8; TAIL_LEN]) {
    let bytes = std::fs::read(path).expect("read private End tail bundle");
    assert_eq!(bytes.len(), BUNDLE_LEN, "private End tail bundle length");
    let mut registers = [0u64; 16];
    for (index, slot) in registers.iter_mut().enumerate() {
        let at = index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    let frame_end = 128 + FRAME_LEN;
    let heap_end = frame_end + HEAP_LEN;
    let data_end = heap_end + DATA_LEN;
    let tail_end = data_end + TAIL_STATE_LEN;
    let state = TailState {
        registers,
        frame: bytes[128..frame_end].to_vec(),
        heap: bytes[frame_end..heap_end].try_into().unwrap(),
        data: bytes[heap_end..data_end].try_into().unwrap(),
        tail: bytes[data_end..tail_end].try_into().unwrap(),
    };
    let expected = bytes[tail_end..].try_into().unwrap();
    (state, expected)
}

#[test]
fn tail_matches_two_independent_native_states() {
    let Some(root) = std::env::var_os("PERUN_END_TAIL_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_END_TAIL_DIR unset -- skipping the independent End tail gate");
        return;
    };
    for case in ["case1", "case2"] {
        let (mut state, expected) = load(root.join(format!("{case}.bin")));
        canonicalize_tail_registers(&mut state);
        canonicalize_tail_memory(&mut state);
        let actual = transform_tail(&mut state);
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
            "{case}: {mismatches} tail mismatches; first={first:?}"
        );
        assert!(
            state.tail[..TAIL_LEN] == expected,
            "{case}: returned state differs from the output"
        );

        if std::env::var_os("PERUN_END_TAIL_GP_CENSUS").is_some() {
            let previous_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            for index in 0..16 {
                let (mut probe, probe_expected) = load(root.join(format!("{case}.bin")));
                probe.registers[index] = 0;
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    transform_tail(&mut probe)
                }));
                let outcome = match result {
                    Ok(generated) if generated == probe_expected => "output match",
                    Ok(_) => "mismatch",
                    Err(_) => "panic",
                };
                eprintln!("{case}/tail: zero GP[{index}] -> {outcome}");
            }
            std::panic::set_hook(previous_hook);
        }

        if std::env::var_os("PERUN_END_TAIL_MEMORY_CENSUS").is_some() {
            let previous_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            for class in ["frame", "heap", "data", "tail"] {
                let (mut probe, probe_expected) = load(root.join(format!("{case}.bin")));
                canonicalize_tail_registers(&mut probe);
                match class {
                    "frame" => probe.frame = vec![0; probe.frame.len()],
                    "heap" => probe.heap = [0; HEAP_LEN],
                    "data" => probe.data = [0; DATA_LEN],
                    _ => probe.tail = [0; TAIL_STATE_LEN],
                }
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    transform_tail(&mut probe)
                }));
                let outcome = match result {
                    Ok(generated) if generated == probe_expected => "output match",
                    Ok(_) => "mismatch",
                    Err(_) => "panic",
                };
                eprintln!("{case}/tail: zero {class} -> {outcome}");
            }
            std::panic::set_hook(previous_hook);
        }
    }
    eprintln!("independent End tail: 2 states and 544 bytes per state matched");
}

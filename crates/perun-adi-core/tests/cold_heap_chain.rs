// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Same-process gate: generated cold fields, heap assembly and the mixer chain.
//! The input pre-planter state has a zero heap. Native heaps and CPIMs are
//! expected-only oracles in a caller-selected private directory.

use perun_adi_core::cold_heap::{assemble_cold_heap, ColdHeapFields, COLD_HEAP_LEN};
use perun_adi_core::cold_stages::{
    canonicalize_cold_d4_memory, canonicalize_cold_d4_registers, canonicalize_cold_f8_memory,
    canonicalize_cold_f8_registers, transform_cold_d4, transform_cold_f8, ColdStageState, COLD_LEN,
    FRAME_LEN as COLD_FRAME_LEN, INPUT_LEN,
};
use perun_adi_core::digest::DigestInputs;
use perun_adi_core::end_source32a::{
    canonicalize_source32a_memory, canonicalize_source32a_registers, transform_source32a,
    Source32aState,
};
use perun_adi_core::end_source32b::{
    canonicalize_source32b_memory, canonicalize_source32b_registers, transform_source32b,
    Source32bState,
};
use perun_adi_core::end_source32c::Source32cState;
use perun_adi_core::end_source60::{
    canonicalize_source60_memory, canonicalize_source60_registers, transform_source60,
    Source60State,
};
use perun_adi_core::mixer::body_a;
use perun_adi_core::mixer_genesis::{
    transform_from_pre_planter, transform_planter, MixerGenesisState, DATA_LEN, DEPOT_LEN,
    FRAME_LEN as MIXER_FRAME_LEN, HEAP_LEN,
};
use perun_adi_core::preplanter::{
    apply_canonical_genesis, apply_genesis, PrePlanterLayout, RELOCATED_RW_WORDS,
    REQUIRED_FRAME_SEGMENTS,
};
use perun_adi_core::source60_inputs::{
    canonicalize_source60_input_a_memory, canonicalize_source60_input_a_registers,
    canonicalize_source60_input_b_memory, canonicalize_source60_input_b_registers,
    canonicalize_source60_input_c_memory, canonicalize_source60_input_c_registers,
    canonicalize_source60_input_d_memory, canonicalize_source60_input_d_registers,
    generate_source60_input, generate_source60_input_from_prevbuf,
    generate_source60_input_from_seed, Source60InputState,
};
use perun_adi_core::source60_prevbuf::{
    apply_canonical_input, canonicalize_entry_frame, canonicalize_entry_registers,
    Source60PrevBufState,
};
use perun_adi_core::source60_seed::{
    canonicalize_entry_frame as canonicalize_seed_frame,
    canonicalize_entry_high_and_data as canonicalize_seed_high_data,
    canonicalize_entry_registers as canonicalize_seed_registers, Source60SeedState,
};
use perun_adi_core::spim::Spim;
use perun_adi_core::start::{generate_cpim_from_cold_state, ColdStartInputs};
use perun_adi_core::start_source32c::{
    canonicalize_start_source32c_memory, canonicalize_start_source32c_pass1_registers,
    canonicalize_start_source32c_pass2_registers, transform_start_source32c_pass,
};
use perun_adi_core::warm_source32::{
    canonicalize_source32_final_memory, canonicalize_source32_final_registers,
    canonicalize_source32_initial_memory, canonicalize_source32_initial_registers,
    canonicalize_source32_two_pass_memory, canonicalize_source32_two_pass_registers,
    generate_warm_source32, WarmSource32State,
};
use std::path::{Path, PathBuf};

const SOURCE32_FRAME_LEN: usize = 0x4500;
const HIGH_LEN: usize = 0x4000;
const SOURCE32_STATE_LEN: usize = 128 + SOURCE32_FRAME_LEN + HIGH_LEN + DATA_LEN + 0x20 + 0x20;
const SOURCE60_FRAME_LEN: usize = 0x500;
const SOURCE60_STATE_LEN: usize = 128 + SOURCE60_FRAME_LEN + HIGH_LEN + DATA_LEN + 0x3c + 0x3c;
const COLD_STAGE_STATE_LEN: usize = 128 + COLD_FRAME_LEN + COLD_LEN + 8 + INPUT_LEN;
const MIXER_STATE_LEN: usize = 128 + MIXER_FRAME_LEN + HEAP_LEN + DEPOT_LEN + DATA_LEN;

// External prologue-call scratch outside the measured post-planter initial-read
// set, matching the established mixer-genesis differential projection.
const UNMODELLED_PROLOGUE_SCRATCH: &[(usize, usize)] = &[
    (0xAF8, 6),
    (0xB08, 0x16),
    (0xB20, 2),
    (0xB28, 2),
    (0x3E58, 6),
    (0x41E1, 5),
    (0x43CC, 2),
    (0x4C08, 4),
    (0x4C98, 8),
    (0x4D04, 4),
    (0x4F98, 4),
];

fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn registers(bytes: &[u8]) -> [u64; 16] {
    let mut result = [0u64; 16];
    for (slot, chunk) in result.iter_mut().zip(bytes[..128].as_chunks::<8>().0) {
        *slot = u64::from_le_bytes(*chunk);
    }
    result
}

struct Parts32 {
    registers: [u64; 16],
    frame: Vec<u8>,
    heap: [u8; HIGH_LEN],
    data: [u8; DATA_LEN],
    source: [u8; 0x20],
    tail: [u8; 0x20],
}

fn parse32(bytes: &[u8]) -> Parts32 {
    assert_eq!(bytes.len(), SOURCE32_STATE_LEN);
    let frame_at = 128;
    let heap_at = frame_at + SOURCE32_FRAME_LEN;
    let data_at = heap_at + HIGH_LEN;
    let source_at = data_at + DATA_LEN;
    let tail_at = source_at + 0x20;
    Parts32 {
        registers: registers(bytes),
        frame: bytes[frame_at..heap_at].to_vec(),
        heap: bytes[heap_at..data_at].try_into().unwrap(),
        data: bytes[data_at..source_at].try_into().unwrap(),
        source: bytes[source_at..tail_at].try_into().unwrap(),
        tail: bytes[tail_at..].try_into().unwrap(),
    }
}

fn source32a(bytes: &[u8]) -> Source32aState {
    let parts = parse32(bytes);
    Source32aState {
        registers: parts.registers,
        frame: parts.frame,
        heap: parts.heap,
        data: parts.data,
        source: parts.source,
        tail: parts.tail,
    }
}

fn source32b(bytes: &[u8]) -> Source32bState {
    let parts = parse32(bytes);
    Source32bState {
        registers: parts.registers,
        frame: parts.frame,
        heap: parts.heap,
        data: parts.data,
        source: parts.source,
        tail: parts.tail,
    }
}

fn source32c(bytes: &[u8]) -> Source32cState {
    let parts = parse32(bytes);
    Source32cState {
        registers: parts.registers,
        frame: parts.frame,
        heap: parts.heap,
        data: parts.data,
        source: parts.source,
        tail: parts.tail,
    }
}

fn source60(bytes: &[u8]) -> Source60State {
    assert_eq!(bytes.len(), SOURCE60_STATE_LEN);
    let frame_at = 128;
    let heap_at = frame_at + SOURCE60_FRAME_LEN;
    let data_at = heap_at + HIGH_LEN;
    let source_at = data_at + DATA_LEN;
    let tail_at = source_at + 0x3c;
    Source60State {
        registers: registers(bytes),
        frame: bytes[frame_at..heap_at].to_vec(),
        heap: bytes[heap_at..data_at].try_into().unwrap(),
        data: bytes[data_at..source_at].try_into().unwrap(),
        source: bytes[source_at..tail_at].try_into().unwrap(),
        tail: bytes[tail_at..].try_into().unwrap(),
    }
}

fn warm_source32_state(bytes: &[u8]) -> WarmSource32State {
    const STATE_LEN: usize = 128 + 0x4500 + 0x200 + 0x2800 + 5 * 8 + 0x20;
    assert_eq!(bytes.len(), STATE_LEN);
    let frame_at = 128;
    let low_at = frame_at + 0x4500;
    let high_at = low_at + 0x200;
    let rw_at = high_at + 0x2800;
    let source_at = rw_at + 5 * 8;
    let mut rw = [0u64; 5];
    for (index, slot) in rw.iter_mut().enumerate() {
        let at = rw_at + index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    WarmSource32State {
        registers: registers(bytes),
        frame: bytes[frame_at..low_at].to_vec(),
        low_heap: bytes[low_at..high_at].try_into().unwrap(),
        high_heap: bytes[high_at..rw_at].try_into().unwrap(),
        rw,
        source: bytes[source_at..].try_into().unwrap(),
    }
}

fn load_warm_triple(
    root: &Path,
    case: &str,
) -> (WarmSource32State, WarmSource32State, WarmSource32State) {
    const STATE_LEN: usize = 128 + 0x4500 + 0x200 + 0x2800 + 5 * 8 + 0x20;
    let load = |stage| {
        let bytes = read(&root.join(format!("{case}-{stage}.bin")));
        assert_eq!(bytes.len(), 2 * STATE_LEN);
        warm_source32_state(&bytes[..STATE_LEN])
    };
    (load("initial"), load("two_pass"), load("final"))
}

fn source60_input_state(bytes: &[u8]) -> Source60InputState {
    const STATE_LEN: usize = 128 + 0x4500 + 0x5000 + 0x3c;
    assert_eq!(bytes.len(), STATE_LEN);
    let frame_at = 128;
    let data_at = frame_at + 0x4500;
    let output_at = data_at + 0x5000;
    Source60InputState {
        registers: registers(bytes),
        frame: bytes[frame_at..data_at].to_vec(),
        data: bytes[data_at..output_at].try_into().unwrap(),
        output: bytes[output_at..].try_into().unwrap(),
    }
}

fn load_source60_quadruple(
    root: &Path,
    case: &str,
) -> (
    Source60InputState,
    Source60InputState,
    Source60InputState,
    Source60InputState,
) {
    const STATE_LEN: usize = 128 + 0x4500 + 0x5000 + 0x3c;
    let load = |stage| {
        let bytes = read(&root.join(format!("{case}.{stage}.bin")));
        assert_eq!(bytes.len(), 2 * STATE_LEN);
        source60_input_state(&bytes[..STATE_LEN])
    };
    (load("a"), load("b"), load("c"), load("d"))
}

fn load_source60_seed_initial(root: &Path, case: &str) -> Source60SeedState {
    const STATE_LEN: usize = 128 + 0x4500 + 0x2800 + 0x5000 + 0x3c;
    let bytes = read(&root.join(format!("{case}.bin")));
    assert_eq!(bytes.len(), 2 * STATE_LEN);
    let bytes = &bytes[..STATE_LEN];
    let frame_at = 128;
    let high_at = frame_at + 0x4500;
    let data_at = high_at + 0x2800;
    let output_at = data_at + 0x5000;
    Source60SeedState {
        registers: registers(bytes),
        frame: bytes[frame_at..high_at].to_vec(),
        high: bytes[high_at..data_at].try_into().unwrap(),
        data: bytes[data_at..output_at].try_into().unwrap(),
        output: bytes[output_at..].try_into().unwrap(),
    }
}

fn load_source60_prevbuf_initial(root: &Path, case: &str) -> Source60PrevBufState {
    const STATE_LEN: usize = 128 + 0x4500 + 8 + 8 + 0x3c;
    let bytes = read(&root.join(format!("{case}.bin")));
    assert_eq!(bytes.len(), 2 * STATE_LEN);
    let bytes = &bytes[..STATE_LEN];
    let frame_at = 128;
    let address_at = frame_at + 0x4500;
    let input_at = address_at + 8;
    let output_at = input_at + 8;
    Source60PrevBufState {
        registers: registers(bytes),
        frame: bytes[frame_at..address_at].to_vec(),
        input_address: u64::from_le_bytes(bytes[address_at..input_at].try_into().unwrap()),
        input: bytes[input_at..output_at].try_into().unwrap(),
        output: bytes[output_at..].try_into().unwrap(),
    }
}

fn cold_stage(bytes: &[u8]) -> ColdStageState {
    assert_eq!(bytes.len(), COLD_STAGE_STATE_LEN);
    let frame_at = 128;
    let cold_at = frame_at + COLD_FRAME_LEN;
    let address_at = cold_at + COLD_LEN;
    let input_at = address_at + 8;
    ColdStageState {
        registers: registers(bytes),
        frame: bytes[frame_at..cold_at].to_vec(),
        cold: bytes[cold_at..address_at].try_into().unwrap(),
        input_address: u64::from_le_bytes(bytes[address_at..input_at].try_into().unwrap()),
        input: bytes[input_at..].try_into().unwrap(),
    }
}

fn mixer_state(bytes: &[u8]) -> MixerGenesisState {
    assert_eq!(bytes.len(), MIXER_STATE_LEN);
    let frame_at = 128;
    let heap_at = frame_at + MIXER_FRAME_LEN;
    let depot_at = heap_at + HEAP_LEN;
    let data_at = depot_at + DEPOT_LEN;
    MixerGenesisState {
        registers: registers(bytes),
        frame: bytes[frame_at..heap_at].to_vec(),
        heap: bytes[heap_at..depot_at].try_into().unwrap(),
        depot: bytes[depot_at..data_at].try_into().unwrap(),
        data: bytes[data_at..].try_into().unwrap(),
    }
}

fn digest_inputs(bytes: &[u8]) -> DigestInputs {
    const STATE_LEN: usize = 128 + MIXER_FRAME_LEN + DEPOT_LEN;
    assert!(bytes.len() >= STATE_LEN);
    let frame = &bytes[128..128 + MIXER_FRAME_LEN];
    let word = |displacement: usize| {
        let at = 0x5000 - displacement;
        u64::from_le_bytes(frame[at..at + 8].try_into().unwrap()) as u32
    };
    let registers = registers(bytes);
    DigestInputs {
        a0: registers[2] as u32,
        a4: registers[3] as u32,
        a8: word(0xc0),
        ac: registers[14] as u32,
        b0: word(0xb8),
        b4: word(0x40),
        b8: word(0x68),
        bc: registers[8] as u32,
    }
}

fn assert_register_heap_depot(
    actual: &MixerGenesisState,
    expected: &MixerGenesisState,
    label: &str,
) {
    assert!(
        actual.registers == expected.registers
            && actual.heap == expected.heap
            && actual.depot == expected.depot,
        "{label}: register/heap/depot state diverged"
    );
}

fn assert_non_frame_state(actual: &MixerGenesisState, expected: &MixerGenesisState, label: &str) {
    assert_register_heap_depot(actual, expected, label);
    assert!(
        actual.data == expected.data,
        "{label}: relocated RW diverged"
    );
}

fn assert_projected_state(actual: &MixerGenesisState, expected: &MixerGenesisState, label: &str) {
    assert_non_frame_state(actual, expected, label);
    let unexpected: Vec<usize> = actual
        .frame
        .iter()
        .zip(&expected.frame)
        .enumerate()
        .filter_map(|(index, (left, right))| (left != right).then_some(index))
        .filter(|index| {
            !UNMODELLED_PROLOGUE_SCRATCH
                .iter()
                .any(|(start, length)| (*start..*start + *length).contains(index))
        })
        .collect();
    assert!(
        unexpected.is_empty(),
        "{label}: downstream-visible frame offsets diverged: {unexpected:x?}"
    );
}

#[test]
fn generated_cold_heap_feeds_the_complete_same_process_mixer_chain() {
    let Some(root) = std::env::var_os("PERUN_COLD_HEAP_CHAIN_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_COLD_HEAP_CHAIN_DIR unset -- skipping the private cold-heap chain");
        return;
    };
    let mut complete_cpim = 0usize;
    let mut generated_inputs = 0usize;
    let warm_root = std::env::var_os("PERUN_WARM_SOURCE32_DIR").map(PathBuf::from);
    let source60_inputs_root = std::env::var_os("PERUN_SOURCE60_INPUTS_DIR").map(PathBuf::from);
    let source60_seed_root = std::env::var_os("PERUN_SOURCE60_SEED_DIR").map(PathBuf::from);
    let source60_prevbuf_root = std::env::var_os("PERUN_SOURCE60_PREVBUF_DIR").map(PathBuf::from);
    for case in ["case1", "case2"] {
        let load = |suffix: &str| read(&root.join(format!("{case}.{suffix}.bin")));

        if std::env::var_os("PERUN_COLD_SOURCE32_GP_CENSUS").is_some() {
            let previous_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            macro_rules! census {
                ($label:expr, $make:expr, $transform:expr, $setup:expr) => {{
                    let expected = {
                        let mut probe = $make;
                        $setup(&mut probe);
                        let generated = $transform(&mut probe);
                        (generated, probe.frame.clone())
                    };
                    for index in 0..16 {
                        let mut probe = $make;
                        $setup(&mut probe);
                        probe.registers[index] = 0;
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            let generated = $transform(&mut probe);
                            (generated, probe.frame)
                        }));
                        let outcome = match result {
                            Ok((generated, frame))
                                if generated == expected.0 && frame == expected.1 =>
                            {
                                "output+frame match"
                            }
                            Ok((generated, _)) if generated == expected.0 => "output-only match",
                            Ok(_) => "mismatch",
                            Err(_) => "panic",
                        };
                        eprintln!("{case}/{}: zero GP[{index}] -> {outcome}", $label);
                    }
                }};
            }
            census!(
                "a",
                source32a(&load("a")),
                transform_source32a,
                |state: &mut Source32aState| state.tail = [0; 0x20]
            );
            let a_out = {
                let mut probe = source32a(&load("a"));
                probe.tail = [0; 0x20];
                transform_source32a(&mut probe)
            };
            census!(
                "b",
                source32b(&load("b")),
                transform_source32b,
                |state: &mut Source32bState| {
                    state.source = a_out;
                    state.tail = a_out;
                }
            );
            let c_bytes = load("c");
            census!(
                "c1",
                source32c(&c_bytes[..SOURCE32_STATE_LEN]),
                transform_start_source32c_pass,
                |_state: &mut Source32cState| {}
            );
            let c1_out = {
                let mut probe = source32c(&c_bytes[..SOURCE32_STATE_LEN]);
                transform_start_source32c_pass(&mut probe)
            };
            let _ = c1_out;
            census!(
                "c2",
                source32c(&c_bytes[SOURCE32_STATE_LEN..]),
                transform_start_source32c_pass,
                |_state: &mut Source32cState| {}
            );
            census!(
                "source60",
                source60(&load("source60")),
                transform_source60,
                |_state: &mut Source60State| {}
            );
            std::panic::set_hook(previous_hook);
        }

        if std::env::var_os("PERUN_COLD_MEMORY_CENSUS").is_some() {
            std::thread::scope(|scope| {
                std::thread::Builder::new()
              .stack_size(256 * 1024 * 1024)
              .spawn_scoped(scope, || {
            let previous_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            macro_rules! memory_census {
                ($label:expr, $make:expr, $transform:expr, $setup:expr, $canon:expr) => {{
                    let expected = {
                        let mut probe = Box::new($make);
                        $setup(&mut probe);
                        $canon(&mut probe);
                        $transform(&mut probe)
                    };
                    for class in ["frame", "heap", "data"] {
                        let mut probe = Box::new($make);
                        $setup(&mut probe);
                        $canon(&mut probe);
                        match class {
                            "frame" => probe.frame = vec![0; probe.frame.len()],
                            "heap" => probe.heap = [0; HIGH_LEN],
                            _ => probe.data = [0; DATA_LEN],
                        }
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            $transform(&mut probe)
                        }));
                        let outcome = match result {
                            Ok(generated) if generated == expected => "output match",
                            Ok(_) => "mismatch",
                            Err(_) => "panic",
                        };
                        eprintln!("{case}/{}: zero {class} -> {outcome}", $label);
                    }
                }};
            }
            memory_census!(
                "a",
                source32a(&load("a")),
                transform_source32a,
                |state: &mut Source32aState| state.tail = [0; 0x20],
                canonicalize_source32a_registers
            );
            let a_out = {
                let mut probe = source32a(&load("a"));
                probe.tail = [0; 0x20];
                transform_source32a(&mut probe)
            };
            memory_census!(
                "b",
                source32b(&load("b")),
                transform_source32b,
                |state: &mut Source32bState| {
                    state.source = a_out;
                    state.tail = a_out;
                },
                canonicalize_source32b_registers
            );
            let c_bytes = load("c");
            memory_census!(
                "c1",
                source32c(&c_bytes[..SOURCE32_STATE_LEN]),
                transform_start_source32c_pass,
                |_state: &mut Source32cState| {},
                canonicalize_start_source32c_pass1_registers
            );
            memory_census!(
                "c2",
                source32c(&c_bytes[SOURCE32_STATE_LEN..]),
                transform_start_source32c_pass,
                |_state: &mut Source32cState| {},
                canonicalize_start_source32c_pass2_registers
            );
            memory_census!(
                "source60",
                source60(&load("source60")),
                transform_source60,
                |state: &mut Source60State| state.tail = [0; 0x3c],
                canonicalize_source60_registers
            );
            std::panic::set_hook(previous_hook);
              })
              .unwrap()
              .join()
              .unwrap();
            });
        }

        let mut a = source32a(&load("a"));
        if let Some(warm_root) = warm_root.as_deref() {
            let (mut initial, mut two_pass, mut final_state) = load_warm_triple(warm_root, case);
            initial.source = [0; 0x20];
            canonicalize_source32_initial_registers(&mut initial);
            canonicalize_source32_two_pass_registers(&mut two_pass);
            canonicalize_source32_final_registers(&mut final_state);
            canonicalize_source32_initial_memory(&mut initial);
            canonicalize_source32_two_pass_memory(&mut two_pass);
            canonicalize_source32_final_memory(&mut final_state);
            let generated_warm =
                generate_warm_source32(&mut initial, &mut two_pass, &mut final_state);
            assert!(
                generated_warm == a.source,
                "{case}: generated warm source32 != captured source32a input"
            );
            a.source = generated_warm;
            generated_inputs += 1;
        }
        a.tail = [0; 0x20];
        canonicalize_source32a_registers(&mut a);
        canonicalize_source32a_memory(&mut a);
        let a_output = transform_source32a(&mut a);
        let mut b = source32b(&load("b"));
        assert!(
            a_output == b.source && a_output == b.tail,
            "{case}: A/B boundary"
        );
        b.source = a_output;
        b.tail = a_output;
        canonicalize_source32b_registers(&mut b);
        canonicalize_source32b_memory(&mut b);
        let b_output = transform_source32b(&mut b);

        let c_bytes = load("c");
        assert_eq!(c_bytes.len(), 2 * SOURCE32_STATE_LEN);
        let mut c = source32c(&c_bytes[..SOURCE32_STATE_LEN]);
        let mut middle = source32c(&c_bytes[SOURCE32_STATE_LEN..]);
        assert!(
            b_output == c.source && b_output == c.tail,
            "{case}: B/C boundary"
        );
        c.source = b_output;
        c.tail = b_output;
        canonicalize_start_source32c_pass1_registers(&mut c);
        canonicalize_start_source32c_memory(&mut c);
        let first = transform_start_source32c_pass(&mut c);
        assert!(
            first == middle.source && first == middle.tail,
            "{case}: C-pass boundary"
        );
        middle.source = first;
        middle.tail = first;
        canonicalize_start_source32c_pass2_registers(&mut middle);
        canonicalize_start_source32c_memory(&mut middle);
        let source32 = transform_start_source32c_pass(&mut middle);

        let mut d4 = cold_stage(&load("d4"));
        assert!(
            source32.as_slice() == &d4.cold[0x04..0x24],
            "{case}: C/D4 boundary"
        );
        d4.cold = [0; COLD_LEN];
        canonicalize_cold_d4_registers(&mut d4);
        canonicalize_cold_d4_memory(&mut d4);
        transform_cold_d4(&mut d4);
        let d4_output: [u8; 0x20] = d4.cold[0x28..0x48].try_into().unwrap();

        let mut source60_state = source60(&load("source60"));
        if let Some(inputs_root) = source60_inputs_root.as_deref() {
            let (mut input_a, mut input_b, mut input_c, mut input_d) =
                load_source60_quadruple(inputs_root, case);
            canonicalize_source60_input_a_registers(&mut input_a);
            canonicalize_source60_input_b_registers(&mut input_b);
            canonicalize_source60_input_c_registers(&mut input_c);
            canonicalize_source60_input_d_registers(&mut input_d);
            canonicalize_source60_input_a_memory(&mut input_a);
            canonicalize_source60_input_b_memory(&mut input_b);
            canonicalize_source60_input_c_memory(&mut input_c);
            canonicalize_source60_input_d_memory(&mut input_d);
            let generated_input = if let (Some(prevbuf_root), Some(seed_root)) = (
                source60_prevbuf_root.as_deref(),
                source60_seed_root.as_deref(),
            ) {
                let mut prevbuf = load_source60_prevbuf_initial(prevbuf_root, case);
                apply_canonical_input(&mut prevbuf);
                canonicalize_entry_registers(&mut prevbuf);
                canonicalize_entry_frame(&mut prevbuf);
                let mut seed = load_source60_seed_initial(seed_root, case);
                canonicalize_seed_registers(&mut seed);
                canonicalize_seed_frame(&mut seed);
                canonicalize_seed_high_data(&mut seed);
                let generated = generate_source60_input_from_prevbuf(
                    &mut prevbuf,
                    &mut seed,
                    &mut input_a,
                    &mut input_b,
                    &mut input_c,
                    &mut input_d,
                );
                generated_inputs += 2;
                generated
            } else if let Some(seed_root) = source60_seed_root.as_deref() {
                let mut seed = load_source60_seed_initial(seed_root, case);
                canonicalize_seed_registers(&mut seed);
                canonicalize_seed_frame(&mut seed);
                canonicalize_seed_high_data(&mut seed);
                let generated = generate_source60_input_from_seed(
                    &mut seed,
                    &mut input_a,
                    &mut input_b,
                    &mut input_c,
                    &mut input_d,
                );
                generated_inputs += 1;
                generated
            } else {
                generate_source60_input(&mut input_a, &mut input_b, &mut input_c, &mut input_d)
            };
            assert!(
                generated_input == source60_state.source,
                "{case}: generated source60 input != captured source60 input"
            );
            source60_state.source = generated_input;
            generated_inputs += 1;
        }
        source60_state.tail = [0; 0x3c];
        canonicalize_source60_registers(&mut source60_state);
        canonicalize_source60_memory(&mut source60_state);
        let source60_output = transform_source60(&mut source60_state);

        let mut f8 = cold_stage(&load("f8"));
        assert!(
            d4_output.as_slice() == &f8.cold[0x28..0x48],
            "{case}: D4/F8 boundary"
        );
        assert!(
            source60_output.as_slice() == &f8.cold[0x48..0x84],
            "{case}: 60/F8 boundary"
        );
        f8.cold = [0; COLD_LEN];
        canonicalize_cold_f8_registers(&mut f8);
        canonicalize_cold_f8_memory(&mut f8);
        transform_cold_f8(&mut f8);
        let f8_output: [u8; 0x0c] = f8.cold[0x94..0xa0].try_into().unwrap();

        let fields = ColdHeapFields {
            source32,
            d4: d4_output,
            source60: source60_output,
            f8: f8_output,
        };
        let epoch = u32::from_be_bytes(load("epoch").try_into().unwrap());
        let generated_heap = assemble_cold_heap(&fields, epoch);
        let expected_heap: [u8; HEAP_LEN] = load("heap").try_into().unwrap();
        let heap_mismatches: Vec<usize> = (0..HEAP_LEN)
            .filter(|&index| generated_heap[index] != expected_heap[index])
            .collect();
        assert!(
            heap_mismatches.is_empty(),
            "{case}: assembled cold heap diverged at {heap_mismatches:x?}"
        );

        let pre = mixer_state(&load("pre"));
        assert_eq!(
            pre.heap, [0; HEAP_LEN],
            "{case}: captured pre-planter heap was not removed"
        );
        let spim_bytes = load("spim");
        let spim = Spim::parse(&spim_bytes).expect("valid private SPIM");
        let post = mixer_state(&load("post"));
        let expected_final = mixer_state(&load("final"));

        let mut planted = pre.clone();
        planted.heap = generated_heap;
        transform_planter(&mut planted, &spim);
        assert_projected_state(&planted, &post, &format!("{case}/generated-heap planter"));

        let mut combined = pre;
        combined.heap = generated_heap;
        transform_from_pre_planter(&mut combined, &spim);
        assert_projected_state(
            &combined,
            &expected_final,
            &format!("{case}/generated-heap pre-to-mixer"),
        );
        assert_eq!(&combined.heap[COLD_HEAP_LEN..], &[0; 0x10]);

        let cpim = load("cpim");
        assert_eq!(cpim.len(), 0x114);
        let mut mixer = combined.to_mixer_state();
        let actual = body_a(&mut mixer);
        assert!(
            actual.as_slice() == &cpim[0x18..0xb8],
            "{case}: generated cold heap -> body-A diverged"
        );

        let entropy: [u8; 40] = load("entropy").try_into().unwrap();
        let native_pre = mixer_state(&load("pre"));
        let mut exact_frame = native_pre.clone();
        for &(start, length) in REQUIRED_FRAME_SEGMENTS {
            exact_frame.frame[start..start + length].fill(0);
        }
        for &(offset, _) in RELOCATED_RW_WORDS {
            exact_frame.data[offset..offset + 8].fill(0);
        }
        apply_genesis(
            &mut exact_frame,
            &entropy,
            PrePlanterLayout::CANONICAL_ANDROID,
        );
        assert!(
            exact_frame.frame == native_pre.frame,
            "{case}: generated required pre-planter frame bytes diverged"
        );
        assert!(
            exact_frame.data == native_pre.data,
            "{case}: generated relocated RW words diverged"
        );
        exact_frame.heap = generated_heap;
        transform_from_pre_planter(&mut exact_frame, &spim);
        assert_projected_state(
            &exact_frame,
            &expected_final,
            &format!("{case}/generated-frame pre-to-mixer"),
        );
        let mut mixer = exact_frame.to_mixer_state();
        let actual = body_a(&mut mixer);
        assert!(
            actual.as_slice() == &cpim[0x18..0xb8],
            "{case}: generated pre-frame -> body-A diverged"
        );

        let mut zero_frame = native_pre;
        zero_frame.frame.fill(0);
        zero_frame.data.fill(0);
        apply_genesis(
            &mut zero_frame,
            &entropy,
            PrePlanterLayout::CANONICAL_ANDROID,
        );
        zero_frame.heap = generated_heap;
        transform_from_pre_planter(&mut zero_frame, &spim);
        assert_register_heap_depot(
            &zero_frame,
            &expected_final,
            &format!("{case}/zero-frame-rw pre-to-mixer"),
        );
        let mut mixer = zero_frame.to_mixer_state();
        let actual = body_a(&mut mixer);
        assert!(
            actual.as_slice() == &cpim[0x18..0xb8],
            "{case}: zero-frame/RW genesis -> body-A diverged"
        );

        let mut canonical = mixer_state(&load("pre"));
        canonical.frame.fill(0);
        canonical.data.fill(0);
        apply_canonical_genesis(
            &mut canonical,
            &entropy,
            PrePlanterLayout::CANONICAL_ANDROID,
        );
        let rbp = canonical.registers[6];
        for (index, &value) in canonical.registers.iter().enumerate() {
            assert_eq!(value, if index == 6 { rbp } else { 0 });
        }
        canonical.heap = generated_heap;
        transform_from_pre_planter(&mut canonical, &spim);
        assert!(
            canonical.heap == expected_final.heap && canonical.depot == expected_final.depot,
            "{case}: canonical GP ABI changed final heap/depot"
        );
        let mut mixer = canonical.to_mixer_state();
        let actual = body_a(&mut mixer);
        assert!(
            actual.as_slice() == &cpim[0x18..0xb8],
            "{case}: canonical GP ABI -> body-A diverged"
        );

        if root.join(format!("{case}.digest.bin")).exists() {
            let digest = digest_inputs(&load("digest"));
            let actual_cpim = generate_cpim_from_cold_state(ColdStartInputs {
                spim: spim.clone(),
                entropy,
                layout: PrePlanterLayout::CANONICAL_ANDROID,
                mixer: mixer_state(&load("pre")),
                fields: fields.clone(),
                epoch,
                digest,
            });
            assert!(
                actual_cpim.as_slice() == cpim.as_slice(),
                "{case}: complete cold-Start CPIM diverged"
            );
            complete_cpim += 1;
        }

        if std::env::var_os("PERUN_PREPLANTER_GP_CENSUS").is_some() {
            let previous_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            for index in 0..16 {
                let mut probe = mixer_state(&load("pre"));
                probe.frame.fill(0);
                probe.data.fill(0);
                apply_genesis(&mut probe, &entropy, PrePlanterLayout::CANONICAL_ANDROID);
                probe.heap = generated_heap;
                probe.registers[index] = 0;
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut candidate = probe;
                    transform_from_pre_planter(&mut candidate, &spim);
                    let mut mixer = candidate.to_mixer_state();
                    body_a(&mut mixer)
                }));
                let outcome = match result {
                    Ok(actual) if actual.as_slice() == &cpim[0x18..0xb8] => "match",
                    Ok(_) => "body-A mismatch",
                    Err(_) => "panic",
                };
                eprintln!("{case}: zero GP[{index}] -> {outcome}");
            }
            std::panic::set_hook(previous_hook);
        }
    }
    eprintln!(
        "cold Start: 2 lineages, generated heap/frame/RW, RBP-only entry GP, 160/160 body-A bytes; generated independent inputs={generated_inputs}, complete CPIM={complete_cpim}/2"
    );
}

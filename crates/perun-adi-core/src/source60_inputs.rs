// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Four measured producer circuits for the independent 60-byte source input.
//!
//! A executes `15×41+1` instructions, B `3×36+1`, and C/D each `19×36+1`.
//! Each stage has an explicit GP/frame/RW boundary; only the 60-byte output is
//! handed between stages. No Apple image, capture read or native subprocess is
//! used by production.

pub use crate::source60_input_a_core::{
    transform_source60_input_a, transform_source60_input_a_block, transform_source60_input_a_last,
};
pub use crate::source60_input_b_core::transform_source60_input_b;
pub use crate::source60_input_c_core::transform_source60_input_c;
pub use crate::source60_input_d_core::transform_source60_input_d;

pub const DATA_ADDRESS: u64 = 0x7ffff77fb000;
pub const DATA_LEN: usize = 0x5000;
pub const OUTPUT_ADDRESS: u64 = 0x7ffff780f25c;
pub const OUTPUT_LEN: usize = 60;
pub const FRAME_LEN: usize = 0x4500;
pub const LIB_BASE: u64 = 0x7ffff7679000;

/// Canonicalize stage A entry GP measured by independent zero mutations:
/// preserve scalar RCX/RDX/RDI/R8/R10/R14, install canonical static/data
/// pointers in R11/R13/R15, and zero the remaining registers.
pub fn canonicalize_source60_input_a_registers(state: &mut Source60InputState) {
    let (rcx, rdx, rdi, r8, r10, r14) = (
        state.registers[2],
        state.registers[3],
        state.registers[5],
        state.registers[8],
        state.registers[10],
        state.registers[14],
    );
    state.registers = [0; 16];
    state.registers[2] = rcx;
    state.registers[3] = rdx;
    state.registers[5] = rdi;
    state.registers[8] = r8;
    state.registers[10] = r10;
    state.registers[11] = LIB_BASE + 0x186108;
    state.registers[13] = LIB_BASE + 0x184060;
    state.registers[14] = r14;
    state.registers[15] = LIB_BASE + 0x186158;
}

fn canonicalize_source60_input_bcd_registers(
    state: &mut Source60InputState,
    r11_frame_delta: u64,
    r14_output_offset: u64,
) {
    let (rbx, rdx, rdi, rbp) = (
        state.registers[1],
        state.registers[3],
        state.registers[5],
        state.registers[6],
    );
    state.registers = [0; 16];
    state.registers[1] = rbx;
    state.registers[3] = rdx;
    state.registers[5] = rdi;
    state.registers[6] = rbp;
    state.registers[8] = LIB_BASE + 0x24a90;
    state.registers[9] = LIB_BASE + 0x44c20;
    state.registers[11] = rbp.wrapping_sub(r11_frame_delta);
    state.registers[12] = LIB_BASE + 0x14150;
    state.registers[13] = LIB_BASE + 0x186158;
    state.registers[14] = OUTPUT_ADDRESS + r14_output_offset;
    state.registers[15] = LIB_BASE + 0x186108;
}

/// Canonicalize stage B entry GP (see the B/C/D helper for pointers).
pub fn canonicalize_source60_input_b_registers(state: &mut Source60InputState) {
    canonicalize_source60_input_bcd_registers(state, 0x43d0, 0x10);
}

/// Canonicalize stage C entry GP (see the B/C/D helper for pointers).
pub fn canonicalize_source60_input_c_registers(state: &mut Source60InputState) {
    canonicalize_source60_input_bcd_registers(state, 0x4420, 0x14);
}

/// Canonicalize stage D entry GP (see the B/C/D helper for pointers).
pub fn canonicalize_source60_input_d_registers(state: &mut Source60InputState) {
    canonicalize_source60_input_bcd_registers(state, 0x4400, 0x28);
}

/// Canonicalize stage A entry frame/RW to the measured read-before-write
/// subset. Stage A touches no frame bytes. The RW qword at `0x4108` is
/// derived as `DATA_ADDRESS+0x4080`; the remaining RW bytes (the qword at
/// `0x23d0` and dwords at `0x4084`/`0x4158`) are explicit semantic inputs
/// preserved from the caller. Every other frame/RW byte is zeroed.
pub fn canonicalize_source60_input_a_memory(state: &mut Source60InputState) {
    let mut qword_23d0 = [0u8; 8];
    qword_23d0.copy_from_slice(&state.data[0x23d0..0x23d8]);
    let mut dword_4084 = [0u8; 4];
    dword_4084.copy_from_slice(&state.data[0x4084..0x4088]);
    let mut dword_4158 = [0u8; 4];
    dword_4158.copy_from_slice(&state.data[0x4158..0x415c]);
    state.frame = vec![0; FRAME_LEN];
    state.data = [0; DATA_LEN];
    state.data[0x23d0..0x23d8].copy_from_slice(&qword_23d0);
    state.data[0x4084..0x4088].copy_from_slice(&dword_4084);
    state.data[0x4108..0x4110].copy_from_slice(&(DATA_ADDRESS + 0x4080).to_le_bytes());
    state.data[0x4158..0x415c].copy_from_slice(&dword_4158);
}

fn canonicalize_source60_input_bcd_memory(
    state: &mut Source60InputState,
    frame_range: (usize, usize),
) {
    let (lo, hi) = frame_range;
    let mut frame_bytes = Vec::new();
    frame_bytes.extend_from_slice(&state.frame[lo..hi]);
    let mut dword_4084 = [0u8; 4];
    dword_4084.copy_from_slice(&state.data[0x4084..0x4088]);
    let mut dword_4158 = [0u8; 4];
    dword_4158.copy_from_slice(&state.data[0x4158..0x415c]);
    state.frame = vec![0; FRAME_LEN];
    state.data = [0; DATA_LEN];
    state.frame[lo..hi].copy_from_slice(&frame_bytes);
    state.data[0x4084..0x4088].copy_from_slice(&dword_4084);
    state.data[0x4108..0x4110].copy_from_slice(&(DATA_ADDRESS + 0x4080).to_le_bytes());
    state.data[0x4158..0x415c].copy_from_slice(&dword_4158);
}

/// Canonicalize stage B entry frame/RW (see the B/C/D helper).
pub fn canonicalize_source60_input_b_memory(state: &mut Source60InputState) {
    canonicalize_source60_input_bcd_memory(state, (0x131, 0x134));
}

/// Canonicalize stage C entry frame/RW (see the B/C/D helper).
pub fn canonicalize_source60_input_c_memory(state: &mut Source60InputState) {
    canonicalize_source60_input_bcd_memory(state, (0xe1, 0xf4));
}

/// Canonicalize stage D entry frame/RW (see the B/C/D helper).
pub fn canonicalize_source60_input_d_memory(state: &mut Source60InputState) {
    canonicalize_source60_input_bcd_memory(state, (0x101, 0x114));
}

#[derive(Clone)]
pub struct Source60InputState {
    pub registers: [u64; 16],
    pub frame: Vec<u8>,
    pub data: [u8; DATA_LEN],
    pub output: [u8; OUTPUT_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidSource60InputFrame;

impl core::fmt::Display for InvalidSource60InputFrame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "source60-input frame must be exactly {FRAME_LEN} bytes")
    }
}

impl std::error::Error for InvalidSource60InputFrame {}

impl Source60InputState {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        data: [u8; DATA_LEN],
        output: [u8; OUTPUT_LEN],
    ) -> Result<Self, InvalidSource60InputFrame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidSource60InputFrame);
        }
        Ok(Self {
            registers,
            frame,
            data,
            output,
        })
    }
}

/// Generate the previous buffer, install it into the seed state, and then
/// generate the complete source60 input from that seed.
pub fn generate_source60_input_from_prevbuf(
    prevbuf: &mut crate::source60_prevbuf::Source60PrevBufState,
    seed: &mut crate::source60_seed::Source60SeedState,
    a: &mut Source60InputState,
    b: &mut Source60InputState,
    c: &mut Source60InputState,
    d: &mut Source60InputState,
) -> [u8; OUTPUT_LEN] {
    let previous = crate::source60_prevbuf::transform_source60_prevbuf(prevbuf);
    seed.output = [0; OUTPUT_LEN];
    seed.output[..16].copy_from_slice(&previous);
    generate_source60_input_from_seed(seed, a, b, c, d)
}

/// Generate the seed, install it as stage A's only initial output bytes, and
/// execute all four measured boundaries. Stage A output bytes `16..60` start
/// at zero; B/C/D overwrite them through the linked handoff.
pub fn generate_source60_input_from_seed(
    seed: &mut crate::source60_seed::Source60SeedState,
    a: &mut Source60InputState,
    b: &mut Source60InputState,
    c: &mut Source60InputState,
    d: &mut Source60InputState,
) -> [u8; OUTPUT_LEN] {
    let generated = crate::source60_seed::transform_source60_seed(seed);
    a.output = [0; OUTPUT_LEN];
    a.output[..16].copy_from_slice(&generated);
    generate_source60_input(a, b, c, d)
}

/// Execute all four measured boundaries and return the complete source input.
pub fn generate_source60_input(
    a: &mut Source60InputState,
    b: &mut Source60InputState,
    c: &mut Source60InputState,
    d: &mut Source60InputState,
) -> [u8; OUTPUT_LEN] {
    transform_source60_input_a(a);
    b.output = a.output;
    transform_source60_input_b(b);
    c.output = b.output;
    transform_source60_input_c(c);
    d.output = c.output;
    transform_source60_input_d(d);
    d.output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    const STATE_LEN: usize = 128 + FRAME_LEN + DATA_LEN + OUTPUT_LEN;

    fn parse(bytes: &[u8]) -> Source60InputState {
        assert_eq!(bytes.len(), STATE_LEN);
        let mut registers = [0u64; 16];
        for (index, slot) in registers.iter_mut().enumerate() {
            let at = index * 8;
            *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        }
        let frame_at = 128;
        let data_at = frame_at + FRAME_LEN;
        let output_at = data_at + DATA_LEN;
        Source60InputState {
            registers,
            frame: bytes[frame_at..data_at].to_vec(),
            data: bytes[data_at..output_at].try_into().unwrap(),
            output: bytes[output_at..].try_into().unwrap(),
        }
    }

    fn load_pair(root: &Path, case: &str, stage: &str) -> (Source60InputState, Source60InputState) {
        let bytes = std::fs::read(root.join(format!("{case}.{stage}.bin"))).unwrap();
        assert_eq!(bytes.len(), 2 * STATE_LEN);
        (parse(&bytes[..STATE_LEN]), parse(&bytes[STATE_LEN..]))
    }

    fn assert_state(actual: &Source60InputState, expected: &Source60InputState, label: &str) {
        let gp_mismatches: Vec<usize> = (0..16)
            .filter(|&index| actual.registers[index] != expected.registers[index])
            .collect();
        assert!(
            gp_mismatches.is_empty(),
            "{label}: GP mismatches {gp_mismatches:?}"
        );
        let frame_mismatches: Vec<usize> = (0..FRAME_LEN)
            .filter(|&index| actual.frame[index] != expected.frame[index])
            .collect();
        assert!(
            frame_mismatches.is_empty(),
            "{label}: frame mismatch count={}, first={:?}",
            frame_mismatches.len(),
            frame_mismatches.first()
        );
        let data_mismatches: Vec<usize> = (0..DATA_LEN)
            .filter(|&index| actual.data[index] != expected.data[index])
            .collect();
        assert!(
            data_mismatches.is_empty(),
            "{label}: RW mismatch count={}, first={:?}",
            data_mismatches.len(),
            data_mismatches.first()
        );
        let mismatches: Vec<usize> = (0..OUTPUT_LEN)
            .filter(|&index| actual.output[index] != expected.output[index])
            .collect();
        assert!(
            mismatches.is_empty(),
            "{label}: output mismatches {mismatches:?}"
        );
    }

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(
            Source60InputState::new([0; 16], vec![0; 15], [0; DATA_LEN], [0; OUTPUT_LEN]).is_err()
        );
    }

    #[test]
    fn all_four_stages_match_and_link_on_two_lineages() {
        let Some(root) = std::env::var_os("PERUN_SOURCE60_INPUTS_DIR").map(PathBuf::from) else {
            eprintln!("PERUN_SOURCE60_INPUTS_DIR unset -- skipping source60-input gate");
            return;
        };
        for case in ["case1", "case2"] {
            let (mut a, expected_a) = load_pair(&root, case, "a");
            let (mut b, expected_b) = load_pair(&root, case, "b");
            let (mut c, expected_c) = load_pair(&root, case, "c");
            let (mut d, expected_d) = load_pair(&root, case, "d");

            let mut individual = a.clone();
            transform_source60_input_a(&mut individual);
            assert_state(&individual, &expected_a, &format!("{case}/a"));
            let mut individual = b.clone();
            transform_source60_input_b(&mut individual);
            assert_state(&individual, &expected_b, &format!("{case}/b"));
            let mut individual = c.clone();
            transform_source60_input_c(&mut individual);
            assert_state(&individual, &expected_c, &format!("{case}/c"));
            let mut individual = d.clone();
            transform_source60_input_d(&mut individual);
            assert_state(&individual, &expected_d, &format!("{case}/d"));

            let mut canonical = a.clone();
            canonicalize_source60_input_a_registers(&mut canonical);
            transform_source60_input_a(&mut canonical);
            assert!(
                canonical.output == expected_a.output && canonical.frame == expected_a.frame,
                "{case}/a: canonical GP output/frame diverged"
            );
            let mut canonical = b.clone();
            canonicalize_source60_input_b_registers(&mut canonical);
            transform_source60_input_b(&mut canonical);
            assert!(
                canonical.output == expected_b.output && canonical.frame == expected_b.frame,
                "{case}/b: canonical GP output/frame diverged"
            );
            let mut canonical = c.clone();
            canonicalize_source60_input_c_registers(&mut canonical);
            transform_source60_input_c(&mut canonical);
            assert!(
                canonical.output == expected_c.output && canonical.frame == expected_c.frame,
                "{case}/c: canonical GP output/frame diverged"
            );
            let mut canonical = d.clone();
            canonicalize_source60_input_d_registers(&mut canonical);
            transform_source60_input_d(&mut canonical);
            assert!(
                canonical.output == expected_d.output && canonical.frame == expected_d.frame,
                "{case}/d: canonical GP output/frame diverged"
            );

            let mut canonical = a.clone();
            canonicalize_source60_input_a_registers(&mut canonical);
            canonicalize_source60_input_a_memory(&mut canonical);
            transform_source60_input_a(&mut canonical);
            assert!(
                canonical.output == expected_a.output,
                "{case}/a: canonical GP/memory output diverged"
            );
            let mut canonical = b.clone();
            canonicalize_source60_input_b_registers(&mut canonical);
            canonicalize_source60_input_b_memory(&mut canonical);
            transform_source60_input_b(&mut canonical);
            assert!(
                canonical.output == expected_b.output,
                "{case}/b: canonical GP/memory output diverged"
            );
            let mut canonical = c.clone();
            canonicalize_source60_input_c_registers(&mut canonical);
            canonicalize_source60_input_c_memory(&mut canonical);
            transform_source60_input_c(&mut canonical);
            assert!(
                canonical.output == expected_c.output,
                "{case}/c: canonical GP/memory output diverged"
            );
            let mut canonical = d.clone();
            canonicalize_source60_input_d_registers(&mut canonical);
            canonicalize_source60_input_d_memory(&mut canonical);
            transform_source60_input_d(&mut canonical);
            assert!(
                canonical.output == expected_d.output,
                "{case}/d: canonical GP/memory output diverged"
            );

            if std::env::var_os("PERUN_SOURCE60_INPUTS_GP_CENSUS").is_some() {
                let previous_hook = std::panic::take_hook();
                std::panic::set_hook(Box::new(|_| {}));
                type TransformFn = fn(&mut Source60InputState);
                let transforms: [(&str, TransformFn); 4] = [
                    ("a", transform_source60_input_a),
                    ("b", transform_source60_input_b),
                    ("c", transform_source60_input_c),
                    ("d", transform_source60_input_d),
                ];
                for (stage_name, transform) in transforms {
                    for index in 0..16 {
                        let (mut probe, probe_expected) = load_pair(&root, case, stage_name);
                        probe.registers[index] = 0;
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            transform(&mut probe);
                            probe
                        }));
                        let outcome = match result {
                            Ok(final_state)
                                if final_state.output == probe_expected.output
                                    && final_state.frame == probe_expected.frame =>
                            {
                                "output+frame match"
                            }
                            Ok(final_state) if final_state.output == probe_expected.output => {
                                "output-only match"
                            }
                            Ok(_) => "mismatch",
                            Err(_) => "panic",
                        };
                        eprintln!("{case}/{stage_name}: zero GP[{index}] -> {outcome}");
                    }
                }
                std::panic::set_hook(previous_hook);
            }

            if std::env::var_os("PERUN_SOURCE60_INPUTS_MEMORY_CENSUS").is_some() {
                let previous_hook = std::panic::take_hook();
                std::panic::set_hook(Box::new(|_| {}));
                type TransformFn = fn(&mut Source60InputState);
                type CanonFn = fn(&mut Source60InputState);
                struct Spec {
                    name: &'static str,
                    transform: TransformFn,
                    canonicalize: CanonFn,
                    frame_ranges: &'static [(usize, usize)],
                    data_ranges: &'static [(usize, usize)],
                }
                const DATA_A: &[(usize, usize)] = &[
                    (0x23d0, 0x23d8),
                    (0x4084, 0x4088),
                    (0x4108, 0x4110),
                    (0x4158, 0x415c),
                ];
                const DATA_BCD: &[(usize, usize)] =
                    &[(0x4084, 0x4088), (0x4108, 0x4110), (0x4158, 0x415c)];
                let specs = [
                    Spec {
                        name: "a",
                        transform: transform_source60_input_a,
                        canonicalize: canonicalize_source60_input_a_registers,
                        frame_ranges: &[],
                        data_ranges: DATA_A,
                    },
                    Spec {
                        name: "b",
                        transform: transform_source60_input_b,
                        canonicalize: canonicalize_source60_input_b_registers,
                        frame_ranges: &[(0x131, 0x134)],
                        data_ranges: DATA_BCD,
                    },
                    Spec {
                        name: "c",
                        transform: transform_source60_input_c,
                        canonicalize: canonicalize_source60_input_c_registers,
                        frame_ranges: &[(0xe1, 0xf4)],
                        data_ranges: DATA_BCD,
                    },
                    Spec {
                        name: "d",
                        transform: transform_source60_input_d,
                        canonicalize: canonicalize_source60_input_d_registers,
                        frame_ranges: &[(0x101, 0x114)],
                        data_ranges: DATA_BCD,
                    },
                ];
                for spec in specs {
                    let run = |mut probe: Source60InputState| {
                        (spec.canonicalize)(&mut probe);
                        let expected_output = load_pair(&root, case, spec.name).1.output;
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            (spec.transform)(&mut probe);
                            probe.output
                        }));
                        match result {
                            Ok(output) if output == expected_output => "output match",
                            Ok(_) => "mismatch",
                            Err(_) => "panic",
                        }
                    };
                    let (mut probe, _) = load_pair(&root, case, spec.name);
                    let original_frame = probe.frame.clone();
                    let original_data = probe.data;
                    probe.frame = vec![0; FRAME_LEN];
                    probe.data = [0; DATA_LEN];
                    for (lo, hi) in spec.frame_ranges {
                        probe.frame[*lo..*hi].copy_from_slice(&original_frame[*lo..*hi]);
                    }
                    for (lo, hi) in spec.data_ranges {
                        probe.data[*lo..*hi].copy_from_slice(&original_data[*lo..*hi]);
                    }
                    eprintln!(
                        "{case}/{}: memory keep-RBW-only -> {}",
                        spec.name,
                        run(probe)
                    );
                    for (lo, hi) in spec.frame_ranges {
                        let (mut probe, _) = load_pair(&root, case, spec.name);
                        let original_frame = probe.frame.clone();
                        let original_data = probe.data;
                        probe.frame = vec![0; FRAME_LEN];
                        probe.data = [0; DATA_LEN];
                        for (range_lo, range_hi) in spec.frame_ranges {
                            if range_lo != lo {
                                probe.frame[*range_lo..*range_hi]
                                    .copy_from_slice(&original_frame[*range_lo..*range_hi]);
                            }
                        }
                        for (range_lo, range_hi) in spec.data_ranges {
                            probe.data[*range_lo..*range_hi]
                                .copy_from_slice(&original_data[*range_lo..*range_hi]);
                        }
                        eprintln!(
                            "{case}/{}: memory zero frame range {lo:#x}..{hi:#x} -> {}",
                            spec.name,
                            run(probe)
                        );
                    }
                    for (lo, hi) in spec.data_ranges {
                        let (mut probe, _) = load_pair(&root, case, spec.name);
                        let original_frame = probe.frame.clone();
                        let original_data = probe.data;
                        probe.frame = vec![0; FRAME_LEN];
                        probe.data = [0; DATA_LEN];
                        for (range_lo, range_hi) in spec.frame_ranges {
                            probe.frame[*range_lo..*range_hi]
                                .copy_from_slice(&original_frame[*range_lo..*range_hi]);
                        }
                        for (range_lo, range_hi) in spec.data_ranges {
                            if range_lo != lo {
                                probe.data[*range_lo..*range_hi]
                                    .copy_from_slice(&original_data[*range_lo..*range_hi]);
                            }
                        }
                        eprintln!(
                            "{case}/{}: memory zero data range {lo:#x}..{hi:#x} -> {}",
                            spec.name,
                            run(probe)
                        );
                    }
                    for (lo, hi) in spec.frame_ranges {
                        for offset in *lo..*hi {
                            let (mut probe, _) = load_pair(&root, case, spec.name);
                            probe.frame[offset] ^= 0xff;
                            eprintln!(
                                "{case}/{}: memory xor frame byte {offset:#x} -> {}",
                                spec.name,
                                run(probe)
                            );
                        }
                    }
                    for (lo, hi) in spec.data_ranges {
                        for offset in *lo..*hi {
                            let (mut probe, _) = load_pair(&root, case, spec.name);
                            probe.data[offset] ^= 0xff;
                            eprintln!(
                                "{case}/{}: memory xor data byte {offset:#x} -> {}",
                                spec.name,
                                run(probe)
                            );
                        }
                    }
                }
                std::panic::set_hook(previous_hook);
            }

            let output = generate_source60_input(&mut a, &mut b, &mut c, &mut d);
            assert_state(&a, &expected_a, &format!("{case}/linked-a"));
            assert_state(&b, &expected_b, &format!("{case}/linked-b"));
            assert_state(&c, &expected_c, &format!("{case}/linked-c"));
            assert_state(&d, &expected_d, &format!("{case}/linked-d"));
            assert!(
                output == expected_d.output,
                "{case}: linked source input mismatch"
            );
        }
        eprintln!(
            "source60 input: 4 circuits, 2 lineages, linked output handoff and full checkpoints"
        );
    }

    #[test]
    fn a_matches_every_round_checkpoint() {
        let Some(root) = std::env::var_os("PERUN_SOURCE60_INPUT_A_ROUNDS_DIR").map(PathBuf::from)
        else {
            eprintln!(
                "PERUN_SOURCE60_INPUT_A_ROUNDS_DIR unset -- skipping source60-input A rounds"
            );
            return;
        };
        for case in ["case1", "case2"] {
            let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
            assert_eq!(bytes.len(), 17 * STATE_LEN);
            let mut state = parse(&bytes[..STATE_LEN]);
            for round in 0..16 {
                if round < 15 {
                    transform_source60_input_a_block(&mut state);
                } else {
                    transform_source60_input_a_last(&mut state);
                }
                let at = (round + 1) * STATE_LEN;
                let expected = parse(&bytes[at..at + STATE_LEN]);
                assert_state(&state, &expected, &format!("{case}/round-{}", round + 1));
            }
        }
        eprintln!("source60 input A: 2 lineages, 16 round checkpoints each");
    }
}

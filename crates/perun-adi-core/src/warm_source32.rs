// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Three independent Start source-32 stages over explicit semantic boundaries.
//!
//! The measured source buffer is linked across the stages, but the native gaps
//! that establish each stage's GP/frame state remain separate work. No Apple
//! image, capture read or native subprocess is used by these arithmetic cores.

pub use crate::warm_source32_final_core::transform_source32_final;
pub use crate::warm_source32_initial_core::transform_source32_initial;
pub use crate::warm_source32_two_pass_core::transform_source32_two_pass;

pub const FRAME_LEN: usize = 0x4500;
pub const LOW_HEAP_LEN: usize = 0x200;
pub const HIGH_HEAP_LEN: usize = 0x2800;
pub const RW_WORD_COUNT: usize = 5;
pub const SOURCE32_LEN: usize = 32;

pub const LIB_BASE: u64 = 0x7ffff7679000;
pub const SOURCE_ADDRESS: u64 = 0x7ffff780f2a4;

/// Canonicalize the initial stage entry GP measured by zero mutations:
/// preserve RBP/R9/R12, install the source pointer in RDX, zero the rest.
pub fn canonicalize_source32_initial_registers(state: &mut WarmSource32State) {
    let (rbp, r9, r12) = (state.registers[6], state.registers[9], state.registers[12]);
    state.registers = [0; 16];
    state.registers[3] = SOURCE_ADDRESS;
    state.registers[6] = rbp;
    state.registers[9] = r9;
    state.registers[12] = r12;
}

/// Canonicalize the two-pass stage entry GP measured by zero mutations:
/// preserve the scalar registers and RBP, install the static pointer in
/// RDI and the source pointer in R9, zero the rest.
pub fn canonicalize_source32_two_pass_registers(state: &mut WarmSource32State) {
    let (rax, rcx, rdx, rbp, r8, r10, r11, r13, r14) = (
        state.registers[0],
        state.registers[2],
        state.registers[3],
        state.registers[6],
        state.registers[8],
        state.registers[10],
        state.registers[11],
        state.registers[13],
        state.registers[14],
    );
    state.registers = [0; 16];
    state.registers[0] = rax;
    state.registers[2] = rcx;
    state.registers[3] = rdx;
    state.registers[5] = LIB_BASE + 0x184060;
    state.registers[6] = rbp;
    state.registers[8] = r8;
    state.registers[9] = SOURCE_ADDRESS;
    state.registers[10] = r10;
    state.registers[11] = r11;
    state.registers[13] = r13;
    state.registers[14] = r14;
}

/// Canonicalize the final stage entry GP measured by zero mutations:
/// preserve the scalar registers and RBP, install canonical static/data
/// pointers, zero the rest.
pub fn canonicalize_source32_final_registers(state: &mut WarmSource32State) {
    let (rbx, rcx, rdi, rbp, r9, r10, r12) = (
        state.registers[1],
        state.registers[2],
        state.registers[5],
        state.registers[6],
        state.registers[9],
        state.registers[10],
        state.registers[12],
    );
    state.registers = [0; 16];
    state.registers[1] = rbx;
    state.registers[2] = rcx;
    state.registers[5] = rdi;
    state.registers[6] = rbp;
    state.registers[8] = LIB_BASE + 0x186158;
    state.registers[9] = r9;
    state.registers[10] = r10;
    state.registers[12] = r12;
    state.registers[13] = LIB_BASE + 0x184060;
    state.registers[14] = LIB_BASE + 0x186108;
    state.registers[15] = LIB_BASE + 0x48c0;
}

/// Canonicalize the initial stage entry memory to its measured
/// read-before-write subset (59 frame bytes; no low/high/RW reads).
/// The frame qwords at `0x4498` and `0x44b0` are derived as
/// `RBP-0x44b0` and `SOURCE_ADDRESS`; the remaining frame bytes are
/// explicit semantic inputs preserved from the caller.
pub fn canonicalize_source32_initial_memory(state: &mut WarmSource32State) {
    let rbp = state.registers[6];
    let mut key = [0u8; 31];
    key.copy_from_slice(&state.frame[0x51..0x70]);
    let mut dword_44c8 = [0u8; 4];
    dword_44c8.copy_from_slice(&state.frame[0x44c8..0x44cc]);
    let mut qword_44d0 = [0u8; 8];
    qword_44d0.copy_from_slice(&state.frame[0x44d0..0x44d8]);
    state.frame = vec![0; FRAME_LEN];
    state.low_heap = [0; LOW_HEAP_LEN];
    state.high_heap = [0; HIGH_HEAP_LEN];
    state.rw = [0; RW_WORD_COUNT];
    state.frame[0x51..0x70].copy_from_slice(&key);
    state.frame[0x4498..0x44a0].copy_from_slice(&rbp.wrapping_sub(0x44b0).to_le_bytes());
    state.frame[0x44b0..0x44b8].copy_from_slice(&SOURCE_ADDRESS.to_le_bytes());
    state.frame[0x44c8..0x44cc].copy_from_slice(&dword_44c8);
    state.frame[0x44d0..0x44d8].copy_from_slice(&qword_44d0);
}

/// Canonicalize the two-pass stage entry memory to its measured frame
/// read-before-write subset (280 bytes). The low heap is zeroed and the
/// unused RW word is zeroed; the high heap and used RW words remain
/// explicit semantic inputs preserved from the caller.
pub fn canonicalize_source32_two_pass_memory(state: &mut WarmSource32State) {
    let original = state.frame.clone();
    state.frame = vec![0; FRAME_LEN];
    for (lo, hi) in [
        (0x41b0usize, 0x41b4usize),
        (0x41c8, 0x41cc),
        (0x41d0, 0x41d8),
        (0x41e0, 0x41e4),
        (0x41f0, 0x41f8),
        (0x4208, 0x4210),
        (0x4220, 0x4224),
        (0x4250, 0x4254),
        (0x42e8, 0x42f0),
        (0x4308, 0x4310),
        (0x4350, 0x435c),
        (0x4370, 0x4378),
        (0x4380, 0x4388),
        (0x43a8, 0x43b0),
        (0x43b8, 0x43d4),
        (0x43d8, 0x4438),
        (0x4440, 0x4448),
        (0x4460, 0x4464),
        (0x4468, 0x4470),
        (0x4498, 0x44a0),
        (0x44b0, 0x44b8),
        (0x44c0, 0x44d8),
    ] {
        state.frame[lo..hi].copy_from_slice(&original[lo..hi]);
    }
    state.low_heap = [0; LOW_HEAP_LEN];
    state.rw[1] = 0;
}

/// Canonicalize the final stage entry memory to its measured
/// read-before-write subset (8 frame bytes, 16 low-heap bytes, one RW
/// word; no high-heap reads). The low-heap qword at `0x108` is derived
/// as `LIB+0x186080`; the remaining bytes are explicit semantic inputs
/// preserved from the caller.
pub fn canonicalize_source32_final_memory(state: &mut WarmSource32State) {
    let mut frame_qword = [0u8; 8];
    frame_qword.copy_from_slice(&state.frame[0x30a0..0x30a8]);
    let mut dword_84 = [0u8; 4];
    dword_84.copy_from_slice(&state.low_heap[0x84..0x88]);
    let mut dword_158 = [0u8; 4];
    dword_158.copy_from_slice(&state.low_heap[0x158..0x15c]);
    let rw_word = state.rw[1];
    state.frame = vec![0; FRAME_LEN];
    state.low_heap = [0; LOW_HEAP_LEN];
    state.high_heap = [0; HIGH_HEAP_LEN];
    state.rw = [0; RW_WORD_COUNT];
    state.frame[0x30a0..0x30a8].copy_from_slice(&frame_qword);
    state.low_heap[0x84..0x88].copy_from_slice(&dword_84);
    state.low_heap[0x108..0x110].copy_from_slice(&(LIB_BASE + 0x186080).to_le_bytes());
    state.low_heap[0x158..0x15c].copy_from_slice(&dword_158);
    state.rw[1] = rw_word;
}

/// Semantic state consumed and produced by each measured source-32 stage.
#[derive(Clone)]
pub struct WarmSource32State {
    pub registers: [u64; 16],
    pub frame: Vec<u8>,
    pub low_heap: [u8; LOW_HEAP_LEN],
    pub high_heap: [u8; HIGH_HEAP_LEN],
    pub rw: [u64; RW_WORD_COUNT],
    pub source: [u8; SOURCE32_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidWarmSource32Frame;

impl core::fmt::Display for InvalidWarmSource32Frame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "source-32 frame must be exactly {FRAME_LEN} bytes")
    }
}

impl std::error::Error for InvalidWarmSource32Frame {}

/// Execute all three measured stages and return the independent 32-byte field.
/// GP/frame/RW boundaries stay explicit; only the computed source is linked.
pub fn generate_warm_source32(
    initial: &mut WarmSource32State,
    two_pass: &mut WarmSource32State,
    final_state: &mut WarmSource32State,
) -> [u8; SOURCE32_LEN] {
    let first = transform_source32_initial(initial);
    two_pass.source = first;
    let second = transform_source32_two_pass(two_pass);
    final_state.source = second;
    transform_source32_final(final_state)
}

impl WarmSource32State {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        low_heap: [u8; LOW_HEAP_LEN],
        high_heap: [u8; HIGH_HEAP_LEN],
        rw: [u64; RW_WORD_COUNT],
        source: [u8; SOURCE32_LEN],
    ) -> Result<Self, InvalidWarmSource32Frame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidWarmSource32Frame);
        }
        Ok(Self {
            registers,
            frame,
            low_heap,
            high_heap,
            rw,
            source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    const STATE_LEN: usize =
        128 + FRAME_LEN + LOW_HEAP_LEN + HIGH_HEAP_LEN + RW_WORD_COUNT * 8 + SOURCE32_LEN;

    fn parse(bytes: &[u8]) -> WarmSource32State {
        assert_eq!(bytes.len(), STATE_LEN);
        let mut registers = [0u64; 16];
        for (index, slot) in registers.iter_mut().enumerate() {
            let at = index * 8;
            *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        }
        let mut at = 128;
        let frame = bytes[at..at + FRAME_LEN].to_vec();
        at += FRAME_LEN;
        let low_heap = bytes[at..at + LOW_HEAP_LEN].try_into().unwrap();
        at += LOW_HEAP_LEN;
        let high_heap = bytes[at..at + HIGH_HEAP_LEN].try_into().unwrap();
        at += HIGH_HEAP_LEN;
        let mut rw = [0u64; RW_WORD_COUNT];
        for slot in &mut rw {
            *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
            at += 8;
        }
        let source = bytes[at..at + SOURCE32_LEN].try_into().unwrap();
        WarmSource32State {
            registers,
            frame,
            low_heap,
            high_heap,
            rw,
            source,
        }
    }

    fn load_pair(root: &Path, case: &str, stage: &str) -> (WarmSource32State, WarmSource32State) {
        let bytes = std::fs::read(root.join(format!("{case}-{stage}.bin"))).unwrap();
        assert_eq!(bytes.len(), 2 * STATE_LEN);
        (parse(&bytes[..STATE_LEN]), parse(&bytes[STATE_LEN..]))
    }

    fn assert_state(
        actual: &WarmSource32State,
        expected: &WarmSource32State,
        case: &str,
        stage: &str,
    ) {
        assert!(
            actual.registers == expected.registers,
            "{case}/{stage}: GP mismatch"
        );
        assert!(
            actual.frame == expected.frame,
            "{case}/{stage}: frame mismatch"
        );
        assert!(
            actual.low_heap == expected.low_heap,
            "{case}/{stage}: low heap mismatch"
        );
        assert!(
            actual.high_heap == expected.high_heap,
            "{case}/{stage}: high heap mismatch"
        );
        assert!(actual.rw == expected.rw, "{case}/{stage}: RW mismatch");
        assert!(
            actual.source == expected.source,
            "{case}/{stage}: source mismatch"
        );
    }

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(WarmSource32State::new(
            [0; 16],
            vec![0; 15],
            [0; LOW_HEAP_LEN],
            [0; HIGH_HEAP_LEN],
            [0; RW_WORD_COUNT],
            [0; SOURCE32_LEN],
        )
        .is_err());
    }

    #[test]
    fn all_three_stages_match_native_checkpoints_and_link_the_source() {
        let Some(root) = std::env::var_os("PERUN_WARM_SOURCE32_DIR").map(PathBuf::from) else {
            eprintln!("PERUN_WARM_SOURCE32_DIR unset -- skipping source-32 stage gate");
            return;
        };
        for case in ["case1", "case2"] {
            let (mut initial, expected_initial) = load_pair(&root, case, "initial");
            initial.source = [0; SOURCE32_LEN];
            let initial_output = transform_source32_initial(&mut initial);
            assert_state(&initial, &expected_initial, case, "initial");
            assert!(initial_output == expected_initial.source);

            let (two_input, expected_two) = load_pair(&root, case, "two_pass");
            assert!(
                initial_output == two_input.source,
                "{case}: initial/two-pass source boundary"
            );
            let mut two = two_input;
            let two_output = transform_source32_two_pass(&mut two);
            assert_state(&two, &expected_two, case, "two_pass");
            assert!(two_output == expected_two.source);

            let (final_input, expected_final) = load_pair(&root, case, "final");
            assert!(
                two_output == final_input.source,
                "{case}: two-pass/final source boundary"
            );
            let mut final_state = final_input;
            let final_output = transform_source32_final(&mut final_state);
            assert_state(&final_state, &expected_final, case, "final");
            assert!(final_output == expected_final.source);

            let (mut canonical, canonical_expected) = load_pair(&root, case, "initial");
            canonical.source = [0; SOURCE32_LEN];
            canonicalize_source32_initial_registers(&mut canonical);
            let generated = transform_source32_initial(&mut canonical);
            assert!(
                generated == canonical_expected.source
                    && canonical.frame == canonical_expected.frame,
                "{case}/initial: canonical GP output/frame diverged"
            );
            let (mut canonical, canonical_expected) = load_pair(&root, case, "two_pass");
            canonicalize_source32_two_pass_registers(&mut canonical);
            let generated = transform_source32_two_pass(&mut canonical);
            assert!(
                generated == canonical_expected.source
                    && canonical.frame == canonical_expected.frame,
                "{case}/two_pass: canonical GP output/frame diverged"
            );
            let (mut canonical, canonical_expected) = load_pair(&root, case, "final");
            canonicalize_source32_final_registers(&mut canonical);
            let generated = transform_source32_final(&mut canonical);
            assert!(
                generated == canonical_expected.source
                    && canonical.frame == canonical_expected.frame,
                "{case}/final: canonical GP output/frame diverged"
            );

            let (mut canonical, canonical_expected) = load_pair(&root, case, "initial");
            canonical.source = [0; SOURCE32_LEN];
            canonicalize_source32_initial_registers(&mut canonical);
            canonicalize_source32_initial_memory(&mut canonical);
            let generated = transform_source32_initial(&mut canonical);
            assert!(
                generated == canonical_expected.source,
                "{case}/initial: canonical GP/memory output diverged"
            );
            let (mut canonical, canonical_expected) = load_pair(&root, case, "two_pass");
            canonicalize_source32_two_pass_registers(&mut canonical);
            canonicalize_source32_two_pass_memory(&mut canonical);
            let generated = transform_source32_two_pass(&mut canonical);
            assert!(
                generated == canonical_expected.source,
                "{case}/two_pass: canonical GP/memory output diverged"
            );
            let (mut canonical, canonical_expected) = load_pair(&root, case, "final");
            canonicalize_source32_final_registers(&mut canonical);
            canonicalize_source32_final_memory(&mut canonical);
            let generated = transform_source32_final(&mut canonical);
            assert!(
                generated == canonical_expected.source,
                "{case}/final: canonical GP/memory output diverged"
            );

            if std::env::var_os("PERUN_WARM_SOURCE32_GP_CENSUS").is_some() {
                let previous_hook = std::panic::take_hook();
                std::panic::set_hook(Box::new(|_| {}));
                type TransformFn = fn(&mut WarmSource32State) -> [u8; SOURCE32_LEN];
                let transforms: [(&str, TransformFn); 3] = [
                    ("initial", transform_source32_initial),
                    ("two_pass", transform_source32_two_pass),
                    ("final", transform_source32_final),
                ];
                for (stage_name, transform) in transforms {
                    for index in 0..16 {
                        let (mut probe, probe_expected) = load_pair(&root, case, stage_name);
                        if stage_name == "initial" {
                            probe.source = [0; SOURCE32_LEN];
                        }
                        probe.registers[index] = 0;
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            let generated = transform(&mut probe);
                            (generated, probe)
                        }));
                        let outcome = match result {
                            Ok((generated, final_state))
                                if generated == probe_expected.source
                                    && final_state.frame == probe_expected.frame =>
                            {
                                "output+frame match"
                            }
                            Ok((generated, _)) if generated == probe_expected.source => {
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
        }
        eprintln!("Start source32: 3 stages, 2 lineages, full checkpoints and linked source");
    }
}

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

/// Canonicalize the two-pass stage entry memory to its measured
/// read-before-write subsets (280 frame bytes and 596 high-heap bytes).
/// The low heap is zeroed and the unused RW word is zeroed; the preserved
/// high/RW bytes remain explicit semantic inputs from the caller.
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
    let original_high = state.high_heap;
    state.high_heap = [0; HIGH_HEAP_LEN];
    for (lo, hi) in [
        (0x150usize, 0x154usize),
        (0x264, 0x268),
        (0x350, 0x354),
        (0x4d8, 0x4dc),
        (0x608, 0x60c),
        (0x618, 0x620),
        (0x62c, 0x630),
        (0x63c, 0x644),
        (0x660, 0x664),
        (0x678, 0x67c),
        (0x680, 0x684),
        (0x68c, 0x690),
        (0x698, 0x69c),
        (0x6a0, 0x6a4),
        (0x6b8, 0x6bc),
        (0x6c4, 0x6c8),
        (0x6e4, 0x6e8),
        (0x6f8, 0x6fc),
        (0x700, 0x704),
        (0x710, 0x718),
        (0x71c, 0x720),
        (0x740, 0x744),
        (0x74c, 0x750),
        (0x7c8, 0x7cc),
        (0x7e8, 0x7f0),
        (0x830, 0x834),
        (0x84c, 0x850),
        (0x89c, 0x8a4),
        (0x8ac, 0x8b0),
        (0x8dc, 0x8e0),
        (0x928, 0x92c),
        (0x954, 0x958),
        (0x9d0, 0x9d4),
        (0xb54, 0xb5c),
        (0xb78, 0xb7c),
        (0xb80, 0xb84),
        (0xbbc, 0xbc0),
        (0xbd4, 0xbdc),
        (0xbec, 0xbf0),
        (0xbfc, 0xc04),
        (0xc10, 0xc14),
        (0xc3c, 0xc44),
        (0xc48, 0xc4c),
        (0xc88, 0xc8c),
        (0xc94, 0xc98),
        (0xce4, 0xce8),
        (0xd18, 0xd1c),
        (0xd78, 0xd7c),
        (0xd90, 0xd94),
        (0xdc4, 0xdc8),
        (0xdf0, 0xdf4),
        (0xe08, 0xe0c),
        (0xe1c, 0xe20),
        (0xe24, 0xe30),
        (0xe5c, 0xe60),
        (0xe7c, 0xe80),
        (0xec4, 0xec8),
        (0xed4, 0xed8),
        (0xedc, 0xee0),
        (0xee8, 0xeec),
        (0xef0, 0xef4),
        (0x10f4, 0x10f8),
        (0x11f0, 0x11f4),
        (0x1228, 0x122c),
        (0x1358, 0x135c),
        (0x150c, 0x1510),
        (0x1524, 0x1528),
        (0x1578, 0x157c),
        (0x1588, 0x158c),
        (0x1598, 0x15a4),
        (0x15dc, 0x15e4),
        (0x15ec, 0x15f4),
        (0x15fc, 0x1608),
        (0x1634, 0x1638),
        (0x165c, 0x1660),
        (0x166c, 0x1670),
        (0x1674, 0x1678),
        (0x168c, 0x1690),
        (0x169c, 0x16a0),
        (0x1710, 0x1714),
        (0x17b0, 0x17b4),
        (0x17ec, 0x17f0),
        (0x1804, 0x180c),
        (0x181c, 0x1820),
        (0x1840, 0x1844),
        (0x1848, 0x184c),
        (0x1890, 0x1894),
        (0x18a4, 0x18a8),
        (0x18d8, 0x18dc),
        (0x18ec, 0x18f4),
        (0x1a18, 0x1a1c),
        (0x1a3c, 0x1a40),
        (0x1a64, 0x1a68),
        (0x1a7c, 0x1a80),
        (0x1ac8, 0x1acc),
        (0x1ad0, 0x1ad4),
        (0x1afc, 0x1b00),
        (0x1b08, 0x1b0c),
        (0x1b24, 0x1b28),
        (0x1b34, 0x1b3c),
        (0x1b50, 0x1b54),
        (0x1b68, 0x1b6c),
        (0x1bc4, 0x1bc8),
        (0x1bd8, 0x1bdc),
        (0x1bec, 0x1bf0),
        (0x1c4c, 0x1c50),
        (0x1c5c, 0x1c60),
        (0x1c6c, 0x1c70),
        (0x1c78, 0x1c80),
        (0x1cf0, 0x1cf4),
        (0x1d30, 0x1d34),
        (0x1d4c, 0x1d54),
        (0x1d60, 0x1d64),
        (0x1d68, 0x1d6c),
        (0x1d84, 0x1d88),
        (0x1d90, 0x1d94),
        (0x1d9c, 0x1da0),
        (0x1dec, 0x1df0),
        (0x1df4, 0x1df8),
        (0x2004, 0x2008),
        (0x207c, 0x2080),
        (0x2140, 0x2144),
        (0x2210, 0x2214),
        (0x2488, 0x248c),
        (0x25a0, 0x25a4),
        (0x279c, 0x27a0),
        (0x27d8, 0x27dc),
    ] {
        state.high_heap[lo..hi].copy_from_slice(&original_high[lo..hi]);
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
        assert!(
            WarmSource32State::new(
                [0; 16],
                vec![0; 15],
                [0; LOW_HEAP_LEN],
                [0; HIGH_HEAP_LEN],
                [0; RW_WORD_COUNT],
                [0; SOURCE32_LEN],
            )
            .is_err()
        );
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

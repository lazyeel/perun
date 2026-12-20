// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Straight-line producer of the 16-byte seed read by source60-input stage A.
//!
//! The measured circuit executes 3,366 fall-through instructions from
//! `0xC8A6C` through the final seed store at `0xCBE8B`. It reads GP, frame,
//! high-heap, relocated RW and the previous output buffer, and writes only
//! frame plus output bytes `0..16`. No capture or native process is used.

pub use crate::source60_seed_core::transform_source60_seed;

pub const FRAME_LEN: usize = 0x4500;
pub const HIGH_ADDRESS: u64 = 0x7ffff78c8000;
pub const HIGH_LEN: usize = 0x2800;
pub const DATA_ADDRESS: u64 = 0x7ffff77fb000;
pub const DATA_LEN: usize = 0x5000;
pub const OUTPUT_ADDRESS: u64 = 0x7ffff780f25c;
pub const OUTPUT_LEN: usize = 60;

pub const LIB_BASE: u64 = 0x7ffff7679000;
/// Canonical static pointer held in R11 at this boundary.
pub const CANONICAL_R11: u64 = LIB_BASE + 0x184060;

/// Canonicalize the entry GP ABI measured by independent zero mutations:
/// only RBP (frame geometry), R11 (static pointer) and R15 (explicit scalar
/// input) are required; every other GP may be zero.
pub fn canonicalize_entry_registers(state: &mut Source60SeedState) {
    let rbp = state.registers[6];
    let r15 = state.registers[15];
    state.registers = [0; 16];
    state.registers[6] = rbp;
    state.registers[11] = CANONICAL_R11;
    state.registers[15] = r15;
}

/// Frame ranges read before any write in the seed circuit (112 bytes).
pub const REQUIRED_FRAME_RANGES: [(usize, usize); 8] = [
    (0x35e8, 0x3628),
    (0x3970, 0x3978),
    (0x42f8, 0x42fc),
    (0x4340, 0x434c),
    (0x4380, 0x4388),
    (0x4450, 0x4458),
    (0x44b0, 0x44b4),
    (0x44b8, 0x44bc),
];

/// Canonicalize the entry frame to the measured read-before-write subset.
/// The eight qwords at `0x35e8` are derived HIGH-heap pointers and the
/// qword at `0x3970` is derived as `OUTPUT_ADDRESS`; the remaining scalar
/// ranges are explicit semantic inputs preserved from the caller. Every
/// other frame byte is zeroed. This preserves the generated seed, not the
/// native final frame.
pub fn canonicalize_entry_frame(state: &mut Source60SeedState) {
    let original = state.frame.clone();
    state.frame = vec![0; FRAME_LEN];
    for (lo, hi) in [
        (0x42f8usize, 0x42fcusize),
        (0x4340, 0x434c),
        (0x4380, 0x4388),
        (0x4450, 0x4458),
        (0x44b0, 0x44b4),
        (0x44b8, 0x44bc),
    ] {
        state.frame[lo..hi].copy_from_slice(&original[lo..hi]);
    }
    for (index, high_offset) in [
        0x100u64, 0x1a00, 0x2400, 0x1500, 0x1000, 0xb00, 0x600, 0x1f00,
    ]
    .iter()
    .enumerate()
    {
        let at = 0x35e8 + index * 8;
        state.frame[at..at + 8].copy_from_slice(&(HIGH_ADDRESS + high_offset).to_le_bytes());
    }
    state.frame[0x3970..0x3978].copy_from_slice(&OUTPUT_ADDRESS.to_le_bytes());
}

/// Canonicalize the entry high heap and RW to their measured
/// read-before-write subsets: 612 high-heap bytes in 133 ranges and the
/// eight RW qwords below. Preserved bytes remain explicit semantic inputs;
/// every other high/RW byte is zeroed.
pub fn canonicalize_entry_high_and_data(state: &mut Source60SeedState) {
    let original_high = state.high;
    let original_data = state.data;
    state.high = [0; HIGH_LEN];
    for (lo, hi) in [
        (0x2acusize, 0x2b0usize),
        (0x2dc, 0x2e0),
        (0x2f0, 0x2f4),
        (0x3fc, 0x400),
        (0x648, 0x64c),
        (0x660, 0x664),
        (0x66c, 0x670),
        (0x684, 0x688),
        (0x68c, 0x690),
        (0x6a0, 0x6a4),
        (0x6ac, 0x6b0),
        (0x718, 0x71c),
        (0x720, 0x72c),
        (0x738, 0x73c),
        (0x77c, 0x784),
        (0x794, 0x798),
        (0x7ac, 0x7b0),
        (0x7bc, 0x7c0),
        (0x820, 0x824),
        (0x834, 0x838),
        (0x83c, 0x840),
        (0x87c, 0x880),
        (0x888, 0x88c),
        (0x898, 0x8a4),
        (0x920, 0x924),
        (0x93c, 0x948),
        (0x978, 0x97c),
        (0x98c, 0x990),
        (0x998, 0x99c),
        (0x9ac, 0x9b0),
        (0x9cc, 0x9d0),
        (0xb98, 0xb9c),
        (0xbb8, 0xbbc),
        (0xd94, 0xd98),
        (0xe9c, 0xea0),
        (0x10e8, 0x10ec),
        (0x10f8, 0x10fc),
        (0x1198, 0x119c),
        (0x13d8, 0x13dc),
        (0x1694, 0x1698),
        (0x16b0, 0x16b4),
        (0x1774, 0x1778),
        (0x18d0, 0x18d4),
        (0x1a14, 0x1a18),
        (0x1a3c, 0x1a40),
        (0x1a64, 0x1a68),
        (0x1a78, 0x1a7c),
        (0x1a84, 0x1a88),
        (0x1acc, 0x1ad0),
        (0x1ae8, 0x1af0),
        (0x1b28, 0x1b2c),
        (0x1b90, 0x1b94),
        (0x1ba4, 0x1ba8),
        (0x1bbc, 0x1bc0),
        (0x1bec, 0x1bf0),
        (0x1bf8, 0x1c00),
        (0x1c08, 0x1c0c),
        (0x1c64, 0x1c68),
        (0x1c6c, 0x1c70),
        (0x1c78, 0x1c7c),
        (0x1c8c, 0x1c90),
        (0x1cac, 0x1cb0),
        (0x1cb8, 0x1cbc),
        (0x1cc4, 0x1cc8),
        (0x1cf4, 0x1cf8),
        (0x1cfc, 0x1d00),
        (0x1d04, 0x1d08),
        (0x1d28, 0x1d2c),
        (0x1d34, 0x1d38),
        (0x1d3c, 0x1d40),
        (0x1da4, 0x1dac),
        (0x1dd0, 0x1dd4),
        (0x1f0c, 0x1f10),
        (0x1f1c, 0x1f20),
        (0x1f24, 0x1f28),
        (0x1f50, 0x1f54),
        (0x1f68, 0x1f6c),
        (0x1fa4, 0x1fa8),
        (0x1fc8, 0x1fcc),
        (0x1ffc, 0x2000),
        (0x2030, 0x2038),
        (0x2064, 0x206c),
        (0x2094, 0x2098),
        (0x20a8, 0x20ac),
        (0x20b8, 0x20bc),
        (0x20c0, 0x20c4),
        (0x20d8, 0x20dc),
        (0x2174, 0x2180),
        (0x2188, 0x218c),
        (0x21a8, 0x21ac),
        (0x21b0, 0x21b4),
        (0x21ec, 0x21f0),
        (0x2200, 0x2204),
        (0x2214, 0x2218),
        (0x2220, 0x2224),
        (0x2230, 0x2238),
        (0x2248, 0x224c),
        (0x2258, 0x225c),
        (0x2268, 0x226c),
        (0x22b4, 0x22b8),
        (0x22c0, 0x22c4),
        (0x22f8, 0x22fc),
        (0x2404, 0x2408),
        (0x2420, 0x2424),
        (0x242c, 0x2430),
        (0x2448, 0x244c),
        (0x246c, 0x2470),
        (0x2484, 0x2488),
        (0x248c, 0x2490),
        (0x24e4, 0x24e8),
        (0x24ec, 0x24f0),
        (0x251c, 0x2520),
        (0x252c, 0x2530),
        (0x2534, 0x2538),
        (0x2594, 0x2598),
        (0x25a8, 0x25ac),
        (0x25b0, 0x25b4),
        (0x25b8, 0x25bc),
        (0x25dc, 0x25e4),
        (0x25e8, 0x25ec),
        (0x2608, 0x260c),
        (0x2618, 0x261c),
        (0x2644, 0x2650),
        (0x2660, 0x2664),
        (0x266c, 0x2674),
        (0x2680, 0x2684),
        (0x26a0, 0x26a4),
        (0x2748, 0x274c),
        (0x2778, 0x277c),
        (0x2790, 0x2794),
        (0x27c8, 0x27cc),
        (0x27d8, 0x27dc),
        (0x27f4, 0x27fc),
    ] {
        state.high[lo..hi].copy_from_slice(&original_high[lo..hi]);
    }
    state.data = [0; DATA_LEN];
    for offset in [
        0x2180usize,
        0x21c0,
        0x2568,
        0x2780,
        0x29b8,
        0x2d00,
        0x3060,
        0x30b0,
    ] {
        state.data[offset..offset + 8].copy_from_slice(&original_data[offset..offset + 8]);
    }
}

#[derive(Clone)]
pub struct Source60SeedState {
    pub registers: [u64; 16],
    pub frame: Vec<u8>,
    pub high: [u8; HIGH_LEN],
    pub data: [u8; DATA_LEN],
    pub output: [u8; OUTPUT_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidSource60SeedFrame;

impl core::fmt::Display for InvalidSource60SeedFrame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "source60-seed frame must be exactly {FRAME_LEN} bytes")
    }
}

impl std::error::Error for InvalidSource60SeedFrame {}

impl Source60SeedState {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        high: [u8; HIGH_LEN],
        data: [u8; DATA_LEN],
        output: [u8; OUTPUT_LEN],
    ) -> Result<Self, InvalidSource60SeedFrame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidSource60SeedFrame);
        }
        Ok(Self {
            registers,
            frame,
            high,
            data,
            output,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    const STATE_LEN: usize = 128 + FRAME_LEN + HIGH_LEN + DATA_LEN + OUTPUT_LEN;

    fn parse(bytes: &[u8]) -> Source60SeedState {
        assert_eq!(bytes.len(), STATE_LEN);
        let mut registers = [0u64; 16];
        for (index, slot) in registers.iter_mut().enumerate() {
            let at = index * 8;
            *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        }
        let frame_at = 128;
        let high_at = frame_at + FRAME_LEN;
        let data_at = high_at + HIGH_LEN;
        let output_at = data_at + DATA_LEN;
        Source60SeedState {
            registers,
            frame: bytes[frame_at..high_at].to_vec(),
            high: bytes[high_at..data_at].try_into().unwrap(),
            data: bytes[data_at..output_at].try_into().unwrap(),
            output: bytes[output_at..].try_into().unwrap(),
        }
    }

    fn load_pair(root: &Path, case: &str) -> (Source60SeedState, Source60SeedState) {
        let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
        assert_eq!(bytes.len(), 2 * STATE_LEN);
        (parse(&bytes[..STATE_LEN]), parse(&bytes[STATE_LEN..]))
    }

    fn assert_state(actual: &Source60SeedState, expected: &Source60SeedState, case: &str) {
        let gp_mismatches: Vec<usize> = (0..16)
            .filter(|&index| actual.registers[index] != expected.registers[index])
            .collect();
        assert!(
            gp_mismatches.is_empty(),
            "{case}: GP mismatches {gp_mismatches:?}"
        );
        assert!(actual.frame == expected.frame, "{case}: frame mismatch");
        assert!(actual.high == expected.high, "{case}: high-heap mismatch");
        assert!(actual.data == expected.data, "{case}: RW mismatch");
        assert!(actual.output == expected.output, "{case}: output mismatch");
    }

    #[test]
    fn state_rejects_a_truncated_frame() {
        assert!(Source60SeedState::new(
            [0; 16],
            vec![0; 15],
            [0; HIGH_LEN],
            [0; DATA_LEN],
            [0; OUTPUT_LEN]
        )
        .is_err());
    }

    #[test]
    fn seed_matches_full_native_checkpoints_on_two_lineages() {
        let Some(root) = std::env::var_os("PERUN_SOURCE60_SEED_DIR").map(PathBuf::from) else {
            eprintln!("PERUN_SOURCE60_SEED_DIR unset -- skipping source60-seed gate");
            return;
        };
        for case in ["case1", "case2"] {
            let (mut state, expected) = load_pair(&root, case);
            canonicalize_entry_registers(&mut state);
            canonicalize_entry_frame(&mut state);
            canonicalize_entry_high_and_data(&mut state);
            let seed = transform_source60_seed(&mut state);
            assert!(
                seed == expected.output[..16],
                "{case}: canonical-GP/memory generated seed mismatch"
            );

            let (mut state, expected) = load_pair(&root, case);
            canonicalize_entry_registers(&mut state);
            let seed = transform_source60_seed(&mut state);
            assert!(
                seed == expected.output[..16],
                "{case}: canonical-GP generated seed mismatch"
            );
            assert!(
                state.frame == expected.frame,
                "{case}: canonical-GP frame mismatch"
            );
            assert!(
                state.output == expected.output,
                "{case}: canonical-GP output mismatch"
            );

            let (mut state, expected) = load_pair(&root, case);
            let seed = transform_source60_seed(&mut state);
            assert_state(&state, &expected, case);
            assert!(
                seed == expected.output[..16],
                "{case}: generated seed mismatch"
            );

            if std::env::var_os("PERUN_SOURCE60_SEED_GP_CENSUS").is_some() {
                let previous_hook = std::panic::take_hook();
                std::panic::set_hook(Box::new(|_| {}));
                for index in 0..16 {
                    let (mut probe, probe_expected) = load_pair(&root, case);
                    probe.registers[index] = 0;
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let generated = transform_source60_seed(&mut probe);
                        (generated, probe)
                    }));
                    let outcome = match result {
                        Ok((generated, final_state))
                            if generated == probe_expected.output[..16]
                                && final_state.frame == probe_expected.frame
                                && final_state.output == probe_expected.output =>
                        {
                            "output+frame match"
                        }
                        Ok((generated, _)) if generated == probe_expected.output[..16] => {
                            "output-only match"
                        }
                        Ok(_) => "mismatch",
                        Err(_) => "panic",
                    };
                    eprintln!("{case}: zero GP[{index}] -> {outcome}");
                }
                std::panic::set_hook(previous_hook);
            }

            if std::env::var_os("PERUN_SOURCE60_SEED_FRAME_CENSUS").is_some() {
                let previous_hook = std::panic::take_hook();
                std::panic::set_hook(Box::new(|_| {}));
                let candidate_ranges = [
                    (0x35e8usize, 0x3628usize),
                    (0x3970, 0x3978),
                    (0x42f8, 0x42fc),
                    (0x4340, 0x434c),
                    (0x4380, 0x4388),
                    (0x4450, 0x4458),
                    (0x44b0, 0x44b4),
                    (0x44b8, 0x44bc),
                ];
                let run_probe = |probe: &mut Source60SeedState| {
                    canonicalize_entry_registers(probe);
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        transform_source60_seed(probe)
                    }))
                };
                {
                    let (mut probe, probe_expected) = load_pair(&root, case);
                    let original_frame = probe.frame.clone();
                    probe.frame = vec![0; FRAME_LEN];
                    for (lo, hi) in candidate_ranges {
                        probe.frame[lo..hi].copy_from_slice(&original_frame[lo..hi]);
                    }
                    let outcome = match run_probe(&mut probe) {
                        Ok(generated) if generated == probe_expected.output[..16] => "output match",
                        Ok(_) => "mismatch",
                        Err(_) => "panic",
                    };
                    eprintln!("{case}: frame keep-RBW-only -> {outcome}");
                }
                for (lo, hi) in candidate_ranges {
                    let (mut probe, probe_expected) = load_pair(&root, case);
                    let original_frame = probe.frame.clone();
                    probe.frame = vec![0; FRAME_LEN];
                    for (range_lo, range_hi) in candidate_ranges {
                        if range_lo != lo {
                            probe.frame[range_lo..range_hi]
                                .copy_from_slice(&original_frame[range_lo..range_hi]);
                        }
                    }
                    let outcome = match run_probe(&mut probe) {
                        Ok(generated) if generated == probe_expected.output[..16] => "output match",
                        Ok(_) => "mismatch",
                        Err(_) => "panic",
                    };
                    eprintln!("{case}: frame zero range {lo:#x}..{hi:#x} -> {outcome}");
                }
                for (lo, hi) in candidate_ranges {
                    for offset in lo..hi {
                        let (mut probe, probe_expected) = load_pair(&root, case);
                        probe.frame[offset] ^= 0xff;
                        let outcome = match run_probe(&mut probe) {
                            Ok(generated) if generated == probe_expected.output[..16] => {
                                "output match"
                            }
                            Ok(_) => "mismatch",
                            Err(_) => "panic",
                        };
                        eprintln!("{case}: frame xor byte {offset:#x} -> {outcome}");
                    }
                }
                std::panic::set_hook(previous_hook);
            }
        }
        eprintln!("source60 seed: 3,366 straight-line instructions, 2 lineages, full checkpoints");
    }
}

// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for gap0 phase 2. Compares the final GP
//! file against the trace registers at the segment end (gap0 phase 3
//! entry).

use perun_adi_core::gap0p2::{
    ARENA_LEN, CHECKBUF_LEN, DEPOT_SRC_LEN, F8_BUF_LEN, FRAME_LEN, Gap0p2State, HARNESS_LEN,
    HEAP64_LEN, INPUT_BUF_LEN, SPIM_ARENA_LEN, TABLE_LEN, TLS_ERRNO_LEN, run_gap0p2,
};
use std::path::PathBuf;

const FIXED_LEN: usize = 128
    + FRAME_LEN
    + ARENA_LEN
    + TABLE_LEN
    + HEAP64_LEN
    + DEPOT_SRC_LEN
    + INPUT_BUF_LEN
    + F8_BUF_LEN
    + SPIM_ARENA_LEN
    + HARNESS_LEN
    + CHECKBUF_LEN
    + TLS_ERRNO_LEN;

fn registers(bytes: &[u8]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let at = index * 8;
        *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    }
    out
}

#[test]
fn gap0p2_matches_final_gp() {
    let Some(root) = std::env::var_os("PERUN_GAP0P2_DIR").map(PathBuf::from) else {
        eprintln!("PERUN_GAP0P2_DIR unset -- skipping gap0p2 gate");
        return;
    };
    for case in ["case1", "case2"] {
        let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
        let frame_at = 128;
        let arena_at = frame_at + FRAME_LEN;
        let table_at = arena_at + ARENA_LEN;
        let heap_at = table_at + TABLE_LEN;
        let depot_at = heap_at + HEAP64_LEN;
        let input_at = depot_at + DEPOT_SRC_LEN;
        let f8_at = input_at + INPUT_BUF_LEN;
        let spim_at = f8_at + F8_BUF_LEN;
        let harness_at = spim_at + SPIM_ARENA_LEN;
        let check_at = harness_at + HARNESS_LEN;
        let tls_at = check_at + CHECKBUF_LEN;
        let mut at = tls_at + TLS_ERRNO_LEN;
        assert_eq!(at, FIXED_LEN, "fixed entry length");
        let count = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize;
        at += 8;
        let mut span_regs = Vec::with_capacity(count);
        let mut span_writes = Vec::with_capacity(count);
        for _ in 0..count {
            span_regs.push(registers(&bytes[at..at + 128]));
            at += 128;
            let wn = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize;
            at += 8;
            let mut writes = Vec::with_capacity(wn);
            for _ in 0..wn {
                let addr = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
                let size = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap());
                let value = u64::from_le_bytes(bytes[at + 16..at + 24].try_into().unwrap());
                writes.push((addr, size, value));
                at += 24;
            }
            span_writes.push(writes);
        }
        let tsc = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        let tsc_step = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap());
        at += 16;
        let expected = registers(&bytes[at..at + 128]);
        assert_eq!(at + 128, bytes.len(), "bundle length");
        let mut state = Gap0p2State {
            registers: registers(&bytes),
            frame: bytes[frame_at..frame_at + FRAME_LEN].to_vec(),
            arena: bytes[arena_at..arena_at + ARENA_LEN].try_into().unwrap(),
            table: bytes[table_at..table_at + TABLE_LEN].try_into().unwrap(),
            heap64: bytes[heap_at..heap_at + HEAP64_LEN].try_into().unwrap(),
            depot_src: bytes[depot_at..depot_at + DEPOT_SRC_LEN]
                .try_into()
                .unwrap(),
            input_buf: bytes[input_at..input_at + INPUT_BUF_LEN]
                .try_into()
                .unwrap(),
            f8_buf: bytes[f8_at..f8_at + F8_BUF_LEN].try_into().unwrap(),
            spim_arena: bytes[spim_at..spim_at + SPIM_ARENA_LEN].try_into().unwrap(),
            harness: bytes[harness_at..harness_at + HARNESS_LEN]
                .try_into()
                .unwrap(),
            checkbuf: bytes[check_at..check_at + CHECKBUF_LEN].try_into().unwrap(),
            tls_errno: bytes[tls_at..tls_at + TLS_ERRNO_LEN].try_into().unwrap(),
            tsc,
            tsc_step,
            span_regs,
            span_writes,
            xmm: [[0; 16]; 16],
        };
        run_gap0p2(&mut state);
        assert!(
            state.registers == expected,
            "{case}: final GP diverged from trace at phase-3 entry"
        );
    }
    eprintln!("gap0p2: final GP matched trace on 2 lineages");
}

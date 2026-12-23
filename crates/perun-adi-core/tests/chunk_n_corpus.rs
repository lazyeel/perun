// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Private differential gate for the lifted chunks 3-7 after source32b.
//! Each gate compares the final GP file against the trace registers at
//! the following chunk entry.

use std::path::PathBuf;

macro_rules! chunk_gate {
    ($name:ident, $module:path, $state:ident, $run:ident, $frame:ident, $arena:ident, $table:ident, $heap:ident, $depot:ident, $input:ident, $calls:ident, $env:literal) => {
        #[test]
        fn $name() {
            use $module as m;
            let Some(root) = std::env::var_os($env).map(PathBuf::from) else {
                eprintln!("{} unset -- skipping chunk gate", $env);
                return;
            };
            const ENTRY_LEN: usize = 128
                + m::$frame
                + m::$arena
                + m::$table
                + m::$heap
                + m::$depot
                + m::$input
                + m::$calls * 8 * 3;
            const BUNDLE_LEN: usize = ENTRY_LEN + 128;
            fn registers(bytes: &[u8]) -> [u64; 16] {
                let mut out = [0u64; 16];
                for (index, slot) in out.iter_mut().enumerate() {
                    let at = index * 8;
                    *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
                }
                out
            }
            for case in ["case1", "case2"] {
                let bytes = std::fs::read(root.join(format!("{case}.bin"))).unwrap();
                assert_eq!(bytes.len(), BUNDLE_LEN);
                let frame_at = 128;
                let arena_at = frame_at + m::$frame;
                let table_at = arena_at + m::$arena;
                let heap_at = table_at + m::$table;
                let depot_at = heap_at + m::$heap;
                let input_at = depot_at + m::$depot;
                let alloc_at = input_at + m::$input;
                let mut alloc_ptrs = [0u64; m::$calls];
                let mut alloc_rdx = [0u64; m::$calls];
                let mut alloc_rdi = [0u64; m::$calls];
                for (i, slot) in alloc_ptrs.iter_mut().enumerate() {
                    *slot = u64::from_le_bytes(
                        bytes[alloc_at + i * 8..alloc_at + i * 8 + 8]
                            .try_into()
                            .unwrap(),
                    );
                }
                for (i, slot) in alloc_rdx.iter_mut().enumerate() {
                    let at = alloc_at + m::$calls * 8 + i * 8;
                    *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
                }
                for (i, slot) in alloc_rdi.iter_mut().enumerate() {
                    let at = alloc_at + 2 * m::$calls * 8 + i * 8;
                    *slot = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
                }
                let mut state = m::$state {
                    registers: registers(&bytes),
                    frame: bytes[frame_at..frame_at + m::$frame].to_vec(),
                    arena: bytes[arena_at..arena_at + m::$arena].try_into().unwrap(),
                    table: bytes[table_at..table_at + m::$table].try_into().unwrap(),
                    heap64: bytes[heap_at..heap_at + m::$heap].try_into().unwrap(),
                    depot_src: bytes[depot_at..depot_at + m::$depot].try_into().unwrap(),
                    input_buf: bytes[input_at..input_at + m::$input].try_into().unwrap(),
                    alloc_ptrs,
                    alloc_rdx,
                    alloc_rdi,
                    xmm: [[0; 16]; 16],
                };
                let expected = registers(&bytes[ENTRY_LEN..]);
                m::$run(&mut state);
                assert!(
                    state.registers == expected,
                    "{case}: final GP diverged from trace at following chunk entry"
                );
            }
            eprintln!("{}: final GP matched on 2 lineages", $env);
        }
    };
}

chunk_gate!(
    chunk3_matches_final_gp,
    perun_adi_core::chunk_n::chunk3,
    Chunk3State,
    transform_chunk3,
    FRAME_LEN,
    ARENA_LEN,
    TABLE_LEN,
    HEAP64_LEN,
    DEPOT_SRC_LEN,
    INPUT_BUF_LEN,
    MALLOC_CALLS,
    "PERUN_CHUNK3_DIR"
);
chunk_gate!(
    chunk4_matches_final_gp,
    perun_adi_core::chunk_n::chunk4,
    Chunk4State,
    transform_chunk4,
    FRAME_LEN,
    ARENA_LEN,
    TABLE_LEN,
    HEAP64_LEN,
    DEPOT_SRC_LEN,
    INPUT_BUF_LEN,
    MALLOC_CALLS,
    "PERUN_CHUNK4_DIR"
);
chunk_gate!(
    chunk5_matches_final_gp,
    perun_adi_core::chunk_n::chunk5,
    Chunk5State,
    transform_chunk5,
    FRAME_LEN,
    ARENA_LEN,
    TABLE_LEN,
    HEAP64_LEN,
    DEPOT_SRC_LEN,
    INPUT_BUF_LEN,
    MALLOC_CALLS,
    "PERUN_CHUNK5_DIR"
);
chunk_gate!(
    chunk6_matches_final_gp,
    perun_adi_core::chunk_n::chunk6,
    Chunk6State,
    transform_chunk6,
    FRAME_LEN,
    ARENA_LEN,
    TABLE_LEN,
    HEAP64_LEN,
    DEPOT_SRC_LEN,
    INPUT_BUF_LEN,
    MALLOC_CALLS,
    "PERUN_CHUNK6_DIR"
);
chunk_gate!(
    chunk7_matches_final_gp,
    perun_adi_core::chunk_n::chunk7,
    Chunk7State,
    transform_chunk7,
    FRAME_LEN,
    ARENA_LEN,
    TABLE_LEN,
    HEAP64_LEN,
    DEPOT_SRC_LEN,
    INPUT_BUF_LEN,
    MALLOC_CALLS,
    "PERUN_CHUNK7_DIR"
);

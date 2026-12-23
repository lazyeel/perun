// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Chunks 3-7 after source32b: repeated table->arena passes, each
//! ending with a Bionic `malloc` call modeled by its explicit
//! allocator sequence (pointer plus observed rdx/rdi clobbers).
//! Records (unified cold traces): chunk3 1878237..1884286, chunk4
//! 1884286..1891731, chunk5 1891731..1905984, chunk6 1905984..1918702,
//! chunk7 1918702..1931682, chunk8 1931682..1944719 (source32c entry,
//! no calls, also reads/writes the cold buffer). Entry state genesis remains an explicit
//! boundary. No Apple image, capture read or native subprocess is
//! used.

pub mod chunk3 {
    pub use crate::chunk3_core::{Chunk3State, InvalidChunk3Frame, MALLOC_CALLS, transform_chunk3};
    pub const FRAME_LEN: usize = 0x44b0 + 0x800 + 0x50;
    pub const ARENA_LEN: usize = 0x4000;
    pub const TABLE_LEN: usize = 0x3000;
    pub const HEAP64_LEN: usize = 0x200;
    pub const DEPOT_SRC_LEN: usize = 0x68;
    pub const INPUT_BUF_LEN: usize = 0x40;
}

pub mod chunk4 {
    pub use crate::chunk4_core::{Chunk4State, InvalidChunk4Frame, MALLOC_CALLS, transform_chunk4};
    pub const FRAME_LEN: usize = 0x44b0 + 0x800 + 0x50;
    pub const ARENA_LEN: usize = 0x4000;
    pub const TABLE_LEN: usize = 0x3000;
    pub const HEAP64_LEN: usize = 0x200;
    pub const DEPOT_SRC_LEN: usize = 0x68;
    pub const INPUT_BUF_LEN: usize = 0x40;
}

pub mod chunk5 {
    pub use crate::chunk5_core::{Chunk5State, InvalidChunk5Frame, MALLOC_CALLS, transform_chunk5};
    pub const FRAME_LEN: usize = 0x44b0 + 0x800 + 0x50;
    pub const ARENA_LEN: usize = 0x4000;
    pub const TABLE_LEN: usize = 0x3000;
    pub const HEAP64_LEN: usize = 0x200;
    pub const DEPOT_SRC_LEN: usize = 0x68;
    pub const INPUT_BUF_LEN: usize = 0x40;
}

pub mod chunk6 {
    pub use crate::chunk6_core::{Chunk6State, InvalidChunk6Frame, MALLOC_CALLS, transform_chunk6};
    pub const FRAME_LEN: usize = 0x44b0 + 0x800 + 0x50;
    pub const ARENA_LEN: usize = 0x4000;
    pub const TABLE_LEN: usize = 0x3000;
    pub const HEAP64_LEN: usize = 0x200;
    pub const DEPOT_SRC_LEN: usize = 0x68;
    pub const INPUT_BUF_LEN: usize = 0x40;
}

pub mod chunk7 {
    pub use crate::chunk7_core::{Chunk7State, InvalidChunk7Frame, MALLOC_CALLS, transform_chunk7};
    pub const FRAME_LEN: usize = 0x44b0 + 0x800 + 0x50;
    pub const ARENA_LEN: usize = 0x4000;
    pub const TABLE_LEN: usize = 0x3000;
    pub const HEAP64_LEN: usize = 0x200;
    pub const DEPOT_SRC_LEN: usize = 0x68;
    pub const INPUT_BUF_LEN: usize = 0x40;
}

pub mod chunk8 {
    pub use crate::chunk8_core::{Chunk8State, InvalidChunk8Frame, MALLOC_CALLS, transform_chunk8};
    pub const FRAME_LEN: usize = 0x44b0 + 0x800 + 0x50;
    pub const ARENA_LEN: usize = 0x4000;
    pub const TABLE_LEN: usize = 0x3000;
    pub const HEAP64_LEN: usize = 0x200;
    pub const DEPOT_SRC_LEN: usize = 0x68;
    pub const INPUT_BUF_LEN: usize = 0x40;
    pub const COLD_LEN: usize = 0xb0;
}

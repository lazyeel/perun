// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! perun-adi-core: the independent native ADI mathematics on pure
//! Rust -- no Windows, no guests, no runtime instrumentation.
//!
//! This crate is the campaign's "white box" as a library:
//!
//! * [`simd_cycles`] -- the SSE lane kernel (paddd/psubd/pxor/... as
//!   portable [u32; 4] arithmetic) plus the 21 baked round keys;
//! * [`fold_zone`]   -- the fold machine's zone (RVA 0x6c5fe..0x6e453)
//!   transpiled instruction-for-instruction from the DLL;
//! * [`word_channels`] -- the Configuration verdict word's four byte
//!   channels with the collapsed MBA mixers (parity-proven against
//!   the ww1.log session: [0x90, 0x58, 0xb9, 0xad] reproduced byte for byte);
//! * [`conveyor`]    -- the r9 conveyor of the writer-cluster prologue
//!   (the tape fold over the four T-tables), transcribed from the
//!   measured round-0 entry state;
//! * [`cpim`]        -- the 276-byte CPIM anatomy (the reference
//!   cold-canon dump parsed to its length-delimited sections);
//! * [`start`]       -- capture-free 276-byte CPIM assembly from explicit
//!   semantic SPIM/entropy/mixer/digest inputs;
//! * [`start_source24`] -- the exact 24-store Start instance of the measured
//!   42-instruction source circuit;
//! * [`start_source32c`] -- the two 488-instruction Start source-32c passes;
//! * [`source60_prevbuf`] -- the producer of the previous 16-byte buffer read
//!   by the source60 seed circuit;
//! * [`source60_seed`] -- the straight-line producer of the 16-byte seed read
//!   by source60-input stage A;
//! * [`source60_inputs`] -- the four linked producers of the independent
//!   60-byte Start source input;
//! * [`cold_stages`] -- the small D4/F8 cold-heap circuits with exact final-store
//!   boundaries;
//! * [`cold_heap`] -- capture-free assembly of the complete 160-byte cold heap;
//! * [`state`]       -- the versioned provisioning-state container and
//!   the lossless codec for Apple's `adi.pb`;
//! * [`identity`]    -- the 16-byte `adi_identifier` and its bound half;
//! * [`spim`]        -- the 347-byte Start input: 264 payload + Body B + tag;
//! * [`mixer`]       -- the fixed ten-round body-A circuit over an explicit
//!   semantic initial state (whose own genesis is tracked separately);
//! * [`mixer_genesis`] -- the measured path from the planter tail to the first
//!   mixer read, decomposed into repeated and straight-line circuits;
//! * [`preplanter`] -- entropy/layout genesis of all 52 required pre-planter
//!   frame bytes and 224 relocated RW bytes;
//! * [`digest_stage`] -- the complete 149-instruction, 32-store digest-zone
//!   circuit over a generated body-A depot;
//! * [`otp`]         -- independent warm-OTP execution with a semantic native
//!   ABI rather than trace/callee replay;
//! * [`warm`]        -- compact semantic WarmState construction without heap/RW
//!   dumps or a required native `adi.pb`;
//! * [`warm_source`] -- independent 384-byte warm-source and shifted direct-copy
//!   generation over an explicit semantic pre-loop state (whose genesis remains
//!   separate);
//! * [`warm_source32`] -- three linked Start source-32 stages over explicit
//!   semantic boundaries;
//! * [`end_header`] -- the measured fixed 53-byte provisioning-state prefix;
//! * [`end_final4`] -- the independent 20-iteration producer of the final
//!   four-byte native state word;
//! * [`end_source32a`] / [`end_source32b`] / [`end_source32c`] -- three linked
//!   independent 32-byte End source-generation stages;
//! * [`end_source60`] -- one independent 60-byte End source-generation stage;
//! * [`end_tag_round`] -- the independent 64-round SSE subcircuit producing two
//!   1,024-byte intermediate buffers (not the complete 16-byte tag);
//! * [`end_tagfinal`] -- the independent final 16-byte tag serializer over an
//!   explicit post-suffix semantic state;
//! * [`end_tag_middle0`] / [`end_tag_middle1`] / [`end_tag_middle2`] /
//!   [`end_tag_middle3`] -- middle-tag stages checked against complete
//!   checkpoint states and a same-process chain;
//! * [`end_tag_chain`] -- the linked tag-round -> middle0..3 -> tag-final
//!   chain over the measured same-process state handoffs;
//! * [`end_pretail`] -- the independent 544-iteration End pre-transformation
//!   over an explicit semantic intermediate state (not full ProvisioningEnd);
//! * [`end_tail`]    -- the independent 34-block End transformation over an
//!   explicit semantic intermediate state (not full ProvisioningEnd);
//! * [`session`]     -- the entropy-to-`session16` KDF, including both measured
//!   MT twist families and the nonzero-byte output loop;
//! * [`sha256`]      -- the dependency-free SHA-256/HMAC used by the
//!   state tag.
//!
//! The integration layer lives in [`chain`]: the entry vector ->
//! fold/conveyor -> word channels -> the verdict word, and the CPIM
//! reference validator used by the parity_cpim test.

pub mod body_a;
pub mod chain;
mod cold_d4_core;
mod cold_d4_tables;
mod cold_f8_core;
mod cold_f8_tables;
pub mod cold_heap;
pub mod cold_stages;
pub mod d4_input_gen;
pub mod gap_a;
pub mod seg_a;
pub mod seg_b;
pub mod seg_c;
pub mod chunk1;
pub mod chunk2;
pub mod chunk_n;
pub mod postc;
pub mod postd4;
pub mod preg4;
pub mod gen4;
pub mod seg9;
pub mod gap0p1;
pub mod gap0p2;
mod gap0p2_core;
mod gap0p2_tables;
pub mod gap0p3;
mod gap0p3_core;
mod gap0p3_tables;
mod gap0p1_core;
mod gap0p1_tables;
mod seg9_core;
mod seg9_tables;
mod gen4_core;
mod gen4_tables;
mod preg4_core;
mod preg4_tables;
mod postd4_core;
mod postd4_tables;
mod postc_core;
mod postc_tables;
mod chunk3_core;
mod chunk3_tables;
mod chunk4_core;
mod chunk4_tables;
mod chunk5_core;
mod chunk5_tables;
mod chunk6_core;
mod chunk6_tables;
mod chunk7_core;
mod chunk7_tables;
mod chunk8_core;
mod chunk8_tables;
mod chunk2_core;
mod chunk2_tables;
mod chunk1_core;
mod chunk1_tables;
pub mod gen_s3;
mod gen_s3_core;
mod gen_s3_tables;
pub mod seg_d;
mod seg_d_core;
mod seg_d_tables;
mod seg_c_core;
mod seg_c_tables;
mod seg_b_core;
mod seg_b_tables;
mod seg_a_core;
mod seg_a_tables;
mod gap_a_core;
mod gap_a_tables;
mod d4_input_gen_core;
mod d4_input_gen_tables;
pub mod conveyor;
pub mod cpim;
pub mod cpim_engine;
pub mod digest;
pub mod digest_prologue;
mod digest_prologue_core;
mod digest_prologue_tables;
pub mod digest_stage;
mod digest_stage_core;
mod digest_stage_tables;
pub mod early_series;
pub mod early_zone;
pub mod end_chain;
pub mod end_final4;
mod end_final4_core;
mod end_final4_tables;
pub mod end_header;
pub mod end_pretail;
mod end_pretail_core;
mod end_pretail_tables;
pub mod end_source32a;
mod end_source32a_core;
mod end_source32a_tables;
pub mod end_source32b;
mod end_source32b_core;
mod end_source32b_tables;
pub mod end_source32c;
mod end_source32c_core;
mod end_source32c_tables;
pub mod end_source60;
mod end_source60_core;
mod end_source60_tables;
pub mod end_tag_chain;
pub mod end_tag_middle0;
mod end_tag_middle0_core;
mod end_tag_middle0_tables;
pub mod end_tag_middle1;
mod end_tag_middle1_core;
mod end_tag_middle1_tables;
pub mod end_tag_middle2;
mod end_tag_middle2_core;
mod end_tag_middle2_tables;
pub mod end_tag_middle3;
mod end_tag_middle3_core;
mod end_tag_middle3_tables;
pub mod end_tag_round;
mod end_tag_round_core;
mod end_tag_round_tables;
pub mod end_tagfinal;
mod end_tagfinal_core;
mod end_tagfinal_tables;
pub mod end_tail;
mod end_tail_core;
mod end_tail_tables;
pub mod fold_zone;
pub mod identity;
pub mod mixer;
pub mod mixer_bridge;
mod mixer_bridge_core;
mod mixer_bridge_tables;
mod mixer_core;
pub mod mixer_genesis;
pub mod mixer_loop415;
mod mixer_loop415_core;
mod mixer_loop415_tables;
pub mod mixer_loop759;
mod mixer_loop759_core;
mod mixer_loop759_tables;
pub mod mixer_prefix;
mod mixer_prefix_core;
mod mixer_prefix_tables;
mod mixer_tables;
pub mod mixer_tail;
mod mixer_tail_core;
mod mixer_tail_tables;
pub mod otp;
pub mod planter;
mod planter_core;
mod planter_tables;
pub mod preplanter;
pub mod session;
pub mod sha256;
pub mod store_adi;
pub mod store_adi_tables;
pub mod store_crypto;
pub mod sap_v200;
pub mod store_provision;
pub mod simd_cycles;
mod source60_input_a_core;
mod source60_input_a_tables;
mod source60_input_b_core;
mod source60_input_b_tables;
mod source60_input_c_core;
mod source60_input_c_tables;
mod source60_input_d_core;
mod source60_input_d_tables;
pub mod source60_inputs;
pub mod source60_prevbuf;
mod source60_prevbuf_core;
mod source60_prevbuf_tables;
pub mod source60_seed;
mod source60_seed_core;
mod source60_seed_tables;
pub mod spim;
pub mod start;
pub mod start_source24;
pub mod start_source32c;
mod start_source32c_core;
mod start_source32c_tables;
pub mod state;
pub mod warm;
pub mod warm_source;
pub mod warm_source32;
mod warm_source32_final_core;
mod warm_source32_final_tables;
mod warm_source32_initial_core;
mod warm_source32_initial_tables;
mod warm_source32_two_pass_core;
mod warm_source32_two_pass_tables;
mod warm_source_core;
mod warm_source_tables;
mod warm_static;
pub mod warmvm;
pub mod word_channels;

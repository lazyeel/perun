// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Linked End chain over explicit semantic state:
//! pre-tail -> tail -> tag-round -> complete tag chain.
//!
//! Measured same-lineage handoffs wired here:
//!
//! * the tail entry tail buffer is the pre-tail state's `tail` buffer
//!   after the pre-tail circuit (output in `tail[..0x220]`, chaining
//!   bytes in `tail[0x220..0x230]` pass through unchanged, verified
//!   byte-for-byte on both flat lineages);
//! * the tag-round entry heap is byte-identical to the tail entry heap
//!   (the tail circuit only reads heap), and the tag-round/tail RW
//!   regions differ in exactly five bytes.
//!
//! The register/frame/heap/RW files at the tail and tag-round entries
//! are explicit boundary inputs ([`EndChainBoundary`]): the glue/dispatch
//! regions between the lifted circuits recompute them in the native
//! flow (measured on the flat bundles: pre-tail exit vs tail entry
//! differ in 516 frame bytes, 8167 heap bytes and every GP register
//! except RBP), and the per-stage cores do not reproduce native exit
//! register files (their gates validate outputs, not exit GP). The same
//! applies to the XMM file at tag-round entry and the 16-byte tag buffer
//! read by middle0. Lifting those glue regions, genesis of the pre-tail
//! entry state (including its 544-byte source buffer), and the region
//! between the tag-final serializer and the final-four producer remain
//! separate work. No Apple image, capture read or native subprocess is
//! used.

use crate::end_header::end_header;
use crate::end_pretail::{
    canonicalize_pretail_registers, transform_pretail, PretailState, PRETAIL_LEN,
};
use crate::end_tag_chain::{transform_tag_chain, TagChainOutput};
use crate::end_tag_round::{canonicalize_tag_round_registers, TagRoundState};
use crate::end_tail::{canonicalize_tail_registers, transform_tail, TailState, TAIL_LEN};

/// Frame length at the pre-tail/tail stages.
pub const TAIL_FRAME_LEN: usize = 0x500;
/// Frame length at the tag stages.
pub const TAG_FRAME_LEN: usize = 0x700;
/// Heap length shared by the End stages.
pub const END_HEAP_LEN: usize = 0x4000;
/// Relocated RW length shared by the End stages.
pub const END_DATA_LEN: usize = 0x5000;

/// Measured boundary register/memory files at the tail and tag-round
/// entries (outputs of the unlifted glue regions between circuits).
#[derive(Clone)]
pub struct EndChainBoundary {
    pub tail_registers: [u64; 16],
    pub tail_frame: Vec<u8>,
    pub tail_heap: [u8; END_HEAP_LEN],
    pub tail_data: [u8; END_DATA_LEN],
    pub tag_registers: [u64; 16],
    pub tag_xmm: [[u8; 16]; 16],
    pub tag_frame: Vec<u8>,
    pub tag_heap: [u8; END_HEAP_LEN],
    pub tag_data: [u8; END_DATA_LEN],
    pub initial_tag: [u8; 16],
}

/// Length of the assembled native provisioning state.
pub const END_STATE_LEN: usize = 0x35 + TAIL_LEN + 16 + 4;

/// Assemble the 617-byte native provisioning state from the fixed header,
/// the tail output, the tag-chain tag and the final-four word (the last
/// producer in the native flow, whose own input genesis remains a
/// boundary; see module docs). Layout verified byte-for-byte against
/// post-End snapshots on both flat lineages:
/// `header[0..0x35] | tail[0x35..0x255] | tag[0x255..0x265] | final4[0x265..0x269]`.
pub fn assemble_provisioning_state(
    tail_output: &[u8; TAIL_LEN],
    tag: &[u8; 16],
    final_word: [u8; 4],
) -> [u8; END_STATE_LEN] {
    let mut state = [0u8; END_STATE_LEN];
    state[..crate::end_header::END_HEADER_LEN].copy_from_slice(&crate::end_header::end_header());
    let tag_at = crate::end_header::END_HEADER_LEN + TAIL_LEN;
    state[crate::end_header::END_HEADER_LEN..tag_at].copy_from_slice(tail_output);
    state[tag_at..tag_at + 16].copy_from_slice(tag);
    state[tag_at + 16..].copy_from_slice(&final_word);
    state
}

/// Output of the linked End chain over one explicit initial state.
pub struct EndChainOutput {
    /// Pre-tail circuit output (544 bytes).
    pub pretail_output: [u8; PRETAIL_LEN],
    /// Tail circuit output (544 bytes).
    pub tail_output: [u8; TAIL_LEN],
    /// Complete tag-chain output (round buffers, final state, tag, XMM).
    pub tag_chain: TagChainOutput,
    /// Fixed 53-byte End state header.
    pub header: [u8; crate::end_header::END_HEADER_LEN],
}

/// Execute pre-tail -> tail -> tag-round -> tag chain.
///
/// `pretail` is advanced in place to its post-circuit state; its `tail`
/// buffer (output plus chaining bytes) becomes the tail entry buffer —
/// the one buffer handoff that is chained rather than injected. Entry
/// register ABIs are canonicalized at each boundary; memory classes are
/// carried raw (canonical memory forms are per-stage output gates, not
/// state handoffs).
pub fn transform_end_chain(
    pretail: &mut PretailState,
    boundary: &EndChainBoundary,
) -> EndChainOutput {
    canonicalize_pretail_registers(pretail);
    let pretail_output = transform_pretail(pretail);

    let mut tail = TailState {
        registers: boundary.tail_registers,
        frame: boundary.tail_frame.clone(),
        heap: boundary.tail_heap,
        data: boundary.tail_data,
        tail: pretail.tail,
    };
    canonicalize_tail_registers(&mut tail);
    let tail_output = transform_tail(&mut tail);

    let mut round = TagRoundState {
        registers: boundary.tag_registers,
        xmm: boundary.tag_xmm,
        frame: boundary.tag_frame.clone(),
        heap: boundary.tag_heap,
        data: boundary.tag_data,
    };
    canonicalize_tag_round_registers(&mut round);
    let tag_chain = transform_tag_chain(&mut round, boundary.initial_tag);

    EndChainOutput {
        pretail_output,
        tail_output,
        tag_chain,
        header: end_header(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_is_the_fixed_end_prefix() {
        assert_eq!(TAG_FRAME_LEN, 0x700);
        assert_eq!(TAIL_FRAME_LEN, 0x500);
        let header = crate::end_header::end_header();
        assert_eq!(header.len(), crate::end_header::END_HEADER_LEN);
    }
}

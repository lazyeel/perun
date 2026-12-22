// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Linked End tag chain: tag-round -> middle0 -> middle1 -> middle2 ->
//! middle3 -> tag-final serializer.
//!
//! The state handoffs between stages are the measured same-process
//! boundaries: registers/XMM/frame/heap/RW flow from each stage's final
//! state into the next stage's entry state, and the 16-byte tag buffer
//! is carried through the middle stages into the final serializer's
//! source/tail fields. No Apple image, capture read or native
//! subprocess is used.

use crate::end_tag_middle0::{transform_tag_middle0, TagMiddle0State};
use crate::end_tag_middle1::{transform_tag_middle1, TagMiddle1State};
use crate::end_tag_middle2::{transform_tag_middle2, TagMiddle2State};
use crate::end_tag_middle3::{transform_tag_middle3, TagMiddle3State};
use crate::end_tag_round::{transform_tag_round, TagRoundState, TAG_ROUND_OUTPUT_LEN};
use crate::end_tagfinal::{transform_tagfinal, TagFinalState};

/// Output of the complete tag chain.
pub struct TagChainOutput {
    /// First 1024-byte intermediate buffer from the tag-round stage.
    pub round_a: [u8; TAG_ROUND_OUTPUT_LEN],
    /// Second 1024-byte intermediate buffer from the tag-round stage.
    pub round_b: [u8; TAG_ROUND_OUTPUT_LEN],
    /// Final serializer state after the chain.
    pub state: TagFinalState,
    /// The 16-byte tag produced by the final serializer.
    pub tag: [u8; 16],
    /// XMM register file after middle3 (carried into later End stages);
    /// `TagFinalState` itself does not capture XMM.
    pub xmm: [[u8; 16]; 16],
}

/// Execute the complete measured tag chain.
///
/// `round` is the tag-round entry state (it is advanced in place to the
/// middle0 boundary, exactly as the native round leaves it), and
/// `initial_tag` is the 16-byte tag buffer read by middle0. Returns the
/// two round buffers, the final serializer state and the produced tag.
pub fn transform_tag_chain(round: &mut TagRoundState, initial_tag: [u8; 16]) -> TagChainOutput {
    let (round_a, round_b) = transform_tag_round(round);

    let mut middle0 = TagMiddle0State {
        registers: round.registers,
        xmm: round.xmm,
        frame: round.frame.clone(),
        heap: round.heap,
        data: round.data,
        tag: initial_tag,
    };
    transform_tag_middle0(&mut middle0);

    let mut middle1 = TagMiddle1State {
        registers: middle0.registers,
        xmm: middle0.xmm,
        frame: middle0.frame.clone(),
        heap: middle0.heap,
        data: middle0.data,
        tag: middle0.tag,
    };
    transform_tag_middle1(&mut middle1);

    let mut middle2 = TagMiddle2State {
        registers: middle1.registers,
        xmm: middle1.xmm,
        frame: middle1.frame.clone(),
        heap: middle1.heap,
        data: middle1.data,
        tag: middle1.tag,
    };
    transform_tag_middle2(&mut middle2);

    let mut middle3 = TagMiddle3State {
        registers: middle2.registers,
        xmm: middle2.xmm,
        frame: middle2.frame.clone(),
        heap: middle2.heap,
        data: middle2.data,
        tag: middle2.tag,
    };
    transform_tag_middle3(&mut middle3);
    let xmm = middle3.xmm;

    let mut state = TagFinalState {
        registers: middle3.registers,
        frame: middle3.frame.clone(),
        heap: middle3.heap,
        data: middle3.data,
        source: middle3.tag,
        tail: middle3.tag,
    };
    let tag = transform_tagfinal(&mut state);

    TagChainOutput {
        round_a,
        round_b,
        state,
        tag,
        xmm,
    }
}

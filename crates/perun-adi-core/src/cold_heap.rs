// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Capture-free assembly of the cold 160-byte Start heap.
//!
//! Four independently generated fields are placed in their measured segments.
//! The remaining bytes are structural lengths, a fixed sentinel, the supplied
//! big-endian epoch and zero padding. The mixer-genesis state additionally has
//! a zero 16-byte trailer, so this function returns its complete `0xB0`-byte
//! heap directly. No native heap, Apple image or subprocess is consulted.

/// Meaningful cold-heap bytes, excluding the zero mixer-genesis trailer.
pub const COLD_HEAP_LEN: usize = 0xa0;
/// Complete heap length used by [`crate::mixer_genesis::MixerGenesisState`].
pub const GENESIS_HEAP_LEN: usize = 0xb0;

pub const SOURCE32_OFFSET: usize = 0x04;
pub const D4_OFFSET: usize = 0x28;
pub const SOURCE60_OFFSET: usize = 0x48;
pub const EPOCH_OFFSET: usize = 0x8c;
pub const F8_OFFSET: usize = 0x94;

/// The four computed fields of the cold Start heap.
#[derive(Clone, PartialEq, Eq)]
pub struct ColdHeapFields {
    pub source32: [u8; 0x20],
    pub d4: [u8; 0x20],
    pub source60: [u8; 0x3c],
    pub f8: [u8; 0x0c],
}

/// Assemble the heap consumed by the measured pre-planter circuit.
///
/// The two 32-byte segments have big-endian length words. The fifteen-byte
/// block at `0x84..0x93` consists of an eight-byte sentinel, the epoch and
/// three zero bytes. Together with the two length words and the structural
/// tag 4 at `0x93`, this accounts for every non-output byte in the
/// 160-byte heap.
pub fn assemble_cold_heap(fields: &ColdHeapFields, epoch: u32) -> [u8; GENESIS_HEAP_LEN] {
    let mut heap = [0u8; GENESIS_HEAP_LEN];
    heap[0x00..0x04].copy_from_slice(&(fields.source32.len() as u32).to_be_bytes());
    heap[SOURCE32_OFFSET..SOURCE32_OFFSET + fields.source32.len()]
        .copy_from_slice(&fields.source32);
    heap[0x24..0x28].copy_from_slice(&(fields.d4.len() as u32).to_be_bytes());
    heap[D4_OFFSET..D4_OFFSET + fields.d4.len()].copy_from_slice(&fields.d4);
    heap[SOURCE60_OFFSET..SOURCE60_OFFSET + fields.source60.len()]
        .copy_from_slice(&fields.source60);
    heap[0x84..0x8b].fill(0xff);
    heap[0x8b] = 0xfe;
    heap[EPOCH_OFFSET..EPOCH_OFFSET + 4].copy_from_slice(&epoch.to_be_bytes());
    heap[0x93] = 4;
    heap[F8_OFFSET..F8_OFFSET + fields.f8.len()].copy_from_slice(&fields.f8);
    heap
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_has_no_unaccounted_or_overlapping_fields() {
        let fields = ColdHeapFields {
            source32: [1; 0x20],
            d4: [2; 0x20],
            source60: [3; 0x3c],
            f8: [4; 0x0c],
        };
        let heap = assemble_cold_heap(&fields, 0x0102_0304);
        assert_eq!(&heap[..4], &32u32.to_be_bytes());
        assert_eq!(&heap[0x24..0x28], &32u32.to_be_bytes());
        assert_eq!(
            &heap[0x84..0x8c],
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe]
        );
        assert_eq!(&heap[EPOCH_OFFSET..0x90], &[1, 2, 3, 4]);
        assert_eq!(&heap[0x90..0x93], &[0; 3]);
        assert_eq!(heap[0x93], 4);
        assert_eq!(&heap[COLD_HEAP_LEN..], &[0; 0x10]);
        assert_eq!(&heap[SOURCE32_OFFSET..0x24], &fields.source32);
        assert_eq!(&heap[D4_OFFSET..0x48], &fields.d4);
        assert_eq!(&heap[SOURCE60_OFFSET..0x84], &fields.source60);
        assert_eq!(&heap[F8_OFFSET..COLD_HEAP_LEN], &fields.f8);
    }
}

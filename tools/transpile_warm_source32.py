#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Transpile the three measured Start source-32 stages to pure Rust.

Development oracle only. Two Android lineages must execute identical aligned
PCs and every memory access must belong to the measured semantic classes.
Native initial/final checkpoints are private; production receives arithmetic
and static read-only lookups, never an Apple image, capture or expected output.
"""

import argparse
import os
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_MEM

from transpile_end_tag import (
    RODATA_START, RODATA_END, effective_address, is_write_only_destination,
    tables_rust,
)
from transpile_end_tail import LIB_BASE, REGISTER_ORDER
from transpile_planter import audit_flags, emit

STACK_BASE = 0x7FFFFFFEF000
STACK_LEN = 0x10000
HEAP_BASE = 0x7FFFF77FF000
HEAP_LEN = 0x201000
LOW_HEAP_ADDRESS = HEAP_BASE
LOW_HEAP_LEN = 0x200
HIGH_HEAP_ADDRESS = 0x7FFFF78C8000
HIGH_HEAP_LEN = 0x2800
DATA_ADDRESS = 0x7FFFF77FB000
DATA_LEN = 0x5000
SOURCE_ADDRESS = 0x7FFFF780F2A4
SOURCE_LEN = 32
FRAME_LEN = 0x4500
REC = 152
TRACE_RECORDS = 140003
RW_WORD_COUNT = 5
STATE_LEN = 128 + FRAME_LEN + LOW_HEAP_LEN + HIGH_HEAP_LEN + RW_WORD_COUNT * 8 + SOURCE_LEN

STAGES = {
    "initial": dict(
        prefix="warm_source32_initial", file_stem="stage1", start_rva=0xAACE4,
        store_rva=0xAACE4, block=185, full_blocks=31, prefix_records=1,
        rw_offsets=(), source_reads=set(),
    ),
    "two_pass": dict(
        prefix="warm_source32_two_pass", file_stem="two_pass", start_rva=0xB2899,
        store_rva=0xB2E54, block=3153, full_blocks=1, prefix_records=402,
        rw_offsets=(0x21E0, 0x2750, 0x2A78, 0x2ED8), source_reads=set(range(16, 32)),
    ),
    "final": dict(
        prefix="warm_source32_final", file_stem="final", start_rva=0xB309B,
        store_rva=0xB309B, block=51, full_blocks=31, prefix_records=1,
        rw_offsets=(0x2710,), source_reads=set(range(1, 32)),
    ),
}
RW_OFFSETS = tuple(sorted({offset for stage in STAGES.values() for offset in stage["rw_offsets"]}))


def read_trace(path):
    data = Path(path).read_bytes()
    if len(data) != TRACE_RECORDS * REC:
        raise ValueError(f"{path}: expected {TRACE_RECORDS} records, got {len(data) // REC}")
    return [(struct.unpack_from("<Q", data, at)[0], struct.unpack_from("<16Q", data, at + 8))
            for at in range(0, len(data), REC)]


def semantic(root, stem, registers, rbp):
    stack = (root / f"{stem}_stack.bin").read_bytes()
    heap = (root / f"{stem}_heap.bin").read_bytes()
    data = (root / f"{stem}_ca_rw.bin").read_bytes()
    if len(stack) != STACK_LEN or len(heap) != HEAP_LEN or len(data) != DATA_LEN:
        raise ValueError(f"{root}/{stem}: truncated memory state")
    frame_at = rbp - FRAME_LEN - STACK_BASE
    high_at = HIGH_HEAP_ADDRESS - HEAP_BASE
    source_at = SOURCE_ADDRESS - HEAP_BASE
    frame = stack[frame_at:frame_at + FRAME_LEN]
    low = heap[:LOW_HEAP_LEN]
    high = heap[high_at:high_at + HIGH_HEAP_LEN]
    source = heap[source_at:source_at + SOURCE_LEN]
    rw = b"".join(data[offset:offset + 8] for offset in RW_OFFSETS)
    if (len(frame) != FRAME_LEN or len(low) != LOW_HEAP_LEN or len(high) != HIGH_HEAP_LEN or
            len(source) != SOURCE_LEN or len(rw) != RW_WORD_COUNT * 8):
        raise ValueError(f"{root}/{stem}: truncated semantic state")
    return struct.pack("<16Q", *registers) + frame + low + high + rw + source


def load_case(spec):
    name, paths = spec.split("=", 1)
    trace_dir, state_dir = paths.split(":", 1)
    trace = read_trace(Path(trace_dir) / "stages.trace.bin")
    pcs = [ip - LIB_BASE for ip, _ in trace]
    case = dict(name=name, trace=trace, pcs=pcs, stages={})
    for stage_name, cfg in STAGES.items():
        start = pcs.index(cfg["start_rva"])
        length = cfg["block"] * cfg["full_blocks"] + cfg["prefix_records"]
        end = start + length
        if end >= len(pcs):
            raise ValueError(f"{name}/{stage_name}: truncated stage")
        if pcs[end - 1] != cfg["store_rva"]:
            raise ValueError(f"{name}/{stage_name}: wrong final store")
        base = pcs[start:start + cfg["block"]]
        for block in range(1, cfg["full_blocks"]):
            at = start + block * cfg["block"]
            if pcs[at:at + cfg["block"]] != base:
                raise ValueError(f"{name}/{stage_name}: PC period differs at block {block}")
        final_start = start + cfg["full_blocks"] * cfg["block"]
        if pcs[final_start:end] != base[:cfg["prefix_records"]]:
            raise ValueError(f"{name}/{stage_name}: final prefix differs")
        rbp = trace[start][1][6]
        root = Path(state_dir)
        initial = semantic(root, cfg["file_stem"] + "_initial", trace[start][1], rbp)
        expected = semantic(root, cfg["file_stem"] + "_final", trace[end][1], rbp)
        case["stages"][stage_name] = dict(start=start, end=end, rbp=rbp,
                                           initial=initial, expected=expected)
    return case


def decode_and_census(case, stage_name, image, md, cache):
    cfg = STAGES[stage_name]
    stage = case["stages"][stage_name]
    static = set()
    source_reads = set()
    source_writes = set()
    data_reads = set()
    bottom = stage["rbp"] - FRAME_LEN
    for index in range(stage["start"], stage["end"]):
        ip, registers = case["trace"][index]
        if registers[6] != stage["rbp"]:
            raise ValueError(f"{case['name']}/{stage_name}: RBP changes at {index}")
        rva = ip - LIB_BASE
        if rva not in cache:
            cache[rva] = next(md.disasm(image[rva:rva + 15], ip, count=1), None)
        ins = cache[rva]
        if ins is None:
            raise ValueError(f"cannot decode {rva:#x}")
        if ins.mnemonic in ("call", "ret") or (ins.mnemonic.startswith("j") and ins.mnemonic != "jmp"):
            raise ValueError(f"unsupported source-32 control flow at {rva:#x}")
        if ins.mnemonic == "lea":
            continue
        for op_index, op in enumerate(ins.operands):
            if op.type != X86_OP_MEM:
                continue
            address = effective_address(ins, registers, op)
            if op.access & 1 and not is_write_only_destination(ins, op_index, op):
                for byte_index in range(op.size):
                    current = (address + byte_index) & 0xFFFFFFFFFFFFFFFF
                    if bottom <= current < stage["rbp"]:
                        continue
                    if SOURCE_ADDRESS <= current < SOURCE_ADDRESS + SOURCE_LEN:
                        source_reads.add(current - SOURCE_ADDRESS)
                        continue
                    if LOW_HEAP_ADDRESS <= current < LOW_HEAP_ADDRESS + LOW_HEAP_LEN:
                        continue
                    if HIGH_HEAP_ADDRESS <= current < HIGH_HEAP_ADDRESS + HIGH_HEAP_LEN:
                        continue
                    matched = False
                    for offset in cfg["rw_offsets"]:
                        if DATA_ADDRESS + offset <= current < DATA_ADDRESS + offset + 8:
                            data_reads.add(current)
                            matched = True
                            break
                    if matched:
                        continue
                    rva_read = current - LIB_BASE
                    if RODATA_START <= rva_read < RODATA_END:
                        static.add(rva_read)
                        continue
                    raise ValueError(
                        f"{case['name']}/{stage_name}: unclassified read {current:#x} at {rva:#x}")
            if op.access & 2:
                for byte_index in range(op.size):
                    current = (address + byte_index) & 0xFFFFFFFFFFFFFFFF
                    if bottom <= current < stage["rbp"]:
                        continue
                    if SOURCE_ADDRESS <= current < SOURCE_ADDRESS + SOURCE_LEN:
                        source_writes.add(current - SOURCE_ADDRESS)
                        continue
                    raise ValueError(
                        f"{case['name']}/{stage_name}: unclassified write {current:#x} at {rva:#x}")
    if source_reads != cfg["source_reads"]:
        raise ValueError(f"{case['name']}/{stage_name}: unexpected source read set")
    if source_writes != set(range(SOURCE_LEN)):
        raise ValueError(f"{case['name']}/{stage_name}: source is not completely overwritten")
    expected_data = {DATA_ADDRESS + offset + byte for offset in cfg["rw_offsets"] for byte in range(8)}
    if data_reads != expected_data:
        raise ValueError(f"{case['name']}/{stage_name}: unexpected RW read set")
    return static


def emit_stage(ins):
    if ins.mnemonic == "jmp":
        return ["// measured CFF dispatch; structured Rust supplies the successor"]
    return emit(ins)


def render_body(insns):
    body = []
    for ins in insns:
        body.append("        // %#x: %s %s" % (ins.address - LIB_BASE, ins.mnemonic, ins.op_str))
        body.append("        s.site = 0x%x;" % (ins.address - LIB_BASE))
        body.append("        {")
        body.extend("            " + line for line in emit_stage(ins))
        body.append("        }")
    return "\n".join(body)


def render_chunked(insns, stem):
    calls, functions = [], []
    for index, start in enumerate(range(0, len(insns), 512)):
        name = f"{stem}_{index:03d}"
        calls.append(f"    {name}(s);")
        functions.append("#[allow(clippy::all, unused_parens)]\n"
                         f"fn {name}(s: &mut WarmSource32StageCore) {{\n" +
                         render_body(insns[start:start + 512]) + "\n}\n")
    return "\n".join(calls), "\n".join(functions)


TEMPLATE = r'''// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0
//
// GENERATED by tools/transpile_warm_source32.py. Regenerate; do not hand-edit.

//! Exact Start source-32 stage. No Apple image, capture or native subprocess.

use crate::warm_source32::{
    FRAME_LEN, HIGH_HEAP_LEN, LOW_HEAP_LEN, RW_WORD_COUNT, SOURCE32_LEN,
    WarmSource32State,
};
use crate::{{PREFIX}}_tables;

pub(crate) const LIB_BASE: u64 = 0x7ffff7679000;
const DATA_ADDRESS: u64 = 0x7ffff77fb000;
const LOW_HEAP_ADDRESS: u64 = 0x7ffff77ff000;
const HIGH_HEAP_ADDRESS: u64 = 0x7ffff78c8000;
const SOURCE_ADDRESS: u64 = 0x7ffff780f2a4;
const FULL_BLOCKS: usize = {{FULL_BLOCKS}};
const RW_OFFSETS: [u64; {{RW_COUNT}}] = [{{RW_OFFSETS}}];
const RW_INDICES: [usize; {{RW_COUNT}}] = [{{RW_INDICES}}];

#[derive(Clone, Default)]
struct Registers {
    rax: u64, rbx: u64, rcx: u64, rdx: u64,
    rsi: u64, rdi: u64, rbp: u64, rsp: u64,
    r8: u64, r9: u64, r10: u64, r11: u64,
    r12: u64, r13: u64, r14: u64, r15: u64,
}

struct WarmSource32StageCore {
    regs: Registers,
    site: u64,
    zf: bool,
    cf: bool,
    frame: Vec<u8>,
    low_heap: [u8; LOW_HEAP_LEN],
    high_heap: [u8; HIGH_HEAP_LEN],
    rw: [u64; RW_WORD_COUNT],
    source: [u8; SOURCE32_LEN],
}

impl WarmSource32StageCore {
    fn new(state: &WarmSource32State) -> Self {
        let r = &state.registers;
        Self {
            regs: Registers {
                rax: r[0], rbx: r[1], rcx: r[2], rdx: r[3],
                rsi: r[4], rdi: r[5], rbp: r[6], rsp: r[7],
                r8: r[8], r9: r[9], r10: r[10], r11: r[11],
                r12: r[12], r13: r[13], r14: r[14], r15: r[15],
            },
            site: 0,
            zf: false,
            cf: false,
            frame: state.frame.clone(),
            low_heap: state.low_heap,
            high_heap: state.high_heap,
            rw: state.rw,
            source: state.source,
        }
    }

    fn finish(self, state: &mut WarmSource32State) {
        let r = self.regs;
        state.registers = [
            r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp,
            r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15,
        ];
        state.frame = self.frame;
        state.source = self.source;
    }

    fn read8(&self, address: u64) -> u8 {
        let bottom = self.regs.rbp.wrapping_sub(FRAME_LEN as u64);
        if address >= bottom && address < self.regs.rbp {
            return self.frame[(address - bottom) as usize];
        }
        if (SOURCE_ADDRESS..SOURCE_ADDRESS + SOURCE32_LEN as u64).contains(&address) {
            return self.source[(address - SOURCE_ADDRESS) as usize];
        }
        if (LOW_HEAP_ADDRESS..LOW_HEAP_ADDRESS + LOW_HEAP_LEN as u64).contains(&address) {
            return self.low_heap[(address - LOW_HEAP_ADDRESS) as usize];
        }
        if (HIGH_HEAP_ADDRESS..HIGH_HEAP_ADDRESS + HIGH_HEAP_LEN as u64).contains(&address) {
            return self.high_heap[(address - HIGH_HEAP_ADDRESS) as usize];
        }
        for (index, offset) in RW_OFFSETS.iter().enumerate() {
            let start = DATA_ADDRESS + offset;
            if (start..start + 8).contains(&address) {
                return self.rw[RW_INDICES[index]].to_le_bytes()[(address - start) as usize];
            }
        }
        if let Some(byte) = {{PREFIX}}_tables::read8(address) {
            return byte;
        }
        panic!("unclassified source-32 read at {address:#x}, site {:#x}", self.site);
    }

    fn load(&self, address: u64, size: usize) -> u64 {
        assert!(matches!(size, 1 | 2 | 4 | 8));
        let mut bytes = [0u8; 8];
        for (index, slot) in bytes.iter_mut().enumerate().take(size) {
            *slot = self.read8(address.wrapping_add(index as u64));
        }
        u64::from_le_bytes(bytes)
    }

    fn store(&mut self, address: u64, size: usize, value: u64) {
        assert!(matches!(size, 1 | 2 | 4 | 8));
        let bottom = self.regs.rbp.wrapping_sub(FRAME_LEN as u64);
        if address >= bottom && address + size as u64 <= self.regs.rbp {
            let offset = (address - bottom) as usize;
            self.frame[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        if address >= SOURCE_ADDRESS && address + size as u64 <= SOURCE_ADDRESS + SOURCE32_LEN as u64 {
            let offset = (address - SOURCE_ADDRESS) as usize;
            self.source[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        panic!("unclassified source-32 write at {address:#x}, site {:#x}", self.site);
    }
}

#[inline]
fn mask(bits: u32) -> u64 {
    if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 }
}
#[allow(dead_code)] #[inline] fn alu_add(bits: u32, a: u64, b: u64) -> u64 { a.wrapping_add(b) & mask(bits) }
#[allow(dead_code)] #[inline] fn alu_sub(bits: u32, a: u64, b: u64) -> u64 { a.wrapping_sub(b) & mask(bits) }
#[allow(dead_code)] #[inline] fn alu_mul(bits: u32, a: u64, b: u64) -> u64 { a.wrapping_mul(b) & mask(bits) }
#[allow(dead_code)] #[inline] fn alu_xor(bits: u32, a: u64, b: u64) -> u64 { (a ^ b) & mask(bits) }
#[allow(dead_code)] #[inline] fn alu_and(bits: u32, a: u64, b: u64) -> u64 { (a & b) & mask(bits) }
#[allow(dead_code)] #[inline] fn alu_or(bits: u32, a: u64, b: u64) -> u64 { (a | b) & mask(bits) }
#[allow(dead_code)] #[inline] fn shift_count(bits: u32, count: u64) -> u32 { (count & if bits == 64 { 63 } else { 31 }) as u32 }
#[allow(dead_code)] #[inline] fn alu_shl(bits: u32, a: u64, b: u64) -> u64 { ((a & mask(bits)) << shift_count(bits, b)) & mask(bits) }
#[allow(dead_code)] #[inline] fn alu_shr(bits: u32, a: u64, b: u64) -> u64 { (a & mask(bits)) >> shift_count(bits, b) }
#[allow(dead_code)] #[inline] fn alu_shld(bits: u32, a: u64, b: u64, count: u64) -> u64 {
    let n = shift_count(bits, count);
    if n == 0 { return a & mask(bits); }
    assert!(n < bits);
    (((a & mask(bits)) << n) | ((b & mask(bits)) >> (bits - n))) & mask(bits)
}
#[allow(dead_code)] #[inline] fn alu_shrd(bits: u32, a: u64, b: u64, count: u64) -> u64 {
    let n = shift_count(bits, count);
    if n == 0 { return a & mask(bits); }
    assert!(n < bits);
    (((a & mask(bits)) >> n) | ((b & mask(bits)) << (bits - n))) & mask(bits)
}
#[allow(dead_code)] #[inline] fn alu_rol(bits: u32, a: u64, b: u64) -> u64 {
    let n = shift_count(bits, b) % bits;
    let value = a & mask(bits);
    if n == 0 { value } else { ((value << n) | (value >> (bits - n))) & mask(bits) }
}
#[allow(dead_code)] #[inline] fn alu_ror(bits: u32, a: u64, b: u64) -> u64 {
    let n = shift_count(bits, b) % bits;
    let value = a & mask(bits);
    if n == 0 { value } else { ((value >> n) | (value << (bits - n))) & mask(bits) }
}

pub fn {{FUNCTION}}(state: &mut WarmSource32State) -> [u8; SOURCE32_LEN] {
    let mut core = WarmSource32StageCore::new(state);
    for _ in 0..FULL_BLOCKS {
        block_core(&mut core);
    }
    last_core(&mut core);
    core.finish(state);
    state.source
}

#[allow(clippy::all, unused_parens)]
fn block_core(s: &mut WarmSource32StageCore) {
{{BLOCK_CALLS}}
}

#[allow(clippy::all, unused_parens)]
fn last_core(s: &mut WarmSource32StageCore) {
{{LAST_CALLS}}
}
'''


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--case1", required=True, help="name=trace-dir:state-dir")
    ap.add_argument("--case2", required=True, help="name=trace-dir:state-dir")
    ap.add_argument("--image", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--state-dir", required=True)
    args = ap.parse_args()
    cases = [load_case(spec) for spec in (args.case1, args.case2)]
    image = Path(args.image).read_bytes()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    cache = {}
    out_dir = Path(args.out_dir)
    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    for stage_name, cfg in STAGES.items():
        first = cases[0]["stages"][stage_name]
        second = cases[1]["stages"][stage_name]
        if cases[0]["pcs"][first["start"]:first["end"]] != cases[1]["pcs"][second["start"]:second["end"]]:
            raise ValueError(f"independent inputs execute different {stage_name} PCs")
        static = decode_and_census(cases[0], stage_name, image, md, cache)
        static |= decode_and_census(cases[1], stage_name, image, md, cache)
        insns = [cache[ip - LIB_BASE] for ip, _ in
                 cases[0]["trace"][first["start"]:first["start"] + cfg["block"]]]
        audit_flags(insns)
        for ins in insns:
            if ins.mnemonic != "jmp":
                emit(ins)
        tables, zero_ranges, pages = tables_rust(image, static)
        tables = tables.replace("super::end_tag_round_core::LIB_BASE", f"super::{cfg['prefix']}_core::LIB_BASE")
        tables = tables.replace("GENERATED by tools/transpile_end_tag.py", "GENERATED by tools/transpile_warm_source32.py")
        tables = tables.replace("End tag-round arithmetic core", "Start source-32 arithmetic core")
        (out_dir / f"{cfg['prefix']}_tables.rs").write_text(tables)
        block_calls, block_chunks = render_chunked(insns, "block_chunk")
        last_calls, last_chunks = render_chunked(insns[:cfg["prefix_records"]], "last_chunk")
        text = (TEMPLATE.replace("{{PREFIX}}", cfg["prefix"])
                .replace("{{FULL_BLOCKS}}", str(cfg["full_blocks"]))
                .replace("{{RW_COUNT}}", str(len(cfg["rw_offsets"])))
                .replace("{{RW_OFFSETS}}", ", ".join(f"0x{x:x}" for x in cfg["rw_offsets"]))
                .replace("{{RW_INDICES}}", ", ".join(str(RW_OFFSETS.index(x)) for x in cfg["rw_offsets"]))
                .replace("{{FUNCTION}}", f"transform_{cfg['prefix'].removeprefix('warm_')}")
                .replace("{{BLOCK_CALLS}}", block_calls)
                .replace("{{LAST_CALLS}}", last_calls))
        (out_dir / f"{cfg['prefix']}_core.rs").write_text(text + block_chunks + last_chunks)
        for case in cases:
            stage = case["stages"][stage_name]
            if len(stage["initial"]) != STATE_LEN or len(stage["expected"]) != STATE_LEN:
                raise ValueError(f"{case['name']}/{stage_name}: wrong semantic state length")
            path = state_dir / f"{case['name']}-{stage_name}.bin"
            path.write_bytes(stage["initial"] + stage["expected"])
            os.chmod(path, 0o600)
        print(f"{stage_name}: {cfg['block']} x{cfg['full_blocks']} +{cfg['prefix_records']}; "
              f"2 states; {zero_ranges} page-zero ranges and {pages} data pages")


if __name__ == "__main__":
    main()

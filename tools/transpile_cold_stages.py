#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Transpile the small D4/F8 cold-heap stages to pure Rust."""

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
from transpile_end_tail import LIB_BASE
from transpile_planter import audit_flags, emit

STACK_BASE = 0x7FFFFFFEF000
HEAP_BASE = 0x7FFFF77FF000
COLD_ADDRESS = 0x7FFFF78A22A0
COLD_LEN = 0xB0
FRAME_LEN = 0x4500
INPUT_LEN = 31
REC = 152
STATE_LEN = 128 + FRAME_LEN + COLD_LEN + 8 + INPUT_LEN
CONFIG = {
    "d4": dict(block=30, full=7, last=15, boundary=225, next=0xCD514,
               output=range(0x28, 0x48)),
    "f8": dict(block=29, full=11, last=1, boundary=320, next=0xCFF1F,
               output=range(0x94, 0xA0)),
}


def read_trace(root, stage):
    data = (root / f"{stage}.trace.bin").read_bytes()
    if len(data) % REC:
        raise ValueError(f"{root}: malformed trace")
    return [(struct.unpack_from("<Q", data, at)[0], struct.unpack_from("<16Q", data, at + 8))
            for at in range(0, len(data), REC)]


def decode(insns, index, case, image, md, cache):
    ip, registers = case["trace"][index]
    if registers[6] != case["rbp"]:
        raise ValueError(f"{case['name']}: RBP changes at {index}")
    rva = ip - LIB_BASE
    if rva not in cache:
        cache[rva] = next(md.disasm(image[rva:rva + 15], ip, count=1), None)
    ins = cache[rva]
    if ins is None:
        raise ValueError(f"cannot decode {rva:#x}")
    if ins.mnemonic in ("call", "ret") or (ins.mnemonic.startswith("j") and ins.mnemonic != "jmp"):
        raise ValueError(f"unsupported cold-stage control flow at {rva:#x}")
    return ins, registers


def input_addresses(case, image, md, cache):
    if case["stage"] == "f8":
        return 0, 0
    values = set()
    for index in range(CONFIG[case["stage"]]["boundary"]):
        ins, registers = decode(index, index, case, image, md, cache)
        if ins.mnemonic == "lea":
            continue
        for op_index, op in enumerate(ins.operands):
            if op.type != X86_OP_MEM or not (op.access & 1) or is_write_only_destination(ins, op_index, op):
                continue
            address = effective_address(ins, registers, op)
            for byte_index in range(op.size):
                current = (address + byte_index) & 0xFFFFFFFFFFFFFFFF
                if COLD_ADDRESS <= current < COLD_ADDRESS + COLD_LEN:
                    continue
                if case["rbp"] - FRAME_LEN <= current < case["rbp"] + FRAME_LEN:
                    continue
                if RODATA_START <= current - LIB_BASE < RODATA_END:
                    continue
                values.add(current)
    if not values:
        raise ValueError(f"{case['name']}: missing D4 input")
    start, end = min(values), max(values)
    if end - start + 1 != INPUT_LEN:
        raise ValueError(f"{case['name']}: input is not {INPUT_LEN} bytes")
    return start, start


def semantic(root, stem, registers, rbp, input_address):
    prefix = "" if stem == "stack" else f"{stem}_"
    stack = (root / f"{prefix}stack.bin").read_bytes()
    heap = (root / f"{prefix}heap.bin").read_bytes()
    frame_at = rbp - FRAME_LEN - STACK_BASE
    cold_at = COLD_ADDRESS - HEAP_BASE
    frame = stack[frame_at:frame_at + FRAME_LEN]
    cold = heap[cold_at:cold_at + COLD_LEN]
    if input_address:
        input_bytes = heap[input_address - HEAP_BASE:input_address - HEAP_BASE + INPUT_LEN]
    else:
        input_bytes = bytes(INPUT_LEN)
    if len(frame) != FRAME_LEN or len(cold) != COLD_LEN or len(input_bytes) != INPUT_LEN:
        raise ValueError(f"{root}/{stem}: truncated semantic state")
    return struct.pack("<16Q", *registers) + frame + cold + struct.pack("<Q", input_address) + input_bytes


def load_case(spec, stage, image, expected_stem="expected"):
    name, root = spec.split("=", 1)
    root = Path(root)
    trace = read_trace(root, stage)
    cfg = CONFIG[stage]
    pcs = [ip - LIB_BASE for ip, _ in trace]
    base = pcs[:cfg["block"]]
    for block in range(1, cfg["full"]):
        at = block * cfg["block"]
        if pcs[at:at + cfg["block"]] != base:
            raise ValueError(f"{name}: PC period differs at block {block}")
    if pcs[cfg["full"] * cfg["block"]:cfg["boundary"]] != base[:cfg["last"]]:
        raise ValueError(f"{name}: wrong final prefix")
    if pcs[cfg["boundary"]] != cfg["next"]:
        raise ValueError(f"{name}: wrong final boundary")
    case = dict(name=name, root=root, stage=stage, trace=trace, pcs=pcs,
                rbp=trace[0][1][6])
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    input_address, _ = input_addresses(case, image, md, {})
    initial = semantic(root, "stack", trace[0][1], case["rbp"], input_address)
    expected = semantic(root, expected_stem, trace[cfg["boundary"]][1], case["rbp"], input_address)
    case.update(initial=initial, expected=expected, input_address=input_address)
    return case


def census(case, image, md, cache):
    cfg = CONFIG[case["stage"]]
    static = set()
    cold_writes = set()
    input_reads = set()
    for index in range(cfg["boundary"]):
        ins, registers = decode(index, index, case, image, md, cache)
        if ins.mnemonic == "lea":
            continue
        for op_index, op in enumerate(ins.operands):
            if op.type != X86_OP_MEM:
                continue
            address = effective_address(ins, registers, op)
            if op.access & 1 and not is_write_only_destination(ins, op_index, op):
                for byte_index in range(op.size):
                    current = (address + byte_index) & 0xFFFFFFFFFFFFFFFF
                    if case["rbp"] - FRAME_LEN <= current < case["rbp"] + FRAME_LEN:
                        continue
                    if COLD_ADDRESS <= current < COLD_ADDRESS + COLD_LEN:
                        continue
                    if case["input_address"] and current >= case["input_address"] and current < case["input_address"] + INPUT_LEN:
                        input_reads.add(current - case["input_address"])
                        continue
                    rva_read = current - LIB_BASE
                    if RODATA_START <= rva_read < RODATA_END:
                        static.add(rva_read)
                        continue
                    raise ValueError(f"{case['name']}: unclassified read {current:#x} at {ins.address - LIB_BASE:#x}")
            if op.access & 2:
                for byte_index in range(op.size):
                    current = (address + byte_index) & 0xFFFFFFFFFFFFFFFF
                    if case["rbp"] - FRAME_LEN <= current < case["rbp"] + FRAME_LEN:
                        continue
                    if COLD_ADDRESS <= current < COLD_ADDRESS + COLD_LEN:
                        cold_writes.add(current - COLD_ADDRESS)
                        continue
                    raise ValueError(f"{case['name']}: unclassified write {current:#x} at {ins.address - LIB_BASE:#x}")
    if cold_writes != set(cfg["output"]):
        raise ValueError(f"{case['name']}: wrong output write set")
    if case["stage"] == "d4" and input_reads != set(range(INPUT_LEN)):
        raise ValueError(f"{case['name']}: incomplete D4 input read set")
    return static


def render_body(insns):
    body = []
    for ins in insns:
        body.append("        // %#x: %s %s" % (ins.address - LIB_BASE, ins.mnemonic, ins.op_str))
        body.append("        s.site = 0x%x;" % (ins.address - LIB_BASE))
        body.append("        {")
        lines = ["// measured CFF dispatch; structured Rust supplies the successor"] if ins.mnemonic == "jmp" else emit(ins)
        body.extend("            " + line for line in lines)
        body.append("        }")
    return "\n".join(body)


TEMPLATE = r'''// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0
//
// GENERATED by tools/transpile_cold_stages.py. Regenerate; do not hand-edit.

//! Exact small cold-heap stage. No Apple image, capture or native subprocess.

use crate::cold_stages::{ColdStageState, COLD_LEN, FRAME_LEN, INPUT_LEN};
use crate::{{PREFIX}}_tables;

pub(crate) const LIB_BASE: u64 = 0x7ffff7679000;
const COLD_ADDRESS: u64 = 0x7ffff78a22a0;
const FULL_BLOCKS: usize = {{FULL}};

#[derive(Clone, Default)]
struct Registers {
    rax: u64, rbx: u64, rcx: u64, rdx: u64,
    rsi: u64, rdi: u64, rbp: u64, rsp: u64,
    r8: u64, r9: u64, r10: u64, r11: u64,
    r12: u64, r13: u64, r14: u64, r15: u64,
}

struct ColdStageCore {
    regs: Registers,
    site: u64,
    zf: bool,
    cf: bool,
    frame: Vec<u8>,
    cold: [u8; COLD_LEN],
    input_address: u64,
    input: [u8; INPUT_LEN],
}

impl ColdStageCore {
    fn new(state: &ColdStageState) -> Self {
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
            cold: state.cold,
            input_address: state.input_address,
            input: state.input,
        }
    }

    fn finish(self, state: &mut ColdStageState) {
        let r = self.regs;
        state.registers = [
            r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp,
            r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15,
        ];
        state.frame = self.frame;
        state.cold = self.cold;
    }

    fn read8(&self, address: u64) -> u8 {
        let bottom = self.regs.rbp.wrapping_sub(FRAME_LEN as u64);
        if address >= bottom && address < bottom + FRAME_LEN as u64 {
            return self.frame[(address - bottom) as usize];
        }
        if (COLD_ADDRESS..COLD_ADDRESS + COLD_LEN as u64).contains(&address) {
            return self.cold[(address - COLD_ADDRESS) as usize];
        }
        if self.input_address != 0 && address >= self.input_address && address < self.input_address + INPUT_LEN as u64 {
            return self.input[(address - self.input_address) as usize];
        }
        if let Some(byte) = {{PREFIX}}_tables::read8(address) {
            return byte;
        }
        panic!("unclassified cold-stage read at {address:#x}, site {:#x}", self.site);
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
        if address >= bottom && address + size as u64 <= bottom + FRAME_LEN as u64 {
            let offset = (address - bottom) as usize;
            self.frame[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        if address >= COLD_ADDRESS && address + size as u64 <= COLD_ADDRESS + COLD_LEN as u64 {
            let offset = (address - COLD_ADDRESS) as usize;
            self.cold[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        panic!("unclassified cold-stage write at {address:#x}, site {:#x}", self.site);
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

#[allow(dead_code)]
pub fn {{FUNCTION}}_block(state: &mut ColdStageState) {
    let mut core = ColdStageCore::new(state);
    block_core(&mut core);
    core.finish(state);
}

#[allow(dead_code)]
pub fn {{FUNCTION}}_last(state: &mut ColdStageState) {
    let mut core = ColdStageCore::new(state);
    last_core(&mut core);
    core.finish(state);
}

pub fn {{FUNCTION}}(state: &mut ColdStageState) {
    let mut core = ColdStageCore::new(state);
    for _ in 0..FULL_BLOCKS {
        block_core(&mut core);
    }
    last_core(&mut core);
    core.finish(state);
}

#[allow(clippy::all, unused_parens)]
fn block_core(s: &mut ColdStageCore) {
{{BLOCK}}
}

#[allow(clippy::all, unused_parens)]
fn last_core(s: &mut ColdStageCore) {
{{LAST}}
}
'''


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stage", choices=sorted(CONFIG), required=True)
    ap.add_argument("--case1", required=True)
    ap.add_argument("--case2", required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--state-dir", required=True)
    ap.add_argument("--expected-stem", default="expected")
    args = ap.parse_args()
    stage = args.stage
    image = Path(args.image).read_bytes()
    cases = [load_case(spec, stage, image, args.expected_stem) for spec in (args.case1, args.case2)]
    if cases[0]["pcs"][:CONFIG[stage]["boundary"] + 1] != cases[1]["pcs"][:CONFIG[stage]["boundary"] + 1]:
        raise ValueError("independent inputs execute different cold-stage PCs")
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    cache = {}
    static = census(cases[0], image, md, cache)
    static |= census(cases[1], image, md, cache)
    insns = [cache[ip - LIB_BASE] for ip, _ in cases[0]["trace"][:CONFIG[stage]["block"]]]
    audit_flags(insns)
    for ins in insns:
        if ins.mnemonic != "jmp":
            emit(ins)
    tables, zero_ranges, pages = tables_rust(image, static)
    tables = tables.replace("super::end_tag_round_core::LIB_BASE", f"super::cold_{stage}_core::LIB_BASE")
    tables = tables.replace("GENERATED by tools/transpile_end_tag.py", "GENERATED by tools/transpile_cold_stages.py")
    tables = tables.replace("End tag-round arithmetic core", "cold-stage arithmetic core")
    out_dir = Path(args.out_dir)
    (out_dir / f"cold_{stage}_tables.rs").write_text(tables)
    text = (TEMPLATE.replace("{{PREFIX}}", f"cold_{stage}")
            .replace("{{FULL}}", str(CONFIG[stage]["full"]))
            .replace("{{FUNCTION}}", f"transform_cold_{stage}")
            .replace("{{BLOCK}}", render_body(insns))
            .replace("{{LAST}}", render_body(insns[:CONFIG[stage]["last"]])))
    (out_dir / f"cold_{stage}_core.rs").write_text(text)
    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    for case in cases:
        if len(case["initial"]) != STATE_LEN or len(case["expected"]) != STATE_LEN:
            raise ValueError(f"{case['name']}: wrong semantic state length")
        path = state_dir / f"{case['name']}.bin"
        path.write_bytes(case["initial"] + case["expected"])
        os.chmod(path, 0o600)
    print(f"{stage}: {CONFIG[stage]['block']} x{CONFIG[stage]['full']} +{CONFIG[stage]['last']}; {zero_ranges} page-zero ranges and {pages} data pages")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Transpile the previous-buffer producer for the source60 seed input."""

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
from transpile_planter import FLAG_NEUTRAL, bits, emit

STACK_BASE = 0x7FFFFFFEF000
HEAP_BASE = 0x7FFFF77FF000
OUTPUT_ADDRESS = 0x7FFFF780F25C
OUTPUT_LEN = 60
FRAME_LEN = 0x4500
REC = 152
ENTRY_PC = LIB_BASE + 0xB8DD0
FINAL_PC = LIB_BASE + 0xBC3DC
PREFIX_LEN = 82
BLOCK_LEN = 183
BLOCKS = 15
EXECUTED = PREFIX_LEN + BLOCK_LEN * BLOCKS
INPUT_LEN = 8
STATE_LEN = 128 + FRAME_LEN + 8 + INPUT_LEN + OUTPUT_LEN


def read_trace(root):
    data = (root / "prevbuf.trace.bin").read_bytes()
    if not data or len(data) % REC:
        raise ValueError(f"{root}: malformed prevbuf trace")
    return [(struct.unpack_from("<Q", data, at)[0], struct.unpack_from("<16Q", data, at + 8))
            for at in range(0, len(data), REC)]


def occurrence(trace, pc, occurrence):
    seen = 0
    for index, (ip, _) in enumerate(trace):
        if ip == pc:
            seen += 1
            if seen == occurrence:
                return index
    raise ValueError(f"PC {pc:#x} occurrence {occurrence} not found")


def window(data, base, address, length, label):
    offset = address - base
    if offset < 0 or offset + length > len(data):
        raise ValueError(f"truncated {label}")
    return data[offset:offset + length]


def load_case(spec, image, md):
    name, root = spec.split("=", 1)
    root = Path(root)
    trace = read_trace(root)
    start = occurrence(trace, ENTRY_PC, 2)
    final = occurrence(trace, FINAL_PC, 16)
    if final - start != EXECUTED:
        raise ValueError(f"{name}: wrong prevbuf segment length {final - start}")
    rbp = trace[start][1][6]
    if any(regs[6] != rbp for _, regs in trace[start:final + 1]):
        raise ValueError(f"{name}: RBP changes")
    segment = trace[start:final]
    pcs = [ip - LIB_BASE for ip, _ in segment]
    prefix = pcs[:PREFIX_LEN]
    block = pcs[PREFIX_LEN:PREFIX_LEN + BLOCK_LEN]
    for repeat in range(1, BLOCKS):
        at = PREFIX_LEN + repeat * BLOCK_LEN
        if pcs[at:at + BLOCK_LEN] != block:
            raise ValueError(f"{name}: PC period differs at block {repeat}")
    # Derive the single external qword input from unclassified reads.
    cache = {}
    unknown = set()
    for ip, registers in segment:
        rva = ip - LIB_BASE
        if rva not in cache:
            cache[rva] = next(md.disasm(image[rva:rva + 15], ip, count=1), None)
        ins = cache[rva]
        if ins is None or ins.mnemonic == "lea":
            continue
        for op_index, op in enumerate(ins.operands):
            if op.type != X86_OP_MEM or not (op.access & 1) or is_write_only_destination(ins, op_index, op):
                continue
            address = effective_address(ins, registers, op)
            for byte_index in range(op.size):
                current = (address + byte_index) & 0xFFFFFFFFFFFFFFFF
                if rbp - FRAME_LEN <= current < rbp + FRAME_LEN:
                    continue
                if OUTPUT_ADDRESS <= current < OUTPUT_ADDRESS + OUTPUT_LEN:
                    continue
                if RODATA_START <= current - LIB_BASE < RODATA_END:
                    continue
                unknown.add(current)
    if len(unknown) != INPUT_LEN or max(unknown) - min(unknown) != INPUT_LEN - 1:
        raise ValueError(f"{name}: expected one {INPUT_LEN}-byte external input, got {len(unknown)} bytes")
    input_address = min(unknown)

    def semantic(stem, registers):
        stack = (root / f"{stem}_stack.bin").read_bytes()
        heap = (root / f"{stem}_heap.bin").read_bytes()
        frame = window(stack, STACK_BASE, rbp - FRAME_LEN, FRAME_LEN, f"{stem} frame")
        output = window(heap, HEAP_BASE, OUTPUT_ADDRESS, OUTPUT_LEN, f"{stem} output")
        input_bytes = window(heap, HEAP_BASE, input_address, INPUT_LEN, f"{stem} input")
        return (struct.pack("<16Q", *registers) + frame + struct.pack("<Q", input_address)
                + input_bytes + output)

    return dict(name=name, root=root, trace=trace, pcs=pcs, start=start, final=final,
                rbp=rbp, input_address=input_address,
                initial=semantic("initial", trace[start][1]),
                expected=semantic("final", trace[final][1]))


def decode(case, index, image, md, cache):
    ip, registers = case["trace"][index]
    rva = ip - LIB_BASE
    if rva not in cache:
        cache[rva] = next(md.disasm(image[rva:rva + 15], ip, count=1), None)
    ins = cache[rva]
    if ins is None:
        raise ValueError(f"cannot decode {rva:#x}")
    if ins.mnemonic in ("call", "ret") or (ins.mnemonic.startswith("j") and ins.mnemonic != "jmp"):
        raise ValueError(f"unsupported prevbuf control flow at {rva:#x}")
    return ins, registers


def census(case, image, md, cache):
    static = set()
    output_writes = set()
    for index in range(case["start"], case["final"]):
        ins, registers = decode(case, index, image, md, cache)
        if ins.mnemonic == "lea":
            continue
        for op_index, op in enumerate(ins.operands):
            if op.type != X86_OP_MEM:
                continue
            address = effective_address(ins, registers, op)
            for byte_index in range(op.size):
                current = (address + byte_index) & 0xFFFFFFFFFFFFFFFF
                if case["rbp"] - FRAME_LEN <= current < case["rbp"] + FRAME_LEN:
                    continue
                if OUTPUT_ADDRESS <= current < OUTPUT_ADDRESS + OUTPUT_LEN:
                    if op.access & 2:
                        output_writes.add(current - OUTPUT_ADDRESS)
                    continue
                if case["input_address"] <= current < case["input_address"] + INPUT_LEN:
                    if op.access & 2:
                        raise ValueError(f"{case['name']}: prevbuf writes its external input")
                    continue
                rva_read = current - LIB_BASE
                if RODATA_START <= rva_read < RODATA_END:
                    if op.access & 1 and not is_write_only_destination(ins, op_index, op):
                        static.add(rva_read)
                    continue
                raise ValueError(f"{case['name']}: unclassified address {current:#x} at {ins.address - LIB_BASE:#x}")
    if output_writes != set(range(16)):
        raise ValueError(f"{case['name']}: wrong prevbuf output write set")
    return static


def audit_prevbuf_flags(insns):
    accepted = {"cmp", "test", "and", "or", "xor", "neg", "add", "sub"}
    consumers = {"sete", "setne", "seta", "setb", "cmove", "cmovne", "cmova", "cmovae", "cmovb", "adc"}
    source = None
    for ins in insns:
        mn = ins.mnemonic
        if mn in consumers:
            if source not in accepted:
                raise ValueError(f"unproven prevbuf flag source at {ins.address - LIB_BASE:#x}: {ins.op_str}")
            if mn == "adc":
                source = None
        elif mn in accepted:
            source = mn
        elif mn not in FLAG_NEUTRAL:
            source = None


def render(insns):
    body = []
    for ins in insns:
        body.append("        // %#x: %s %s" % (ins.address - LIB_BASE, ins.mnemonic, ins.op_str))
        body.append("        s.site = 0x%x;" % (ins.address - LIB_BASE))
        body.append("        {")
        lines = ["// measured CFF dispatch; structured Rust supplies the successor"] if ins.mnemonic == "jmp" else emit(ins)
        if ins.mnemonic == "add":
            width = bits(ins)
            lines += [
                "s.zf = _v == 0;",
                f"s.cf = ((_a & mask({width})) as u128 + (_b & mask({width})) as u128) > (mask({width}) as u128);",
            ]
        elif ins.mnemonic == "sub":
            width = bits(ins)
            lines += [
                "s.zf = _v == 0;",
                f"s.cf = (_a & mask({width})) < (_b & mask({width}));",
            ]
        body.extend("            " + line for line in lines)
        body.append("        }")
    return "\n".join(body)


TEMPLATE = r'''// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0
//
// GENERATED by tools/transpile_source60_prevbuf.py. Regenerate; do not hand-edit.

//! Previous-buffer producer for the source60 seed: prefix plus fifteen blocks.

use crate::source60_prevbuf::{Source60PrevBufState, FRAME_LEN, INPUT_LEN, OUTPUT_ADDRESS, OUTPUT_LEN};
use crate::source60_prevbuf_tables;

pub(crate) const LIB_BASE: u64 = 0x7ffff7679000;

#[derive(Clone, Default)]
struct Registers {
    rax: u64, rbx: u64, rcx: u64, rdx: u64,
    rsi: u64, rdi: u64, rbp: u64, rsp: u64,
    r8: u64, r9: u64, r10: u64, r11: u64,
    r12: u64, r13: u64, r14: u64, r15: u64,
}

struct Source60PrevBufCore {
    regs: Registers,
    site: u64,
    zf: bool,
    cf: bool,
    frame: Vec<u8>,
    input_address: u64,
    input: [u8; INPUT_LEN],
    output: [u8; OUTPUT_LEN],
}

impl Source60PrevBufCore {
    fn new(state: &Source60PrevBufState) -> Self {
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
            input_address: state.input_address,
            input: state.input,
            output: state.output,
        }
    }

    fn finish(self, state: &mut Source60PrevBufState) {
        let r = self.regs;
        state.registers = [
            r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp,
            r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15,
        ];
        state.frame = self.frame;
        state.output = self.output;
    }

    fn read8(&self, address: u64) -> u8 {
        let bottom = self.regs.rbp.wrapping_sub(FRAME_LEN as u64);
        if address >= bottom && address < bottom + FRAME_LEN as u64 {
            return self.frame[(address - bottom) as usize];
        }
        if self.input_address != 0 && address >= self.input_address && address < self.input_address + INPUT_LEN as u64 {
            return self.input[(address - self.input_address) as usize];
        }
        if (OUTPUT_ADDRESS..OUTPUT_ADDRESS + OUTPUT_LEN as u64).contains(&address) {
            return self.output[(address - OUTPUT_ADDRESS) as usize];
        }
        if let Some(byte) = source60_prevbuf_tables::read8(address) {
            return byte;
        }
        panic!("unclassified prevbuf read at {address:#x}, site {:#x}", self.site);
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
        if address >= OUTPUT_ADDRESS && address + size as u64 <= OUTPUT_ADDRESS + OUTPUT_LEN as u64 {
            let offset = (address - OUTPUT_ADDRESS) as usize;
            self.output[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        panic!("unclassified prevbuf write at {address:#x}, site {:#x}", self.site);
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

/// Execute the prefix and fifteen repeated blocks; return previous-buffer bytes.
pub fn transform_source60_prevbuf(state: &mut Source60PrevBufState) -> [u8; 16] {
    let mut core = Source60PrevBufCore::new(state);
    prefix_core(&mut core);
    for _ in 0..15 {
        block_core(&mut core);
    }
    core.finish(state);
    state.output[..16].try_into().expect("16-byte previous buffer")
}

#[allow(clippy::all, unused_parens)]
fn prefix_core(s: &mut Source60PrevBufCore) {
{{PREFIX}}
}

#[allow(clippy::all, unused_parens)]
fn block_core(s: &mut Source60PrevBufCore) {
{{BLOCK}}
}
'''


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--case1", required=True)
    ap.add_argument("--case2", required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--state-dir", required=True)
    args = ap.parse_args()
    image = Path(args.image).read_bytes()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    cases = [load_case(spec, image, md) for spec in (args.case1, args.case2)]
    if cases[0]["pcs"] != cases[1]["pcs"]:
        raise ValueError("independent inputs execute different prevbuf PCs")
    cache = {}
    static = census(cases[0], image, md, cache) | census(cases[1], image, md, cache)
    prefix = [cache[ip - LIB_BASE] for ip, _ in cases[0]["trace"][cases[0]["start"]:cases[0]["start"] + PREFIX_LEN]]
    block = [cache[ip - LIB_BASE] for ip, _ in cases[0]["trace"][cases[0]["start"] + PREFIX_LEN:cases[0]["start"] + PREFIX_LEN + BLOCK_LEN]]
    audit_prevbuf_flags(prefix + block + block)
    for ins in prefix + block:
        if ins.mnemonic != "jmp":
            emit(ins)
    tables, zero_ranges, pages = tables_rust(image, static)
    tables = tables.replace("super::end_tag_round_core::LIB_BASE", "super::source60_prevbuf_core::LIB_BASE")
    tables = tables.replace("GENERATED by tools/transpile_end_tag.py", "GENERATED by tools/transpile_source60_prevbuf.py")
    tables = tables.replace("End tag-round arithmetic core", "source60-prevbuf arithmetic core")
    out_dir = Path(args.out_dir)
    (out_dir / "source60_prevbuf_tables.rs").write_text(tables)
    text = TEMPLATE.replace("{{PREFIX}}", render(prefix)).replace("{{BLOCK}}", render(block))
    (out_dir / "source60_prevbuf_core.rs").write_text(text)
    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    for case in cases:
        path = state_dir / f"{case['name']}.bin"
        path.write_bytes(case["initial"] + case["expected"])
        os.chmod(path, 0o600)
    print(f"prevbuf: {PREFIX_LEN} + {BLOCKS}x{BLOCK_LEN}; {zero_ranges} page-zero ranges and {pages} data pages")


if __name__ == "__main__":
    main()

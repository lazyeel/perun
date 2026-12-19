#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Transpile the straight-line source60 seed producer to pure Rust."""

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
HIGH_ADDRESS = 0x7FFFF78C8000
HIGH_LEN = 0x2800
DATA_ADDRESS = 0x7FFFF77FB000
DATA_LEN = 0x5000
OUTPUT_ADDRESS = 0x7FFFF780F25C
OUTPUT_LEN = 60
FRAME_LEN = 0x4500
REC = 152
EXPECTED_RECORDS = 3367
EXECUTED = EXPECTED_RECORDS - 1
ENTRY_RVA = 0xC8A6C
FINAL_RVA = 0xCBE8E
STATE_LEN = 128 + FRAME_LEN + HIGH_LEN + DATA_LEN + OUTPUT_LEN
CHUNK = 512


def read_trace(root):
    data = (root / "seed.trace.bin").read_bytes()
    if len(data) != EXPECTED_RECORDS * REC:
        raise ValueError(f"{root}: expected {EXPECTED_RECORDS} records, got {len(data) // REC}")
    return [(struct.unpack_from("<Q", data, at)[0], struct.unpack_from("<16Q", data, at + 8))
            for at in range(0, len(data), REC)]


def window(data, base, address, length, label):
    offset = address - base
    if offset < 0 or offset + length > len(data):
        raise ValueError(f"truncated {label}")
    return data[offset:offset + length]


def semantic(root, stem, registers):
    stack = (root / f"{stem}_stack.bin").read_bytes()
    heap = (root / f"{stem}_heap.bin").read_bytes()
    data = (root / f"{stem}_ca_rw.bin").read_bytes()
    rbp = registers[6]
    frame = window(stack, STACK_BASE, rbp - FRAME_LEN, FRAME_LEN, f"{stem} frame")
    high = window(heap, HEAP_BASE, HIGH_ADDRESS, HIGH_LEN, f"{stem} high heap")
    output = window(heap, HEAP_BASE, OUTPUT_ADDRESS, OUTPUT_LEN, f"{stem} output")
    if len(data) != DATA_LEN:
        raise ValueError(f"{stem}: truncated relocated RW")
    return struct.pack("<16Q", *registers) + frame + high + data + output


def load_case(spec):
    name, root = spec.split("=", 1)
    root = Path(root)
    trace = read_trace(root)
    if trace[0][0] - LIB_BASE != ENTRY_RVA or trace[-1][0] - LIB_BASE != FINAL_RVA:
        raise ValueError(f"{name}: wrong seed boundaries")
    rbp = trace[0][1][6]
    if any(regs[6] != rbp for _, regs in trace):
        raise ValueError(f"{name}: RBP changes")
    return dict(name=name, trace=trace, rbp=rbp,
                initial=semantic(root, "initial", trace[0][1]),
                expected=semantic(root, "final", trace[-1][1]))


def decode(index, case, image, md, cache):
    ip, registers = case["trace"][index]
    rva = ip - LIB_BASE
    if rva not in cache:
        cache[rva] = next(md.disasm(image[rva:rva + 15], ip, count=1), None)
    ins = cache[rva]
    if ins is None:
        raise ValueError(f"cannot decode {rva:#x}")
    if ins.mnemonic in ("call", "ret", "jmp") or ins.mnemonic.startswith("j"):
        raise ValueError(f"seed producer is not straight-line at {rva:#x}: {ins.mnemonic}")
    return ins, registers


def census(case, image, md, cache):
    static = set()
    output_writes = set()
    insns = []
    for index in range(EXECUTED):
        ins, registers = decode(index, case, image, md, cache)
        insns.append(ins)
        if ins.mnemonic == "lea":
            continue
        for op_index, op in enumerate(ins.operands):
            if op.type != X86_OP_MEM:
                continue
            address = effective_address(ins, registers, op)
            for byte_index in range(op.size):
                current = (address + byte_index) & 0xFFFFFFFFFFFFFFFF
                rbp = case["rbp"]
                if rbp - FRAME_LEN <= current < rbp + FRAME_LEN:
                    continue
                if HIGH_ADDRESS <= current < HIGH_ADDRESS + HIGH_LEN:
                    if op.access & 2:
                        raise ValueError(f"{case['name']}: seed writes relocated-input high heap at {ins.address - LIB_BASE:#x}")
                    continue
                if DATA_ADDRESS <= current < DATA_ADDRESS + DATA_LEN:
                    if op.access & 2:
                        raise ValueError(f"{case['name']}: seed writes relocated RW at {ins.address - LIB_BASE:#x}")
                    continue
                if OUTPUT_ADDRESS <= current < OUTPUT_ADDRESS + OUTPUT_LEN:
                    if op.access & 2:
                        output_writes.add(current - OUTPUT_ADDRESS)
                    continue
                rva_read = current - LIB_BASE
                if RODATA_START <= rva_read < RODATA_END:
                    if op.access & 1 and not is_write_only_destination(ins, op_index, op):
                        static.add(rva_read)
                    continue
                raise ValueError(f"{case['name']}: unclassified address {current:#x} at {ins.address - LIB_BASE:#x}")
    if output_writes != set(range(16)):
        raise ValueError(f"{case['name']}: wrong seed output write set")
    return insns, static


def render(insns):
    body = []
    for ins in insns:
        body.append("        // %#x: %s %s" % (ins.address - LIB_BASE, ins.mnemonic, ins.op_str))
        body.append("        s.site = 0x%x;" % (ins.address - LIB_BASE))
        body.append("        {")
        body.extend("            " + line for line in emit(ins))
        body.append("        }")
    return "\n".join(body)


TEMPLATE = r'''// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0
//
// GENERATED by tools/transpile_source60_seed.py. Regenerate; do not hand-edit.

//! Straight-line 3,366-instruction producer of the source60 A seed.

use crate::source60_seed::{
    Source60SeedState, DATA_ADDRESS, DATA_LEN, FRAME_LEN, HIGH_ADDRESS, HIGH_LEN,
    OUTPUT_ADDRESS, OUTPUT_LEN,
};
use crate::source60_seed_tables;

pub(crate) const LIB_BASE: u64 = 0x7ffff7679000;

#[derive(Clone, Default)]
struct Registers {
    rax: u64, rbx: u64, rcx: u64, rdx: u64,
    rsi: u64, rdi: u64, rbp: u64, rsp: u64,
    r8: u64, r9: u64, r10: u64, r11: u64,
    r12: u64, r13: u64, r14: u64, r15: u64,
}

struct Source60SeedCore {
    regs: Registers,
    site: u64,
    zf: bool,
    cf: bool,
    frame: Vec<u8>,
    high: [u8; HIGH_LEN],
    data: [u8; DATA_LEN],
    output: [u8; OUTPUT_LEN],
}

impl Source60SeedCore {
    fn new(state: &Source60SeedState) -> Self {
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
            high: state.high,
            data: state.data,
            output: state.output,
        }
    }

    fn finish(self, state: &mut Source60SeedState) {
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
        if (HIGH_ADDRESS..HIGH_ADDRESS + HIGH_LEN as u64).contains(&address) {
            return self.high[(address - HIGH_ADDRESS) as usize];
        }
        if (DATA_ADDRESS..DATA_ADDRESS + DATA_LEN as u64).contains(&address) {
            return self.data[(address - DATA_ADDRESS) as usize];
        }
        if (OUTPUT_ADDRESS..OUTPUT_ADDRESS + OUTPUT_LEN as u64).contains(&address) {
            return self.output[(address - OUTPUT_ADDRESS) as usize];
        }
        if let Some(byte) = source60_seed_tables::read8(address) {
            return byte;
        }
        panic!("unclassified source60-seed read at {address:#x}, site {:#x}", self.site);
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
        panic!("unclassified source60-seed write at {address:#x}, site {:#x}", self.site);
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

/// Execute through the final seed store and return the generated 16 bytes.
pub fn transform_source60_seed(state: &mut Source60SeedState) -> [u8; 16] {
    let mut core = Source60SeedCore::new(state);
{{CHUNK_CALLS}}
    core.finish(state);
    state.output[..16].try_into().expect("16-byte source60 seed")
}

{{CHUNKS}}
'''


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--case1", required=True)
    ap.add_argument("--case2", required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--state-dir", required=True)
    args = ap.parse_args()
    cases = [load_case(spec) for spec in (args.case1, args.case2)]
    if [ip for ip, _ in cases[0]["trace"]] != [ip for ip, _ in cases[1]["trace"]]:
        raise ValueError("independent inputs execute different seed PCs")
    image = Path(args.image).read_bytes()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    cache = {}
    insns, static = census(cases[0], image, md, cache)
    static |= census(cases[1], image, md, cache)[1]
    audit_flags(insns)
    for ins in insns:
        emit(ins)
    tables, zero_ranges, pages = tables_rust(image, static)
    tables = tables.replace("super::end_tag_round_core::LIB_BASE", "super::source60_seed_core::LIB_BASE")
    tables = tables.replace("GENERATED by tools/transpile_end_tag.py", "GENERATED by tools/transpile_source60_seed.py")
    tables = tables.replace("End tag-round arithmetic core", "source60-seed arithmetic core")
    out_dir = Path(args.out_dir)
    (out_dir / "source60_seed_tables.rs").write_text(tables)
    chunks = []
    calls = []
    for index in range(0, len(insns), CHUNK):
        part = insns[index:index + CHUNK]
        number = index // CHUNK
        calls.append(f"    chunk{number}(&mut core);")
        chunks.append(
            "#[allow(clippy::all, unused_parens)]\n"
            f"fn chunk{number}(s: &mut Source60SeedCore) {{\n{render(part)}\n}}"
        )
    text = TEMPLATE.replace("{{CHUNK_CALLS}}", "\n".join(calls)).replace("{{CHUNKS}}", "\n\n".join(chunks))
    (out_dir / "source60_seed_core.rs").write_text(text)
    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    for case in cases:
        path = state_dir / f"{case['name']}.bin"
        path.write_bytes(case["initial"] + case["expected"])
        os.chmod(path, 0o600)
    print(f"seed: {EXECUTED} straight-line instructions; {zero_ranges} page-zero ranges and {pages} data pages")


if __name__ == "__main__":
    main()

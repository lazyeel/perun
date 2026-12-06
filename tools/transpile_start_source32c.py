#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Transpile the two measured 488-instruction Start source-32c passes."""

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
HEAP_BASE = 0x7FFFF77FF000
FRAME_LEN = 0x4500
HEAP_LEN = 0x4000
DATA_ADDRESS = 0x7FFFF77FB000
DATA_LEN = 0x5000
TAIL_ADDRESS = 0x7FFFF78A22A4
SOURCE_ADDRESS = TAIL_ADDRESS
SOURCE_LEN = 32
BLOCK = 488
SECOND = 3436
FINAL = 3924
REC = 152
STATE_LEN = 128 + FRAME_LEN + HEAP_LEN + DATA_LEN + SOURCE_LEN + SOURCE_LEN


def read_trace(path):
    data = Path(path).read_bytes()
    if len(data) < (FINAL + 1) * REC or len(data) % REC:
        raise ValueError(f"{path}: truncated or malformed trace")
    return [(struct.unpack_from("<Q", data, at)[0], struct.unpack_from("<16Q", data, at + 8))
            for at in range(0, len(data), REC)]


def semantic(root, stem, registers, rbp):
    prefix = "" if stem == "stack" else f"{stem}_"
    stack = (root / f"{prefix}stack.bin").read_bytes()
    heap = (root / f"{prefix}heap.bin").read_bytes()
    data = (root / f"{prefix}ca_rw.bin").read_bytes()
    frame_at = rbp - 0x500 - STACK_BASE
    high_at = 0x7FFFF78C8000 - HEAP_BASE
    tail_at = TAIL_ADDRESS - HEAP_BASE
    frame = stack[frame_at:frame_at + FRAME_LEN]
    high = heap[high_at:high_at + HEAP_LEN]
    source = heap[tail_at:tail_at + SOURCE_LEN]
    tail = heap[tail_at:tail_at + SOURCE_LEN]
    if len(frame) != FRAME_LEN or len(high) != HEAP_LEN or len(data) != DATA_LEN or len(source) != SOURCE_LEN or len(tail) != SOURCE_LEN:
        raise ValueError(f"{root}/{stem}: truncated semantic state")
    return struct.pack("<16Q", *registers) + frame + high + data + source + tail


def load_case(spec):
    name, root = spec.split("=", 1)
    root = Path(root)
    trace = read_trace(root / "source32c.trace.bin")
    pcs = [ip - LIB_BASE for ip, _ in trace]
    if pcs[:BLOCK] != pcs[SECOND:SECOND + BLOCK]:
        raise ValueError(f"{name}: the two 488-instruction passes differ")
    if pcs[BLOCK - 1] != 0x148F9E or pcs[FINAL - 1] != 0x148F9E or pcs[FINAL] != 0x148FA2:
        raise ValueError(f"{name}: wrong final-store boundary")
    rbp = trace[0][1][6]
    initial = semantic(root, "stack", trace[0][1], rbp)
    first = semantic(root, "first", trace[BLOCK][1], rbp)
    middle = semantic(root, "middle", trace[SECOND][1], rbp)
    expected = semantic(root, "expected", trace[FINAL][1], rbp)
    return dict(name=name, trace=trace, pcs=pcs, initial=initial, first=first,
                middle=middle, expected=expected, rbp=rbp)


def census(case, image, md, cache):
    static = set()
    source_writes = set()
    indices = list(range(BLOCK)) + list(range(SECOND, SECOND + BLOCK))
    for index in indices:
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
            raise ValueError(f"unsupported Start source-32c control flow at {rva:#x}")
        if ins.mnemonic == "lea":
            continue
        bottom = case["rbp"] - FRAME_LEN
        for op_index, op in enumerate(ins.operands):
            if op.type != X86_OP_MEM:
                continue
            address = effective_address(ins, registers, op)
            if op.access & 1 and not is_write_only_destination(ins, op_index, op):
                for byte_index in range(op.size):
                    current = (address + byte_index) & 0xFFFFFFFFFFFFFFFF
                    if bottom <= current < case["rbp"]:
                        continue
                    if 0x7FFFF78C8000 <= current < 0x7FFFF78C8000 + HEAP_LEN:
                        continue
                    if TAIL_ADDRESS <= current < TAIL_ADDRESS + SOURCE_LEN:
                        continue
                    if DATA_ADDRESS <= current < DATA_ADDRESS + DATA_LEN:
                        continue
                    rva_read = current - LIB_BASE
                    if RODATA_START <= rva_read < RODATA_END:
                        static.add(rva_read)
                        continue
                    raise ValueError(f"{case['name']}: unclassified read {current:#x} at {rva:#x}")
            if op.access & 2:
                for byte_index in range(op.size):
                    current = (address + byte_index) & 0xFFFFFFFFFFFFFFFF
                    if bottom <= current < case["rbp"]:
                        continue
                    if TAIL_ADDRESS <= current < TAIL_ADDRESS + SOURCE_LEN:
                        source_writes.add(current - TAIL_ADDRESS)
                        continue
                    raise ValueError(f"{case['name']}: unclassified write {current:#x} at {rva:#x}")
    if source_writes != set(range(SOURCE_LEN)):
        raise ValueError(f"{case['name']}: not all source-32 bytes are overwritten")
    return static


def render_body(insns):
    body = []
    for ins in insns:
        body.append("        // %#x: %s %s" % (ins.address - LIB_BASE, ins.mnemonic, ins.op_str))
        body.append("        s.site = 0x%x;" % (ins.address - LIB_BASE))
        body.append("        {")
        if ins.mnemonic == "jmp":
            lines = ["// measured CFF dispatch; structured Rust supplies the successor"]
        else:
            lines = emit(ins)
        body.extend("            " + line for line in lines)
        body.append("        }")
    return "\n".join(body)


TEMPLATE = r'''// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0
//
// GENERATED by tools/transpile_start_source32c.py. Regenerate; do not hand-edit.

//! Exact two-pass Start source-32c circuit. No Apple image or capture input.

use crate::end_source32c_core::Source32cState;
use crate::start_source32c_tables;

pub(crate) const LIB_BASE: u64 = 0x7ffff7679000;
const TAIL_ADDRESS: u64 = 0x7ffff78a22a4;
const SOURCE_ADDRESS: u64 = TAIL_ADDRESS;
const SOURCE_LEN: usize = 0x20;
const HEAP_ADDRESS: u64 = 0x7ffff78c8000;
const HEAP_LEN: usize = 0x4000;
const DATA_ADDRESS: u64 = 0x7ffff77fb000;
const DATA_LEN: usize = 0x5000;
const FRAME_LEN: usize = 0x4500;
const FRAME_BEFORE: u64 = 0x500;

#[derive(Clone, Default)]
struct Registers {
    rax: u64, rbx: u64, rcx: u64, rdx: u64,
    rsi: u64, rdi: u64, rbp: u64, rsp: u64,
    r8: u64, r9: u64, r10: u64, r11: u64,
    r12: u64, r13: u64, r14: u64, r15: u64,
}

struct StartSource32cCore {
    regs: Registers,
    site: u64,
    zf: bool,
    cf: bool,
    frame: Vec<u8>,
    heap: [u8; HEAP_LEN],
    data: [u8; DATA_LEN],
    source: [u8; SOURCE_LEN],
    tail: [u8; SOURCE_LEN],
}

impl StartSource32cCore {
    fn new(state: &Source32cState) -> Self {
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
            heap: state.heap,
            data: state.data,
            source: state.source,
            tail: state.tail,
        }
    }

    fn finish(self, state: &mut Source32cState) {
        let r = self.regs;
        state.registers = [
            r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp,
            r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15,
        ];
        state.frame = self.frame;
        state.tail = self.tail;
    }

    fn read8(&self, address: u64) -> u8 {
        let bottom = self.regs.rbp.wrapping_sub(FRAME_BEFORE);
        if address >= bottom && address < bottom + FRAME_LEN as u64 {
            return self.frame[(address - bottom) as usize];
        }
        if (HEAP_ADDRESS..HEAP_ADDRESS + HEAP_LEN as u64).contains(&address) {
            return self.heap[(address - HEAP_ADDRESS) as usize];
        }
        if (SOURCE_ADDRESS..SOURCE_ADDRESS + SOURCE_LEN as u64).contains(&address) {
            return self.source[(address - SOURCE_ADDRESS) as usize];
        }
        if (TAIL_ADDRESS..TAIL_ADDRESS + SOURCE_LEN as u64).contains(&address) {
            return self.tail[(address - TAIL_ADDRESS) as usize];
        }
        if (DATA_ADDRESS..DATA_ADDRESS + DATA_LEN as u64).contains(&address) {
            return self.data[(address - DATA_ADDRESS) as usize];
        }
        if let Some(byte) = start_source32c_tables::read8(address) {
            return byte;
        }
        panic!("unclassified Start source-32c read at {address:#x}, site {:#x}", self.site);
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
        let bottom = self.regs.rbp.wrapping_sub(FRAME_BEFORE);
        if address >= bottom && address + size as u64 <= bottom + FRAME_LEN as u64 {
            let offset = (address - bottom) as usize;
            self.frame[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        if address >= TAIL_ADDRESS && address + size as u64 <= TAIL_ADDRESS + SOURCE_LEN as u64 {
            let offset = (address - TAIL_ADDRESS) as usize;
            self.tail[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        panic!("unclassified Start source-32c write at {address:#x}, site {:#x}", self.site);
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

/// Execute one measured 488-instruction pass.
pub fn transform_start_source32c_pass(state: &mut Source32cState) -> [u8; SOURCE_LEN] {
    let mut core = StartSource32cCore::new(state);
    block_core(&mut core);
    core.finish(state);
    state.tail
}

#[allow(clippy::all, unused_parens)]
fn block_core(s: &mut StartSource32cCore) {
{{BODY}}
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
    cases = [load_case(spec) for spec in (args.case1, args.case2)]
    if cases[0]["pcs"][:BLOCK] != cases[1]["pcs"][:BLOCK]:
        raise ValueError("independent inputs execute different Start source-32c PCs")
    image = Path(args.image).read_bytes()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    cache = {}
    static = census(cases[0], image, md, cache)
    static |= census(cases[1], image, md, cache)
    insns = [cache[ip - LIB_BASE] for ip, _ in cases[0]["trace"][:BLOCK]]
    audit_flags(insns)
    for ins in insns:
        if ins.mnemonic != "jmp":
            emit(ins)
    tables, zero_ranges, pages = tables_rust(image, static)
    tables = tables.replace("super::end_tag_round_core::LIB_BASE", "super::start_source32c_core::LIB_BASE")
    tables = tables.replace("GENERATED by tools/transpile_end_tag.py", "GENERATED by tools/transpile_start_source32c.py")
    tables = tables.replace("End tag-round arithmetic core", "Start source-32c arithmetic core")
    out_dir = Path(args.out_dir)
    (out_dir / "start_source32c_tables.rs").write_text(tables)
    (out_dir / "start_source32c_core.rs").write_text(TEMPLATE.replace("{{BODY}}", render_body(insns)))
    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    for case in cases:
        if len(case["initial"]) != STATE_LEN or len(case["expected"]) != STATE_LEN:
            raise ValueError(f"{case['name']}: wrong semantic state length")
        path = state_dir / f"{case['name']}.bin"
        path.write_bytes(case["initial"] + case["first"] + case["middle"] + case["expected"])
        os.chmod(path, 0o600)
    print(f"transpiled two {BLOCK}-instruction passes; {zero_ranges} page-zero ranges and {pages} data pages")


if __name__ == "__main__":
    main()

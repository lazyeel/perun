#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Transpile the four small source60-input producer circuits to pure Rust."""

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
DATA_ADDRESS = 0x7FFFF77FB000
DATA_LEN = 0x5000
OUTPUT_ADDRESS = 0x7FFFF780F25C
OUTPUT_LEN = 60
FRAME_LEN = 0x4500
REC = 152
STATE_LEN = 128 + FRAME_LEN + DATA_LEN + OUTPUT_LEN
CONFIG = {
    "a": dict(start=0, boundary=616, block=41, full=15, last=1,
              initial="a_initial", expected="a_final", output=range(0, 16)),
    "b": dict(start=725, boundary=834, block=36, full=3, last=1,
              initial="b_initial", expected="b_final", output=range(16, 20)),
    "c": dict(start=140033, boundary=140718, block=36, full=19, last=1,
              initial="c_initial", expected="c_final", output=range(20, 40)),
    "d": dict(start=279917, boundary=280602, block=36, full=19, last=1,
              initial="d_initial", expected="d_final", output=range(40, 60)),
}


def read_trace(root):
    data = (root / "source60_inputs.trace.bin").read_bytes()
    if not data or len(data) % REC:
        raise ValueError(f"{root}: malformed source60-input trace")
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
    output = window(heap, 0x7FFFF77FF000, OUTPUT_ADDRESS, OUTPUT_LEN, f"{stem} output")
    if len(data) != DATA_LEN:
        raise ValueError(f"{stem}: truncated relocated RW")
    return struct.pack("<16Q", *registers) + frame + data + output


def load_case(spec, stage):
    name, root = spec.split("=", 1)
    root = Path(root)
    trace = read_trace(root)
    cfg = CONFIG[stage]
    pcs = [ip - LIB_BASE for ip, _ in trace]
    start, boundary = cfg["start"], cfg["boundary"]
    base = pcs[start:start + cfg["block"]]
    for block in range(1, cfg["full"]):
        at = start + block * cfg["block"]
        if pcs[at:at + cfg["block"]] != base:
            raise ValueError(f"{name}/{stage}: PC period differs at block {block}")
    if pcs[start + cfg["full"] * cfg["block"]:boundary] != base[:cfg["last"]]:
        raise ValueError(f"{name}/{stage}: wrong final prefix")
    initial = semantic(root, cfg["initial"], trace[start][1])
    expected = semantic(root, cfg["expected"], trace[boundary][1])
    return dict(name=name, trace=trace, pcs=pcs, start=start, boundary=boundary,
                initial=initial, expected=expected, rbp=trace[start][1][6])


def decode(case, index, image, md, cache):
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
        raise ValueError(f"unsupported source60-input control flow at {rva:#x}")
    return ins, registers


def census(case, stage, image, md, cache):
    cfg = CONFIG[stage]
    static = set()
    output_writes = set()
    for index in range(case["start"], case["boundary"]):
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
                    if op.access & 2:
                        continue
                elif DATA_ADDRESS <= current < DATA_ADDRESS + DATA_LEN:
                    pass
                elif OUTPUT_ADDRESS <= current < OUTPUT_ADDRESS + OUTPUT_LEN:
                    if op.access & 2:
                        output_writes.add(current - OUTPUT_ADDRESS)
                elif RODATA_START <= current - LIB_BASE < RODATA_END:
                    if op.access & 1 and not is_write_only_destination(ins, op_index, op):
                        static.add(current - LIB_BASE)
                else:
                    raise ValueError(f"{case['name']}: unclassified address {current:#x} at {ins.address - LIB_BASE:#x}")
    if output_writes != set(cfg["output"]):
        raise ValueError(f"{case['name']}: wrong output write set")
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
// GENERATED by tools/transpile_source60_inputs.py. Regenerate; do not hand-edit.

//! Exact small source60-input producer. No Apple image, capture or subprocess.

use crate::source60_inputs::{Source60InputState, DATA_ADDRESS, DATA_LEN, FRAME_LEN, OUTPUT_ADDRESS, OUTPUT_LEN};
use crate::source60_input_{{STAGE}}_tables;

pub(crate) const LIB_BASE: u64 = 0x7ffff7679000;
const FULL_BLOCKS: usize = {{FULL}};

#[derive(Clone, Default)]
struct Registers {
    rax: u64, rbx: u64, rcx: u64, rdx: u64,
    rsi: u64, rdi: u64, rbp: u64, rsp: u64,
    r8: u64, r9: u64, r10: u64, r11: u64,
    r12: u64, r13: u64, r14: u64, r15: u64,
}

struct Source60InputCore {
    regs: Registers,
    site: u64,
    zf: bool,
    cf: bool,
    frame: Vec<u8>,
    data: [u8; DATA_LEN],
    output: [u8; OUTPUT_LEN],
}

impl Source60InputCore {
    fn new(state: &Source60InputState) -> Self {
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
            data: state.data,
            output: state.output,
        }
    }

    fn finish(self, state: &mut Source60InputState) {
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
        if (DATA_ADDRESS..DATA_ADDRESS + DATA_LEN as u64).contains(&address) {
            return self.data[(address - DATA_ADDRESS) as usize];
        }
        if (OUTPUT_ADDRESS..OUTPUT_ADDRESS + OUTPUT_LEN as u64).contains(&address) {
            return self.output[(address - OUTPUT_ADDRESS) as usize];
        }
        if let Some(byte) = source60_input_{{STAGE}}_tables::read8(address) {
            return byte;
        }
        panic!("unclassified source60-input read at {address:#x}, site {:#x}", self.site);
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
        panic!("unclassified source60-input write at {address:#x}, site {:#x}", self.site);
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
pub fn transform_source60_input_{{STAGE}}_block(state: &mut Source60InputState) {
    let mut core = Source60InputCore::new(state);
    block_core(&mut core);
    core.finish(state);
}

#[allow(dead_code)]
pub fn transform_source60_input_{{STAGE}}_last(state: &mut Source60InputState) {
    let mut core = Source60InputCore::new(state);
    last_core(&mut core);
    core.finish(state);
}

pub fn transform_source60_input_{{STAGE}}(state: &mut Source60InputState) {
    let mut core = Source60InputCore::new(state);
    for _ in 0..FULL_BLOCKS {
        block_core(&mut core);
    }
    last_core(&mut core);
    core.finish(state);
}

#[allow(clippy::all, unused_parens)]
fn block_core(s: &mut Source60InputCore) {
{{BLOCK}}
}

#[allow(clippy::all, unused_parens)]
fn last_core(s: &mut Source60InputCore) {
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
    args = ap.parse_args()
    stage = args.stage
    cases = [load_case(spec, stage) for spec in (args.case1, args.case2)]
    if cases[0]["pcs"] != cases[1]["pcs"]:
        raise ValueError("independent inputs execute different source60-input PCs")
    image = Path(args.image).read_bytes()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    cache = {}
    static = census(cases[0], stage, image, md, cache) | census(cases[1], stage, image, md, cache)
    start = CONFIG[stage]["start"]
    insns = [cache[ip - LIB_BASE] for ip, _ in cases[0]["trace"][start:start + CONFIG[stage]["block"]]]
    audit_flags(insns)
    for ins in insns:
        if ins.mnemonic != "jmp":
            emit(ins)
    tables, zero_ranges, pages = tables_rust(image, static)
    tables = tables.replace("super::end_tag_round_core::LIB_BASE", f"super::source60_input_{stage}_core::LIB_BASE")
    tables = tables.replace("GENERATED by tools/transpile_end_tag.py", "GENERATED by tools/transpile_source60_inputs.py")
    tables = tables.replace("End tag-round arithmetic core", "source60-input arithmetic core")
    out_dir = Path(args.out_dir)
    (out_dir / f"source60_input_{stage}_tables.rs").write_text(tables)
    text = (TEMPLATE.replace("{{STAGE}}", stage)
            .replace("{{FULL}}", str(CONFIG[stage]["full"]))
            .replace("{{BLOCK}}", render_body(insns))
            .replace("{{LAST}}", render_body(insns[:CONFIG[stage]["last"]])))
    (out_dir / f"source60_input_{stage}_core.rs").write_text(text)
    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    for case in cases:
        path = state_dir / f"{case['name']}.{stage}.bin"
        path.write_bytes(case["initial"] + case["expected"])
        os.chmod(path, 0o600)
    print(f"{stage}: {CONFIG[stage]['block']} x{CONFIG[stage]['full']} +{CONFIG[stage]['last']}; {zero_ranges} page-zero ranges and {pages} data pages")


if __name__ == "__main__":
    main()

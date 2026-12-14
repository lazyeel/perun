#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Transpile the complete 149-instruction digest-zone stage to pure Rust."""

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
DEPOT_ADDRESS = 0x7FFFF780F300
DEPOT_LEN = 192
FRAME_LEN = 0x6000
INITIAL_RECORD = 75229
FINAL_RECORD = 75378
EXPECTED_RECORDS = FINAL_RECORD + 1
INITIAL_PC = 0x7FFFF7774DDE
FINAL_PC = 0x7FFFF7775162
REC = 152
STATE_LEN = 128 + FRAME_LEN + DEPOT_LEN
MIXER_STATE_LEN = 128 + FRAME_LEN + 0xA0


def read_trace(path):
    data = path.read_bytes()
    if len(data) != EXPECTED_RECORDS * REC:
        raise ValueError(f"{path}: expected {EXPECTED_RECORDS} records")
    return [(struct.unpack_from("<Q", data, at)[0], struct.unpack_from("<16Q", data, at + 8))
            for at in range(0, len(data), REC)]


def window(data, base, address, length, label):
    offset = address - base
    if offset < 0 or offset + length > len(data):
        raise ValueError(f"truncated {label}")
    return data[offset:offset + length]


def semantic(root, pc, registers):
    stem = f"store{pc:#x}"
    stack = (root / f"{stem}_stack.bin").read_bytes()
    heap = (root / f"{stem}_heap.bin").read_bytes()
    rbp = registers[6]
    frame = window(stack, STACK_BASE, rbp - 0x5000, FRAME_LEN, f"{stem} frame")
    depot = window(heap, HEAP_BASE, DEPOT_ADDRESS, DEPOT_LEN, f"{stem} depot")
    return struct.pack("<16Q", *registers) + frame + depot


def load_case(spec):
    name, root = spec.split("=", 1)
    root = Path(root)
    trace = read_trace(root / "digest.trace.bin")
    if trace[0][0] != LIB_BASE + 0xE6B54:
        raise ValueError(f"{name}: wrong mixer entry")
    if trace[INITIAL_RECORD][0] != INITIAL_PC or trace[FINAL_RECORD][0] != FINAL_PC:
        raise ValueError(f"{name}: wrong digest-stage boundaries")
    initial = semantic(root, INITIAL_PC, trace[INITIAL_RECORD][1])
    expected = semantic(root, FINAL_PC, trace[FINAL_RECORD][1])
    rbp = trace[0][1][6]
    stack = (root / "initial_stack.bin").read_bytes()
    heap = (root / "initial_heap.bin").read_bytes()
    frame = window(stack, STACK_BASE, rbp - 0x5000, FRAME_LEN, f"{name} mixer frame")
    mixer_heap = window(heap, HEAP_BASE, 0x7FFFF78A22B0, 0xA0, f"{name} mixer heap")
    mixer = struct.pack("<16Q", *trace[0][1]) + frame + mixer_heap
    cpim = (root / "cap/cpim.bin").read_bytes()
    if len(mixer) != MIXER_STATE_LEN or len(cpim) != 276:
        raise ValueError(f"{name}: wrong mixer/CPIM dimensions")
    return dict(name=name, root=root, trace=trace, initial=initial,
                expected=expected, mixer=mixer, cpim=cpim)


def decode(insns, index, case, image, md, cache):
    ip, registers = case["trace"][index]
    if registers[6] != case["trace"][INITIAL_RECORD][1][6]:
        raise ValueError(f"{case['name']}: RBP changes at {index}")
    rva = ip - LIB_BASE
    if rva not in cache:
        cache[rva] = next(md.disasm(image[rva:rva + 15], ip, count=1), None)
    ins = cache[rva]
    if ins is None:
        raise ValueError(f"cannot decode {rva:#x}")
    if ins.mnemonic in ("call", "ret") or (ins.mnemonic.startswith("j") and ins.mnemonic != "jmp"):
        raise ValueError(f"unsupported digest control flow at {rva:#x}")
    return ins, registers


def census(case, image, md, cache):
    static = set()
    digest_writes = set()
    for index in range(INITIAL_RECORD, FINAL_RECORD):
        ins, registers = decode(None, index, case, image, md, cache)
        if ins.mnemonic == "lea":
            continue
        for op_index, op in enumerate(ins.operands):
            if op.type != X86_OP_MEM:
                continue
            address = effective_address(ins, registers, op)
            if op.access & 1 and not is_write_only_destination(ins, op_index, op):
                for byte_index in range(op.size):
                    current = (address + byte_index) & 0xFFFFFFFFFFFFFFFF
                    rbp = registers[6]
                    if rbp - 0x5000 <= current < rbp + 0x1000:
                        continue
                    if DEPOT_ADDRESS <= current < DEPOT_ADDRESS + DEPOT_LEN:
                        continue
                    rva_read = current - LIB_BASE
                    if RODATA_START <= rva_read < RODATA_END:
                        static.add(rva_read)
                        continue
                    raise ValueError(f"{case['name']}: unclassified read {current:#x} at {ins.address - LIB_BASE:#x}")
            if op.access & 2:
                for byte_index in range(op.size):
                    current = (address + byte_index) & 0xFFFFFFFFFFFFFFFF
                    if DEPOT_ADDRESS + 0xA0 <= current < DEPOT_ADDRESS + 0xC0:
                        digest_writes.add(current - DEPOT_ADDRESS)
                        continue
                    rbp = registers[6]
                    if rbp - 0x5000 <= current < rbp + 0x1000:
                        continue
                    raise ValueError(f"{case['name']}: unclassified write {current:#x} at {ins.address - LIB_BASE:#x}")
    if digest_writes != set(range(0xA0, 0xC0)):
        raise ValueError(f"{case['name']}: incomplete 32-byte digest write set")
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
// GENERATED by tools/transpile_digest_stage.py. Regenerate; do not hand-edit.

//! Complete 149-instruction digest-zone stage. No capture or native process.

use crate::digest_stage::{DigestStageState, DEPOT_ADDRESS, DEPOT_LEN, FRAME_LEN};
use crate::digest_stage_tables;

pub(crate) const LIB_BASE: u64 = 0x7ffff7679000;

#[derive(Clone, Default)]
struct Registers {
    rax: u64, rbx: u64, rcx: u64, rdx: u64,
    rsi: u64, rdi: u64, rbp: u64, rsp: u64,
    r8: u64, r9: u64, r10: u64, r11: u64,
    r12: u64, r13: u64, r14: u64, r15: u64,
}

struct DigestStageCore {
    regs: Registers,
    site: u64,
    frame: Vec<u8>,
    depot: [u8; DEPOT_LEN],
}

impl DigestStageCore {
    fn new(state: &DigestStageState) -> Self {
        let r = &state.registers;
        Self {
            regs: Registers {
                rax: r[0], rbx: r[1], rcx: r[2], rdx: r[3],
                rsi: r[4], rdi: r[5], rbp: r[6], rsp: r[7],
                r8: r[8], r9: r[9], r10: r[10], r11: r[11],
                r12: r[12], r13: r[13], r14: r[14], r15: r[15],
            },
            site: 0,
            frame: state.frame.clone(),
            depot: state.depot,
        }
    }

    fn finish(self, state: &mut DigestStageState) {
        let r = self.regs;
        state.registers = [
            r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp,
            r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15,
        ];
        state.frame = self.frame;
        state.depot = self.depot;
    }

    fn read8(&self, address: u64) -> u8 {
        let bottom = self.regs.rbp.wrapping_sub(0x5000);
        if address >= bottom && address < bottom + FRAME_LEN as u64 {
            return self.frame[(address - bottom) as usize];
        }
        if (DEPOT_ADDRESS..DEPOT_ADDRESS + DEPOT_LEN as u64).contains(&address) {
            return self.depot[(address - DEPOT_ADDRESS) as usize];
        }
        if let Some(byte) = digest_stage_tables::read8(address) {
            return byte;
        }
        panic!("unclassified digest read at {address:#x}, site {:#x}", self.site);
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
        let bottom = self.regs.rbp.wrapping_sub(0x5000);
        if address >= bottom && address + size as u64 <= bottom + FRAME_LEN as u64 {
            let offset = (address - bottom) as usize;
            self.frame[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        if address >= DEPOT_ADDRESS && address + size as u64 <= DEPOT_ADDRESS + DEPOT_LEN as u64 {
            let offset = (address - DEPOT_ADDRESS) as usize;
            self.depot[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        panic!("unclassified digest write at {address:#x}, site {:#x}", self.site);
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

/// Execute through the final BE store and return all 32 digest bytes.
pub fn transform_digest_stage(state: &mut DigestStageState) -> [u8; 32] {
    let mut core = DigestStageCore::new(state);
    stage_core(&mut core);
    core.finish(state);
    state.depot[0xa0..0xc0].try_into().expect("32-byte digest zone")
}

#[allow(clippy::all, unused_parens)]
fn stage_core(s: &mut DigestStageCore) {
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
    if [ip for ip, _ in cases[0]["trace"]] != [ip for ip, _ in cases[1]["trace"]]:
        raise ValueError("independent inputs execute different digest-stage PCs")
    image = Path(args.image).read_bytes()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    cache = {}
    static = census(cases[0], image, md, cache) | census(cases[1], image, md, cache)
    insns = [cache[ip - LIB_BASE] for ip, _ in cases[0]["trace"][INITIAL_RECORD:FINAL_RECORD]]
    audit_flags(insns)
    for ins in insns:
        if ins.mnemonic != "jmp":
            emit(ins)
    tables, zero_ranges, pages = tables_rust(image, static)
    tables = tables.replace("super::end_tag_round_core::LIB_BASE", "super::digest_stage_core::LIB_BASE")
    tables = tables.replace("GENERATED by tools/transpile_end_tag.py", "GENERATED by tools/transpile_digest_stage.py")
    tables = tables.replace("End tag-round arithmetic core", "digest-stage arithmetic core")
    out_dir = Path(args.out_dir)
    (out_dir / "digest_stage_tables.rs").write_text(tables)
    (out_dir / "digest_stage_core.rs").write_text(TEMPLATE.replace("{{BODY}}", render_body(insns)))
    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    for case in cases:
        for suffix, blob in (("", case["initial"] + case["expected"]),
                             (".mixer", case["mixer"]), (".cpim", case["cpim"])):
            path = state_dir / f"{case['name']}{suffix}.bin"
            path.write_bytes(blob)
            os.chmod(path, 0o600)
    print(f"digest: 149 instructions, 32 stores; {zero_ranges} page-zero ranges and {pages} data pages")


if __name__ == "__main__":
    main()

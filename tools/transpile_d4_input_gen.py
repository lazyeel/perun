#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Transpile the D4 31-byte input generator segment to pure Rust.

Segment (per unified cold trace): the second generator session in
tb-cold-unified-v3 traces — eight identical 27,805-record periods
(27,666-instruction generation segment + 139-instruction per-byte
writer block at RVA 0xa5cf6), then the copy setup + copy loop into the
allocator input buffer (records ..957354 in case1).

No checkpoint dump exists at the segment entry (first dump is the
source32a checkpoint, later in the flow), so entry memory is recovered
from the trace itself: every read-before-write byte of the segment is
first read by a plain load (or an `add reg,[mem]`), whose destination
register value at the next record gives the initial byte. The
transpiler asserts exact recovery of the whole RBW set. Development
oracle only; private bundles are written 0600 below a 0700 directory.
"""

import argparse
import os
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_MEM, X86_OP_REG

from transpile_end_tag import (
    RODATA_START, RODATA_END, effective_address, is_write_only_destination,
    tables_rust,
)
from transpile_end_tail import LIB_BASE
from transpile_planter import emit, write_op, bits, read_op, REG_ALIASES

REC = 152
WRITER_PC = 0xA5CF6
COPY_PCS = {0xA7A3E, 0xA7A4D, 0xA7A5C, 0xA7A6B}
GEN_LEN = 27666
PERIOD_LEN = 27805
FRAME_BELOW = 0x44B0 + 0x800  # main frame depth plus callee stack slack
FRAME_ABOVE = 0x50
FRAME_LEN = FRAME_BELOW + FRAME_ABOVE
HEAP_ADDRESS = 0x7FFFF77FC000
HEAP_LEN = 0x2000
INPUT_ADDRESS = 0x7FFFF7877D78  # 4 pre-bytes + 31-byte D4 input
INPUT_LEN = 36  # 4 pre-bytes + 32 copied bytes (31 used + 1 scratch)
REGN = ['rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp',
        'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']


def parent(name):
    return REG_ALIASES.get(name, name)


def read_trace(path):
    data = path.read_bytes()
    n = len(data) // REC
    assert len(data) == n * REC, f"{path}: size {len(data)} not multiple of {REC}"
    return [(struct.unpack_from("<Q", data, i * REC)[0],
             struct.unpack_from("<16Q", data, i * REC + 8)) for i in range(n)]


def locate_segment(trace):
    """Return (start, end) records: gen session start .. copy end."""
    pcs = [ip - LIB_BASE for ip, _ in trace]
    copy_hits = [i for i, pc in enumerate(pcs) if pc in COPY_PCS]
    if not copy_hits:
        raise ValueError("no copy loop found")
    copy_start, copy_end = copy_hits[0], copy_hits[-1] + 1
    writer_hits = [i for i in range(copy_start - PERIOD_LEN * 8 - GEN_LEN - PERIOD_LEN, copy_start)
                   if pcs[i] == WRITER_PC]
    if len(writer_hits) != 32:
        raise ValueError(f"expected 32 writer hits in D4 session, got {len(writer_hits)}")
    # group spacing: 46 within group, PERIOD_LEN between group starts
    starts = [writer_hits[i] for i in range(0, 32, 4)]
    for a, b in zip(starts, starts[1:]):
        if b - a != PERIOD_LEN:
            raise ValueError(f"writer group spacing {b - a} != {PERIOD_LEN}")
    for g in range(8):
        grp = writer_hits[g * 4:(g + 1) * 4]
        if [grp[i + 1] - grp[i] for i in range(3)] != [46, 46, 46]:
            raise ValueError(f"writer group {g} spacing irregular: {grp}")
    start = starts[0] - GEN_LEN
    return start, copy_end


class Decoder:
    def __init__(self, image):
        self.image = image
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True
        self.cache = {}

    def dis(self, rva):
        if rva not in self.cache:
            ins = next(self.md.disasm(self.image[rva:rva + 15], LIB_BASE + rva, count=1), None)
            self.cache[rva] = ins
        return self.cache[rva]


def classify(address, stack_lo, stack_hi):
    if stack_lo <= address < stack_hi:
        return ("frame", address - stack_lo)
    if HEAP_ADDRESS <= address < HEAP_ADDRESS + HEAP_LEN:
        return ("heap", address - HEAP_ADDRESS)
    if INPUT_ADDRESS <= address < INPUT_ADDRESS + INPUT_LEN:
        return ("input", address - INPUT_ADDRESS)
    return None


def census_and_entry(case, decoder):
    """Classify all accesses in [start,end); recover entry bytes for the
    read-before-write set from first-load destination registers."""
    trace = case["trace"]
    start, end = case["start"], case["end"]
    entry_regs = trace[start][1]
    rbp = entry_regs[6]
    stack_lo = rbp - FRAME_BELOW
    stack_hi = rbp + FRAME_ABOVE
    static = set()
    written = {"frame": set(), "heap": set(), "input": set()}
    recovered = {"frame": {}, "heap": {}, "input": {}}
    for index in range(start, end):
        ip, registers = trace[index]
        rva = ip - LIB_BASE
        ins = decoder.dis(rva)
        if ins is None:
            raise ValueError(f"{case['name']}: undecodable pc {rva:#x} at {index}")
        if ins.mnemonic in ("call", "ret") or (ins.mnemonic.startswith("j") and ins.mnemonic != "jmp"):
            # callees are in-image and present in the stream; the emitter
            # models call/ret as push/pop of the stack pointer effect only
            continue
        if ins.mnemonic == "push" or ins.mnemonic == "pop":
            continue
        if ins.mnemonic == "lea":
            continue
        for op_index, op in enumerate(ins.operands):
            if op.type != X86_OP_MEM:
                continue
            address = effective_address(ins, registers, op) & 0xFFFFFFFFFFFFFFFF
            is_read = (op.access & 1) and not is_write_only_destination(ins, op_index, op)
            is_write = op.access & 2
            for b in range(op.size):
                a = (address + b) & 0xFFFFFFFFFFFFFFFF
                c = classify(a, stack_lo, stack_hi)
                if c is None:
                    if is_read:
                        rva_read = a - LIB_BASE
                        if RODATA_START <= rva_read < RODATA_END:
                            static.add(rva_read)
                            continue
                    raise ValueError(
                        f"{case['name']}: unclassified {'read' if is_read else 'write'} "
                        f"{a:#x} at {rva:#x} record {index}")
                cls, off = c
                if is_read and off not in written[cls] and off not in recovered[cls]:
                    # recover initial byte from this first load
                    if op_index != 1 or ins.operands[0].type != X86_OP_REG:
                        raise ValueError(f"{case['name']}: RBW read form not recoverable at {index}: "
                                         f"{ins.mnemonic} {ins.op_str}")
                    dest_name = parent(ins.reg_name(ins.operands[0].reg))
                    if dest_name not in REGN:
                        raise ValueError(f"{case['name']}: bad dest reg {dest_name}")
                    dest_idx = REGN.index(dest_name)
                    next_regs = trace[index + 1][1]
                    if ins.mnemonic in ("mov", "movzx", "movsxd"):
                        value = next_regs[dest_idx]
                    elif ins.mnemonic == "add":
                        value = (next_regs[dest_idx] - registers[dest_idx]) & 0xFFFFFFFFFFFFFFFF
                    else:
                        raise ValueError(f"{case['name']}: RBW read mnemonic {ins.mnemonic} at {index}")
                    recovered[cls][off] = (value >> (8 * b)) & 0xFF
                if is_write:
                    written[cls].add(off)
    # every RBW byte must be recovered: frame/heap/input bytes read before
    # written are exactly the recovered keys by construction; assert no
    # read-before-write remains (all reads above either recovered or after write)
    return dict(static=static, rbp=rbp, stack_lo=stack_lo, recovered=recovered,
                entry_regs=entry_regs)


def load_case(spec):
    name, root = spec.split("=", 1)
    root = Path(root)
    trace = read_trace(root / "unified.trace.bin")
    start, end = locate_segment(trace)
    print(f"{name}: segment records {start}..{end} ({end - start} instructions)")
    return dict(name=name, root=root, trace=trace, start=start, end=end)


FLAG_NEUTRAL = {
    "mov", "movabs", "movzx", "movsxd", "lea", "cdqe", "not",
    "sete", "setne", "seta", "setb", "setbe", "setae", "setg", "setl",
    "cmove", "cmovne", "cmova", "cmovae", "cmovb", "jmp", "push", "pop", "call", "ret",
}
FLAG_CONSUMERS = {
    "sete", "setne", "seta", "setb", "setbe", "setae", "setg", "setl",
    "cmove", "cmovne", "cmova", "cmovae", "cmovb", "adc",
}


def audit_flags(insns):
    source = None
    for ins in insns:
        mn = ins.mnemonic
        if mn in FLAG_CONSUMERS:
            if source not in ("cmp", "test", "and", "or", "xor", "neg", "add", "sub"):
                raise ValueError("unproven flag source at %#x: %s" % (ins.address, ins.op_str))
            if mn == "adc":
                source = None
        elif mn in ("cmp", "test", "and", "or", "xor", "neg", "add", "sub"):
            source = mn
        elif mn not in FLAG_NEUTRAL:
            source = None


def emit_gen(ins):
    mn = ins.mnemonic
    if mn == "jmp":
        return ["// measured CFF dispatch; structured Rust supplies the successor"]
    if mn == "call":
        retaddr = ins.address + ins.size
        return [
            "s.regs.rsp = s.regs.rsp.wrapping_sub(8);",
            "s.store(s.regs.rsp, 8, %#x);" % retaddr,
        ]
    if mn == "ret":
        return ["s.regs.rsp = s.regs.rsp.wrapping_add(8);"]
    if mn == "push" and len(ins.operands) == 1:
        return [
            "s.regs.rsp = s.regs.rsp.wrapping_sub(8);",
            "s.store(s.regs.rsp, 8, (%s) & mask(64));" % read_op(ins, 0),
        ]
    if mn == "pop" and len(ins.operands) == 1:
        return [
            "let _v = s.load(s.regs.rsp, 8);",
            "s.regs.rsp = s.regs.rsp.wrapping_add(8);",
        ] + write_op(ins, 0)
    if mn == "cmp" and len(ins.operands) == 2:
        width = bits(ins)
        lines = emit(ins)
        lines.append("s.sf = ((alu_sub(%d, _a, _b) >> %d) & 1) != 0;" % (width, width - 1))
        lines.append("s.of = (((_a >> %d) & 1) != ((_b >> %d) & 1)) && (s.sf != (((_a >> %d) & 1) != 0));" % (width - 1, width - 1, width - 1))
        return lines
    if mn in ("add", "sub") and len(ins.operands) == 2:
        width = bits(ins)
        lines = emit(ins)
        lines.append("s.zf = _v == 0;")
        lines.append("s.sf = ((_v >> %d) & 1) != 0;" % (width - 1))
        if mn == "add":
            lines.append("s.cf = _v < ((_a & mask(%d)));" % width)
            lines.append("s.of = (((_a >> %d) & 1) == ((_b >> %d) & 1)) && (s.sf != (((_a >> %d) & 1) != 0));" % (width - 1, width - 1, width - 1))
        else:
            lines.append("s.cf = (_a & mask(%d)) < (_b & mask(%d));" % (width, width))
            lines.append("s.of = (((_a >> %d) & 1) != ((_b >> %d) & 1)) && (s.sf != (((_a >> %d) & 1) != 0));" % (width - 1, width - 1, width - 1))
        return lines
    if mn in ("sete", "setne", "seta", "setb", "setbe", "setae", "setg", "setl") and len(ins.operands) == 1 and bits(ins) == 8:
        predicate = {
            "sete": "s.zf", "setne": "!s.zf", "seta": "!s.cf && !s.zf",
            "setb": "s.cf", "setbe": "s.cf || s.zf", "setae": "!s.cf",
            "setg": "!s.zf && (s.sf == s.of)", "setl": "s.sf != s.of",
        }[mn]
        return ["let _v = if %s { 1 } else { 0 };" % predicate] + write_op(ins, 0)
    return emit(ins)


def find_loop(pcs, pos):
    first = pcs[pos]
    limit = min(len(pcs), pos + 40000)
    hits = 0
    for j in range(pos + 1, limit):
        if pcs[j] != first:
            continue
        hits += 1
        if hits > 120:
            break
        period = j - pos
        if period == 0 or pos + 2 * period > len(pcs):
            continue
        block = pcs[pos:pos + period]
        repeats = 1
        while (pos + (repeats + 1) * period <= len(pcs)
               and pcs[pos + repeats * period:pos + (repeats + 1) * period] == block):
            repeats += 1
        if repeats >= 2:
            return period, repeats
    return None


def decompose(pcs):
    nodes = []
    pos = 0
    block = []
    while pos < len(pcs):
        found = find_loop(pcs, pos)
        if found is not None:
            if block:
                nodes.append(("block", block))
                block = []
            period, repeats = found
            sub = decompose(pcs[pos:pos + period])
            nodes.append(("loop", repeats, sub))
            pos += period * repeats
        else:
            block.append(pcs[pos])
            pos += 1
    if block:
        nodes.append(("block", block))
    return nodes


def reconstruct(nodes, out):
    for node in nodes:
        if node[0] == "block":
            out.extend(node[1])
        else:
            for _ in range(node[1]):
                reconstruct(node[2], out)
    return out


class Emitter:
    def __init__(self, decoder):
        self.decoder = decoder
        self.functions = []
        self.counter = 0

    def fresh(self, prefix):
        self.counter += 1
        return f"{prefix}{self.counter}"

    def render_block(self, rvas, indent, out):
        for start in range(0, len(rvas), 512):
            chunk = rvas[start:start + 512]
            if len(rvas) > 512:
                name = self.fresh("blk")
                lines = []
                self.render_insns(chunk, 8, lines)
                self.functions.append((name, lines))
                out.append(" " * indent + f"{name}(s);")
            else:
                self.render_insns(chunk, indent, out)

    def render_insns(self, rvas, indent, out):
        pad = " " * indent
        for rva in rvas:
            ins = self.decoder.dis(rva)
            out.append(pad + "// %#x: %s %s" % (rva, ins.mnemonic, ins.op_str))
            out.append(pad + "s.site = 0x%x;" % rva)
            out.append(pad + "{")
            for line in emit_gen(ins):
                out.append(pad + "    " + line)
            out.append(pad + "}")

    def render_nodes(self, nodes, indent, out):
        pad = " " * indent
        for node in nodes:
            if node[0] == "block":
                self.render_block(node[1], indent, out)
            else:
                _, repeats, sub = node
                name = self.fresh("loop")
                body = []
                self.render_nodes(sub, 8, body)
                self.functions.append((name, body))
                out.append(pad + f"for _ in 0..{repeats} {{")
                out.append(pad + f"    {name}(s);")
                out.append(pad + "}")


TEMPLATE = r'''// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0
//
// GENERATED by tools/transpile_d4_input_gen.py. Regenerate; do not hand-edit.

//! D4 31-byte input generator: eight r14 word generations, per-byte
//! stack-buffer writes, and the copy into the allocator input buffer.
//!
//! Executes the measured segment from the second generator session entry
//! to the copy-loop end, decomposed into exact periodic loops. Calls are
//! in-image (callee bodies are part of the measured stream) and are
//! modeled as push/pop of the stack pointer with callees executed inline;
//! the return-address slot is never read in this segment. Entry memory
//! genesis (the registers/frame/heap state at session entry, produced
//! by earlier cold stages) remains an explicit boundary. No Apple image,
//! capture read or native subprocess is used.

use crate::d4_input_gen_tables;

pub(crate) const LIB_BASE: u64 = 0x7ffff7679000;
const FRAME_BELOW: u64 = 0x44b0 + 0x800;
const FRAME_LEN: usize = 0x44b0 + 0x800 + 0x50;
const HEAP_ADDRESS: u64 = 0x7ffff77fc000;
const HEAP_LEN: usize = 0x2000;
const INPUT_ADDRESS: u64 = 0x7ffff7877d78;
const INPUT_LEN: usize = 36;

/// Explicit semantic state at generator-session entry.
#[derive(Clone)]
pub struct D4InputGenState {
    pub registers: [u64; 16],
    pub frame: Vec<u8>,
    pub heap: [u8; HEAP_LEN],
    pub input: [u8; INPUT_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidD4InputGenFrame;

impl core::fmt::Display for InvalidD4InputGenFrame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "d4-input-generator frame must be exactly {FRAME_LEN} bytes")
    }
}

impl std::error::Error for InvalidD4InputGenFrame {}

impl D4InputGenState {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        heap: [u8; HEAP_LEN],
        input: [u8; INPUT_LEN],
    ) -> Result<Self, InvalidD4InputGenFrame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidD4InputGenFrame);
        }
        Ok(Self { registers, frame, heap, input })
    }
}

#[derive(Clone, Default)]
struct Registers {
    rax: u64, rbx: u64, rcx: u64, rdx: u64,
    rsi: u64, rdi: u64, rbp: u64, rsp: u64,
    r8: u64, r9: u64, r10: u64, r11: u64,
    r12: u64, r13: u64, r14: u64, r15: u64,
}

struct D4InputGenCore {
    regs: Registers,
    site: u64,
    zf: bool,
    cf: bool,
    sf: bool,
    of: bool,
    stack_bottom: u64,
    frame: Vec<u8>,
    heap: [u8; HEAP_LEN],
    input: [u8; INPUT_LEN],
}

impl D4InputGenCore {
    fn new(state: &D4InputGenState) -> Self {
        let r = &state.registers;
        Self {
            regs: Registers {
                rax: r[0], rbx: r[1], rcx: r[2], rdx: r[3],
                rsi: r[4], rdi: r[5], rbp: r[6], rsp: r[7],
                r8: r[8], r9: r[9], r10: r[10], r11: r[11],
                r12: r[12], r13: r[13], r14: r[14], r15: r[15],
            },
            site: 0,
            zf: false, cf: false, sf: false, of: false,
            stack_bottom: r[6].wrapping_sub(FRAME_BELOW),
            frame: state.frame.clone(),
            heap: state.heap,
            input: state.input,
        }
    }

    fn finish(self, state: &mut D4InputGenState) {
        let r = self.regs;
        state.registers = [
            r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp,
            r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15,
        ];
        state.frame = self.frame;
        state.heap = self.heap;
        state.input = self.input;
    }

    fn read8(&self, address: u64) -> u8 {
        if address >= self.stack_bottom && address < self.stack_bottom + FRAME_LEN as u64 {
            return self.frame[(address - self.stack_bottom) as usize];
        }
        if (HEAP_ADDRESS..HEAP_ADDRESS + HEAP_LEN as u64).contains(&address) {
            return self.heap[(address - HEAP_ADDRESS) as usize];
        }
        if (INPUT_ADDRESS..INPUT_ADDRESS + INPUT_LEN as u64).contains(&address) {
            return self.input[(address - INPUT_ADDRESS) as usize];
        }
        if let Some(byte) = d4_input_gen_tables::read8(address) {
            return byte;
        }
        panic!("unclassified d4-input-generator read at {address:#x}, site {:#x}", self.site);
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
        if address >= self.stack_bottom && address + size as u64 <= self.stack_bottom + FRAME_LEN as u64 {
            let offset = (address - self.stack_bottom) as usize;
            self.frame[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        if (HEAP_ADDRESS..HEAP_ADDRESS + HEAP_LEN as u64).contains(&address) {
            let offset = (address - HEAP_ADDRESS) as usize;
            self.heap[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        if (INPUT_ADDRESS..INPUT_ADDRESS + INPUT_LEN as u64).contains(&address) {
            let offset = (address - INPUT_ADDRESS) as usize;
            self.input[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        panic!("unclassified d4-input-generator write at {address:#x}, site {:#x}", self.site);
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

/// Execute the generator segment and return the 31-byte D4 input.
pub fn transform_d4_input_gen(state: &mut D4InputGenState) -> [u8; 31] {
    let mut core = D4InputGenCore::new(state);
    gen_core(&mut core);
    core.finish(state);
    state.input[4..35].try_into().expect("31-byte D4 input")
}

#[allow(clippy::all, unused_parens)]
fn gen_core(s: &mut D4InputGenCore) {
{{BODY}}
}

{{FUNCS}}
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
    image = Path(args.image).read_bytes()
    decoder = Decoder(image)

    streams = []
    for case in cases:
        pcs = [case["trace"][i][0] - LIB_BASE for i in range(case["start"], case["end"])]
        streams.append(pcs)
        case["pcs"] = pcs
    if streams[0] != streams[1]:
        raise ValueError("independent inputs execute different generator PCs")
    pcs = streams[0]
    print(f"segment: {len(pcs)} records, {len(set(pcs))} unique PCs")

    for rva in set(pcs):
        ins = decoder.dis(rva)
        if ins is None:
            raise ValueError(f"undecodable pc {rva:#x}")
        if ins.mnemonic.startswith("j") and ins.mnemonic != "jmp":
            raise ValueError(f"unsupported conditional jump at {rva:#x}")
    audit_flags([decoder.dis(r) for r in pcs])
    for rva in set(pcs):
        emit_gen(decoder.dis(rva))

    static = set()
    for case in cases:
        info = census_and_entry(case, decoder)
        case["info"] = info
        static |= info["static"]
        rec = info["recovered"]
        print(f"{case['name']}: recovered RBW bytes frame={len(rec['frame'])} "
              f"heap={len(rec['heap'])} input={len(rec['input'])}")

    nodes = decompose(pcs)
    rebuilt = reconstruct(nodes, [])
    if rebuilt != pcs:
        raise ValueError("loop decomposition does not reconstruct the PC stream")

    emitter = Emitter(decoder)
    body = []
    emitter.render_nodes(nodes, 4, body)
    funcs = []
    for name, lines in emitter.functions:
        funcs.append("#[allow(clippy::all, unused_parens)]")
        funcs.append(f"fn {name}(s: &mut D4InputGenCore) {{")
        funcs.extend(lines)
        funcs.append("}")
        funcs.append("")
    core_rust = TEMPLATE.replace("{{BODY}}", "\n".join(body)).replace("{{FUNCS}}", "\n".join(funcs))

    tables, zero_ranges, pages = tables_rust(image, static)
    tables = tables.replace("super::end_tag_round_core::LIB_BASE", "super::d4_input_gen_core::LIB_BASE")
    tables = tables.replace("GENERATED by tools/transpile_end_tag.py", "GENERATED by tools/transpile_d4_input_gen.py")
    tables = tables.replace("End tag-round arithmetic core", "d4-input-generator arithmetic core")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "d4_input_gen_tables.rs").write_text(tables)
    (out_dir / "d4_input_gen_core.rs").write_text(core_rust)

    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    for case in cases:
        info = case["info"]
        frame = bytearray(FRAME_LEN)
        for off, byte in info["recovered"]["frame"].items():
            frame[off] = byte
        heap = bytearray(HEAP_LEN)
        for off, byte in info["recovered"]["heap"].items():
            heap[off] = byte
        inp = bytearray(INPUT_LEN)
        for off, byte in info["recovered"]["input"].items():
            inp[off] = byte
        final_regs = case["trace"][case["end"]][1]
        bundle = (struct.pack("<16Q", *info["entry_regs"]) + bytes(frame) + bytes(heap)
                  + bytes(inp) + struct.pack("<16Q", *final_regs))
        path = state_dir / f"{case['name']}.bin"
        path.write_bytes(bundle)
        os.chmod(path, 0o600)
    print(f"d4-input-gen: {len(pcs)} instructions; {zero_ranges} page-zero ranges and {pages} data pages; {len(emitter.functions)} helper functions")


if __name__ == "__main__":
    main()

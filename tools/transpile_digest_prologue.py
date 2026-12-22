#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Transpile the digest prologue (mixer exit -> digest-stage entry) to pure Rust.

The measured segment is records 22914..75228 of tb-digest-unified-v4 traces:
the tenth mixer round diverges from the round pattern at record 23220 and
exits to the prologue at record 23235, so the segment starts at the round-10
entry (after nine complete rounds) and ends at the digest-stage entry. It is decomposed into exact periodic loops extracted from the trace
PC sequence; reconstruction of the full PC stream from the extracted loops is
asserted before emission. Development oracle only: private bundles (the
200-byte aux buffer initial state and native final states) are written to a
caller-selected private directory and never embedded in production.
"""

import argparse
import os
import re
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_MEM

from transpile_end_tag import (
    RODATA_START, RODATA_END, effective_address, is_write_only_destination,
    tables_rust,
)
from transpile_end_tail import LIB_BASE
from transpile_planter import audit_flags, emit, write_op, bits

REC = 152
START_RECORD = 22914  # tenth mixer-round entry (nine rounds complete)
ENTRY_RECORD = 75229  # first digest-stage instruction (0xFBDDE)
SEGMENT_END = ENTRY_RECORD  # exclusive
FRAME_LEN = 0x6000
DEPOT_LEN = 192
DEPOT_ADDRESS = 0x7FFFF780F300
AUX_ADDRESS = 0x7FFFF78C2100
AUX_LEN = 200
HEAP_DUMP_BASE = 0x7FFFF77FF000
STACK_DUMP_BASE = 0x7FFFFFFEF000


def read_trace(path):
    data = path.read_bytes()
    n = len(data) // REC
    assert len(data) == n * REC
    out = []
    for i in range(n):
        ip, = struct.unpack_from("<Q", data, i * REC)
        regs = struct.unpack_from("<16Q", data, i * REC + 8)
        out.append((ip, regs))
    return out


def window(data, base, address, length, label):
    offset = address - base
    if offset < 0 or offset + length > len(data):
        raise ValueError(f"truncated {label} at {address:#x}+{length}")
    return data[offset:offset + length]


def load_case(spec):
    name, root = spec.split("=", 1)
    root = Path(root)
    trace = read_trace(root / "digest.trace.bin")
    if trace[0][0] != LIB_BASE + 0xE6B54:
        raise ValueError(f"{name}: wrong mixer entry")
    if trace[ENTRY_RECORD][0] != LIB_BASE + 0xFBDDE:
        raise ValueError(f"{name}: wrong digest entry record")
    rbp = trace[START_RECORD][1][6]
    if rbp != trace[0][1][6] or rbp != trace[ENTRY_RECORD][1][6]:
        raise ValueError(f"{name}: RBP changes across segment")
    # aux buffer at mixer entry (mixer rounds never touch it; verified by the
    # lifted mixer core memory model, which classifies every round access)
    initial_heap = (root / "initial_heap.bin").read_bytes()
    aux_initial = window(initial_heap, HEAP_DUMP_BASE, AUX_ADDRESS, AUX_LEN, f"{name} aux")
    # native final state at digest entry
    final_stack = (root / "store0x7ffff7774dde_stack.bin").read_bytes()
    final_heap = (root / "store0x7ffff7774dde_heap.bin").read_bytes()
    frame_final = window(final_stack, STACK_DUMP_BASE, rbp - 0x5000, FRAME_LEN, f"{name} final frame")
    depot_final = window(final_heap, HEAP_DUMP_BASE, DEPOT_ADDRESS, DEPOT_LEN, f"{name} final depot")
    aux_final = window(final_heap, HEAP_DUMP_BASE, AUX_ADDRESS, AUX_LEN, f"{name} final aux")
    final_state = struct.pack("<16Q", *trace[ENTRY_RECORD][1]) + frame_final + depot_final + aux_final
    cpim = (root / "cap/cpim.bin").read_bytes()
    return dict(name=name, root=root, trace=trace, rbp=rbp,
                aux_initial=aux_initial, final_state=final_state, cpim=cpim)


class Decoder:
    def __init__(self, image):
        self.image = image
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True
        self.cache = {}

    def dis(self, rva):
        if rva not in self.cache:
            ins = next(self.md.disasm(self.image[rva:rva + 15], LIB_BASE + rva, count=1), None)
            if ins is None:
                raise ValueError(f"cannot decode {rva:#x}")
            self.cache[rva] = ins
        return self.cache[rva]


FLAG_NEUTRAL_PRO = {
    "mov", "movabs", "movzx", "movsxd", "lea", "cdqe", "not",
    "sete", "setne", "seta", "setb", "setg", "setl",
    "cmove", "cmovne", "cmova", "cmovae", "cmovb", "jmp",
}
FLAG_CONSUMERS_PRO = {
    "sete", "setne", "seta", "setb", "setg", "setl",
    "cmove", "cmovne", "cmova", "cmovae", "cmovb", "adc",
}


def audit_flags_pro(insns):
    # Same discipline as transpile_planter.audit_flags, extended with the
    # signed setcc forms this segment uses (they read flags, never write).
    source = None
    for ins in insns:
        mn = ins.mnemonic
        if mn in FLAG_CONSUMERS_PRO:
            if source not in ("cmp", "test", "and", "or", "xor", "neg", "add", "sub"):
                raise ValueError("unproven flag source at %#x: %s" % (ins.address, ins.op_str))
            if mn == "adc":
                source = None
        elif mn in ("cmp", "test", "and", "or", "xor", "neg", "add", "sub"):
            source = mn
        elif mn not in FLAG_NEUTRAL_PRO:
            source = None


MIXER_STATIC_PAGES = {
    0x05000, 0x0C000, 0x16000, 0x1B000, 0x1D000,
    0x24000, 0x31000, 0x36000, 0x38000, 0x184000,
}


def census(case, decoder):
    """Classify every access; also prove the aux buffer is fully written
    before any read (so its initial content is not an input)."""
    static = set()
    trace = case["trace"]
    rbp = case["rbp"]
    frame_lo = rbp - 0x5000
    aux_written = set()
    for index in range(START_RECORD, SEGMENT_END):
        ip, registers = trace[index]
        rva = ip - LIB_BASE
        ins = decoder.dis(rva)
        if ins.mnemonic == "lea":
            continue
        for op_index, op in enumerate(ins.operands):
            if op.type != X86_OP_MEM:
                continue
            address = effective_address(ins, registers, op) & 0xFFFFFFFFFFFFFFFF
            if op.access & 1 and not is_write_only_destination(ins, op_index, op):
                for b in range(op.size):
                    a = (address + b) & 0xFFFFFFFFFFFFFFFF
                    if frame_lo <= a < frame_lo + FRAME_LEN:
                        continue
                    if DEPOT_ADDRESS <= a < DEPOT_ADDRESS + DEPOT_LEN:
                        continue
                    if AUX_ADDRESS <= a < AUX_ADDRESS + AUX_LEN:
                        if (a - AUX_ADDRESS) not in aux_written:
                            raise ValueError(
                                f"{case['name']}: aux read-before-write at {a - AUX_ADDRESS:#x} record {index}")
                        continue
                    rva_read = a - LIB_BASE
                    if RODATA_START <= rva_read < RODATA_END or (rva_read & ~0xFFF) in MIXER_STATIC_PAGES:
                        static.add(rva_read)
                        continue
                    raise ValueError(f"{case['name']}: unclassified read {a:#x} at {rva:#x}")
            if op.access & 2:
                for b in range(op.size):
                    a = (address + b) & 0xFFFFFFFFFFFFFFFF
                    if frame_lo <= a < frame_lo + FRAME_LEN:
                        continue
                    if AUX_ADDRESS <= a < AUX_ADDRESS + AUX_LEN:
                        aux_written.add(a - AUX_ADDRESS)
                        continue
                    if DEPOT_ADDRESS <= a < DEPOT_ADDRESS + DEPOT_LEN:
                        continue
                    raise ValueError(f"{case['name']}: unclassified write {a:#x} at {rva:#x}")
    return static


def find_loop(pcs, pos):
    """Return (period, repeats) for an exact consecutive repetition at pos."""
    first = pcs[pos]
    limit = min(len(pcs), pos + 20000)
    best = None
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
    return best


def decompose(pcs):
    """Split a PC sequence into ('block', [rva...]) and ('loop', n, subnodes)."""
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


def emit_pro(ins):
    mn = ins.mnemonic
    if mn == "jmp":
        return ["// measured CFF dispatch; structured Rust supplies the successor"]
    if mn == "cmp" and len(ins.operands) == 2:
        width = bits(ins)
        lines = emit(ins)
        lines.append("s.sf = ((alu_sub(%d, _a, _b) >> %d) & 1) != 0;" % (width, width - 1))
        lines.append("s.of = (((_a >> %d) & 1) != ((_b >> %d) & 1)) && (s.sf != (((_a >> %d) & 1) != 0));" % (width - 1, width - 1, width - 1))
        return lines
    if mn in ("add", "sub") and len(ins.operands) == 2:
        # this segment reads ZF/CF/SF/OF directly after add/sub (e.g.
        # `add ecx,-2; sete dl` loop-exit), which the shared emitter does
        # not record; append the exact flag definitions from _a/_b/_v.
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
    if mn in ("setg", "setl") and len(ins.operands) == 1 and bits(ins) == 8:
        predicate = "!s.zf && (s.sf == s.of)" if mn == "setg" else "(s.sf != s.of)"
        return ["let _v = if %s { 1 } else { 0 };" % predicate] + write_op(ins, 0)
    return emit(ins)


class Emitter:
    def __init__(self, decoder):
        self.decoder = decoder
        self.functions = []  # (name, lines)
        self.counter = 0

    def fresh(self, prefix):
        self.counter += 1
        return f"{prefix}{self.counter}"

    def render_block(self, rvas, indent, out):
        # split long straight runs into <=512-instruction helper functions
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
            for line in emit_pro(ins):
                out.append(pad + "    " + line)
            out.append(pad + "}")

    def render_nodes(self, nodes, indent, out):
        pad = " " * indent
        for node in nodes:
            if node[0] == "block":
                self.render_block(node[1], indent, out)
            else:
                _, repeats, sub = node
                # loop body becomes its own function (bounded stack, mirrors
                # the per-stage block_core pattern of the other cores)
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
// GENERATED by tools/transpile_digest_prologue.py. Regenerate; do not hand-edit.

//! Digest prologue: mixer-exit state -> digest-stage entry inputs.
//!
//! Executes the measured segment from the tenth mixer-round entry (nine
//! complete rounds done; the native round diverges into this prologue
//! during its first 321 instructions) to the digest-stage entry at
//! `0xFBDDE`, decomposed into exact periodic loops extracted from the
//! trace PC stream. The output state carries the eight digest channel
//! words in RCX/RDX/R8/R14 and the frame slots consumed by
//! [`crate::digest_stage`], and its depot holds the completed body A.
//! Input state is the mixer state after nine rounds
//! (registers/frame/depot); the 200-byte aux heap buffer at
//! `0x7ffff78c2100` is segment-local scratch, fully written before any
//! read, so it starts zeroed. No Apple image, capture read or native
//! subprocess is used.

use crate::digest_prologue_tables;

pub(crate) const LIB_BASE: u64 = 0x7ffff7679000;
const DEPOT_ADDRESS: u64 = 0x7ffff780f300;
const DEPOT_LEN: usize = 192;
const FRAME_LEN: usize = 0x6000;
const AUX_ADDRESS: u64 = 0x7ffff78c2100;
const AUX_LEN: usize = 200;

/// Explicit semantic state at mixer exit / digest-stage entry.
#[derive(Clone)]
pub struct DigestPrologueState {
    pub registers: [u64; 16],
    pub frame: Vec<u8>,
    pub depot: [u8; DEPOT_LEN],
    pub aux: [u8; AUX_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidDigestPrologueFrame;

impl core::fmt::Display for InvalidDigestPrologueFrame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "digest-prologue frame must be exactly {FRAME_LEN} bytes")
    }
}

impl std::error::Error for InvalidDigestPrologueFrame {}

impl DigestPrologueState {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        depot: [u8; DEPOT_LEN],
        aux: [u8; AUX_LEN],
    ) -> Result<Self, InvalidDigestPrologueFrame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidDigestPrologueFrame);
        }
        Ok(Self { registers, frame, depot, aux })
    }
}

#[derive(Clone, Default)]
struct Registers {
    rax: u64, rbx: u64, rcx: u64, rdx: u64,
    rsi: u64, rdi: u64, rbp: u64, rsp: u64,
    r8: u64, r9: u64, r10: u64, r11: u64,
    r12: u64, r13: u64, r14: u64, r15: u64,
}

struct DigestPrologueCore {
    regs: Registers,
    site: u64,
    zf: bool,
    cf: bool,
    sf: bool,
    of: bool,
    frame: Vec<u8>,
    depot: [u8; DEPOT_LEN],
    aux: [u8; AUX_LEN],
}

impl DigestPrologueCore {
    fn new(state: &DigestPrologueState) -> Self {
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
            frame: state.frame.clone(),
            depot: state.depot,
            aux: state.aux,
        }
    }

    fn finish(self, state: &mut DigestPrologueState) {
        let r = self.regs;
        state.registers = [
            r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp,
            r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15,
        ];
        state.frame = self.frame;
        state.depot = self.depot;
        state.aux = self.aux;
    }

    fn read8(&self, address: u64) -> u8 {
        let bottom = self.regs.rbp.wrapping_sub(0x5000);
        if address >= bottom && address < bottom + FRAME_LEN as u64 {
            return self.frame[(address - bottom) as usize];
        }
        if (DEPOT_ADDRESS..DEPOT_ADDRESS + DEPOT_LEN as u64).contains(&address) {
            return self.depot[(address - DEPOT_ADDRESS) as usize];
        }
        if (AUX_ADDRESS..AUX_ADDRESS + AUX_LEN as u64).contains(&address) {
            return self.aux[(address - AUX_ADDRESS) as usize];
        }
        if let Some(byte) = digest_prologue_tables::read8(address) {
            return byte;
        }
        panic!("unclassified digest-prologue read at {address:#x}, site {:#x}", self.site);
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
        if (DEPOT_ADDRESS..DEPOT_ADDRESS + DEPOT_LEN as u64).contains(&address) {
            let offset = (address - DEPOT_ADDRESS) as usize;
            self.depot[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        if (AUX_ADDRESS..AUX_ADDRESS + AUX_LEN as u64).contains(&address) {
            let offset = (address - AUX_ADDRESS) as usize;
            self.aux[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        panic!("unclassified digest-prologue write at {address:#x}, site {:#x}", self.site);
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

/// Execute the measured prologue segment through the digest-stage entry.
pub fn transform_digest_prologue(state: &mut DigestPrologueState) {
    let mut core = DigestPrologueCore::new(state);
    prologue_core(&mut core);
    core.finish(state);
}

#[allow(clippy::all, unused_parens)]
fn prologue_core(s: &mut DigestPrologueCore) {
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
    ap.add_argument("--mixer-tables", default="crates/perun-adi-core/src/mixer_tables.rs",
                    help="runtime-captured mixer tables for relocated static pages")
    args = ap.parse_args()
    cases = [load_case(spec) for spec in (args.case1, args.case2)]
    image = Path(args.image).read_bytes()
    decoder = Decoder(image)

    streams = []
    for case in cases:
        pcs = [case["trace"][i][0] - LIB_BASE for i in range(START_RECORD, SEGMENT_END)]
        streams.append(pcs)
    if streams[0] != streams[1]:
        raise ValueError("independent inputs execute different prologue PCs")
    pcs = streams[0]
    print(f"segment: {len(pcs)} records, {len(set(pcs))} unique PCs")

    for rva in set(pcs):
        ins = decoder.dis(rva)
        if ins.mnemonic in ("call", "ret") or (ins.mnemonic.startswith("j") and ins.mnemonic != "jmp"):
            raise ValueError(f"unsupported prologue control flow at {rva:#x}: {ins.mnemonic}")
    # flag audit over the full dynamic stream (native execution order)
    audit_flags_pro([decoder.dis(r) for r in pcs])
    for rva in set(pcs):
        emit_pro(decoder.dis(rva))

    static = set()
    for case in cases:
        static |= census(case, decoder)
    print(f"census ok; static bytes {len(static)}")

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
        funcs.append(f"fn {name}(s: &mut DigestPrologueCore) {{")
        funcs.extend(lines)
        funcs.append("}")
        funcs.append("")
    core_rust = TEMPLATE.replace("{{BODY}}", "\n".join(body)).replace("{{FUNCS}}", "\n".join(funcs))

    tables, zero_ranges, pages = tables_rust(image, static)
    # Pages shared with the mixer core (MIXER_STATIC_PAGES) contain
    # runtime-relocated words: their ELF image bytes differ from the
    # loaded runtime bytes (e.g. PAGE_184000 qword at +0x4c8 is zero in
    # the image but 0x800020cf7dc2 at runtime). The mixer generator
    # already captured those pages from the runtime (Unicorn lab), so
    # substitute them from mixer_tables.rs instead of the image.
    mixer_tables_path = Path(args.mixer_tables)
    mixer_src = mixer_tables_path.read_text()
    for page_rva in sorted(MIXER_STATIC_PAGES):
        name = "PAGE_%05X" % page_rva
        m = re.search(rf"{name}: \[u8; 4096\] = \[(.*?)\];", mixer_src, re.S)
        if not m:
            continue
        runtime_body = m.group(1)
        tables, nsub = re.subn(
            rf"({name}: \[u8; 4096\] = \[).*?(\n\];)",
            lambda mm: mm.group(1) + runtime_body + mm.group(2),
            tables, count=1, flags=re.S)
        if nsub:
            print(f"substituted runtime page {name} from {mixer_tables_path}")
    tables = tables.replace("super::end_tag_round_core::LIB_BASE", "super::digest_prologue_core::LIB_BASE")
    tables = tables.replace("GENERATED by tools/transpile_end_tag.py", "GENERATED by tools/transpile_digest_prologue.py")
    tables = tables.replace("End tag-round arithmetic core", "digest-prologue arithmetic core")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "digest_prologue_tables.rs").write_text(tables)
    (out_dir / "digest_prologue_core.rs").write_text(core_rust)

    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    for case in cases:
        # bundle: aux_initial (200) + native final state; gate chains Rust
        # body_a (from the mixer bundle) into the prologue with aux_initial
        # and compares against the native final state.
        path = state_dir / f"{case['name']}.bin"
        path.write_bytes(case["aux_initial"] + case["final_state"])
        os.chmod(path, 0o600)
        # also export cpim for the digest-words downstream check
        cpath = state_dir / f"{case['name']}.cpim.bin"
        cpath.write_bytes(case["cpim"])
        os.chmod(cpath, 0o600)
    print(f"prologue: {len(pcs)} instructions; {zero_ranges} page-zero ranges and {pages} data pages; {len(emitter.functions)} helper functions")


if __name__ == "__main__":
    main()

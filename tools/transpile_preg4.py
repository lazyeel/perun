#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Transpile the source60->generator4 transition (records 1953047..1954402).

Segment (per unified cold trace): from the end of the source60 circuit
to the first generator-session-4 period entry (0xa5e21). It contains an
in-image callee call at 0xa5e1c (callee body in the measured stream,
modeled as push/pop) and one Bionic `clock_gettime` call (slot
`[rbp-0xb68]`): the stub writes the explicit 8-byte `tv_sec` (freeze
epoch 1794997800; `tv_nsec` 0) into the caller's timespec buffer at
`[rdi]` and returns 0 in RAX (the only register read after the call
before being rewritten; rcx/r11 clobbers are dead). No conditional
branches execute. The frame window is anchored at entry RBP with the
above-RBP buffer (RBP-0x800, length 0x4d00). Entry memory is recovered
from first-load destination registers. Development oracle only.
"""

import argparse
import os
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_MEM, X86_OP_REG, X86_OP_IMM

from transpile_end_tag import (
    RODATA_START, RODATA_END, effective_address, is_write_only_destination,
    tables_rust,
)
from transpile_end_tail import LIB_BASE
from transpile_planter import emit, write_op, bits, read_op, REG_ALIASES, address

REC = 152
COPY_PCS = {0xA7A3E, 0xA7A4D, 0xA7A5C, 0xA7A6B}
FRAME_BELOW = 0x4500
FRAME_ABOVE = 0x50
FRAME_LEN = FRAME_BELOW + FRAME_ABOVE
TABLE_ADDRESS = 0x7FFFF77FC000
TABLE_LEN = 0x3000
SEG_START_PC = 0xCDE4A
SEG_END_PC = 0xA5E21
NEXT_SEG_PC = 0x59100
CLOCK_PCS = {0xCE19B}
EPOCH = 1794997800
GEN_LEN = 27666
GEN_SEGMENT_LEN = 222739
WRITER_PC = 0xA5CF6
ARENA_ADDRESS = 0x7FFFF78C8000
ARENA_LEN = 0x4000
HEAP64_ADDRESS = 0x7FFFF77FF000
HEAP64_LEN = 0x200
DEPOT_SRC_ADDRESS = 0x7FFFF780F240
DEPOT_SRC_LEN = 0x84
INPUT_BUF_ADDRESS = 0x7FFFF7877D40
INPUT_BUF_LEN = 0x60
COLD_ADDRESS = 0x7FFFF78A22A0
COLD_LEN = 0xB0
MALLOC_PCS = set()
FREE_PCS = set()
IN_IMAGE_CALL_PCS = {0xA5E1C}
REGN = ['rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp',
        'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']
WINDOWS = [
    ("arena", ARENA_ADDRESS, ARENA_LEN),
    ("table", TABLE_ADDRESS, TABLE_LEN),
    ("heap64", HEAP64_ADDRESS, HEAP64_LEN),
    ("depot_src", DEPOT_SRC_ADDRESS, DEPOT_SRC_LEN),
    ("input_buf", INPUT_BUF_ADDRESS, INPUT_BUF_LEN),
    ("cold", COLD_ADDRESS, COLD_LEN),
]


def parent(name):
    return REG_ALIASES.get(name, name)


def read_trace(path):
    data = path.read_bytes()
    n = len(data) // REC
    assert len(data) == n * REC, f"{path}: size {len(data)} not multiple of {REC}"
    return [(struct.unpack_from("<Q", data, i * REC)[0],
             struct.unpack_from("<16Q", data, i * REC + 8)) for i in range(n)]


def locate_segment(trace):
    pcs = [ip - LIB_BASE for ip, _ in trace]
    starts = [i for i, pc in enumerate(pcs) if pc == SEG_START_PC and i > 1953040]
    if not starts:
        raise ValueError("segment start anchor not found")
    # the D4 circuit repeats its entry RVA inside the block; the first hit
    # after the previous segment end is the checkpoint entry.
    start = starts[0]
    ends = [i for i in range(start, min(start + 5000, len(pcs))) if pcs[i] == 0x59100 and any(pcs[k]==0xa5e21 for k in range(i, min(i+200,len(pcs))))]
    if not ends:
        raise ValueError("segment end anchor not found")
    end = ends[0]
    next_hits = [i for i in range(end, min(end + 50000, len(pcs))) if pcs[i] == 0xA5E21]
    next_start = next_hits[0] if next_hits else end + 27805
    return start, end, next_start


class Decoder:
    def __init__(self, image):
        self.image = image
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True
        self.cache = {}

    def dis(self, rva):
        if rva not in self.cache:
            ins = None
            if 0 <= rva < len(self.image):
                ins = next(self.md.disasm(self.image[rva:rva + 15], LIB_BASE + rva, count=1), None)
            self.cache[rva] = ins
        return self.cache[rva]


def find_spans(case, decoder):
    trace = case["trace"]
    start, end = case["start"], case["end"]
    spans = []
    alloc_ptrs = []
    alloc_rdx = []
    alloc_rdi = []
    clock_bufs = []
    i = start
    while i < end:
        rva = trace[i][0] - LIB_BASE
        if rva in MALLOC_PCS or rva in FREE_PCS or rva in CLOCK_PCS:
            ins = decoder.dis(rva)
            ret_rva = ins.address + ins.size - LIB_BASE
            j = i + 1
            while trace[j][0] - LIB_BASE != ret_rva:
                j += 1
            kind = "malloc" if rva in MALLOC_PCS else ("free" if rva in FREE_PCS else "clock")
            spans.append((i - start, j - start, kind))
            if kind == "malloc":
                alloc_ptrs.append(trace[j][1][0])
                alloc_rdx.append(trace[j][1][3])
                alloc_rdi.append(trace[j][1][5])
            if kind == "clock":
                clock_bufs.append(trace[i][1][5])
            i = j
        else:
            i += 1
    if alloc_ptrs:
        raise ValueError(f"{case['name']}: unexpected malloc calls: {len(alloc_ptrs)}")
    return spans, alloc_ptrs, alloc_rdx, alloc_rdi, clock_bufs


def build_stream(case, decoder):
    trace = case["trace"]
    start, end = case["start"], case["end"]
    spans, alloc_ptrs, alloc_rdx, alloc_rdi, clock_bufs = find_spans(case, decoder)
    case["clock_bufs"] = clock_bufs
    case["spans"] = spans
    case["alloc_ptrs"] = alloc_ptrs
    case["alloc_rdx"] = alloc_rdx
    case["alloc_rdi"] = alloc_rdi
    span_by_call = {a: (b, kind) for a, b, kind in spans}
    stream = []
    malloc_index = 0
    i = 0
    while i < end - start:
        if i in span_by_call:
            b, kind = span_by_call[i]
            if kind == "malloc":
                stream.append(-(malloc_index + 1))
                malloc_index += 1
            elif kind == "clock":
                stream.append(-2000)
            else:
                stream.append(-1000)
            i = b
            continue
        stream.append(trace[start + i][0] - LIB_BASE)
        i += 1
    return stream


def classify(address, stack_lo, stack_hi):
    if stack_lo <= address < stack_hi:
        return ("frame", address - stack_lo)
    for name, base, length in WINDOWS:
        if base <= address < base + length:
            return (name, address - base)
    return None


def recover_cmp_test(case, decoder, index, ins, op, byte_index, registers):
    """Recover an entry byte first read by cmp/test by looking ahead to
    the first flag consumer on the traced path. Only exact-equality
    outcomes resolve a value; returns the byte or None."""
    trace = case["trace"]
    if ins.mnemonic not in ("cmp", "test") or len(ins.operands) != 2:
        return None
    other = ins.operands[1]
    if other.type == X86_OP_IMM:
        other_value = other.imm & ((1 << (8 * op.size)) - 1)
    elif other.type == X86_OP_REG:
        other_value = registers[REGN.index(parent(ins.reg_name(other.reg)))]
        other_value &= (1 << (8 * op.size)) - 1
    else:
        return None
    for j in range(index + 1, min(index + 41, len(trace))):
        cins = decoder.dis(trace[j][0] - LIB_BASE)
        if cins is None:
            return None
        mn = cins.mnemonic
        if mn in ("sete", "setne", "seta", "setb", "setbe", "setae", "setg", "setl"):
            if not cins.operands or cins.operands[0].type != X86_OP_REG:
                return None
            dest_name = parent(cins.reg_name(cins.operands[0].reg))
            if dest_name not in REGN:
                return None
            outcome = trace[j + 1][1][REGN.index(dest_name)] & 0xFF
            equal = (mn == "sete" and outcome == 1) or (mn == "setne" and outcome == 0)
            if ins.mnemonic == "cmp" and equal:
                return (other_value >> (8 * byte_index)) & 0xFF
            if ins.mnemonic == "test" and equal and other_value == (1 << (8 * op.size)) - 1:
                return 0
            return None
        if mn.startswith("j") and mn != "jmp":
            taken = (trace[j + 1][0] - LIB_BASE) == (cins.operands[0].imm - LIB_BASE)
            equal = (mn == "je" and taken) or (mn == "jne" and not taken)
            if ins.mnemonic == "cmp" and equal:
                return (other_value >> (8 * byte_index)) & 0xFF
            return None
        if mn in ("mov", "movzx", "movsxd", "movabs", "lea", "not", "push", "pop", "jmp"):
            # flag-preserving; keep scanning (cmov/setcc handled above via enum)
            if mn.startswith("cmov"):
                return None
            continue
        if mn.startswith("cmov") or mn.startswith("set"):
            return None
        # any other flag-writing instruction invalidates the look-ahead
        return None
    return None


def census_and_entry(case, decoder):
    trace = case["trace"]
    start, end = case["start"], case["end"]
    entry_regs = trace[start][1]
    rbp = entry_regs[6]
    stack_lo = rbp - FRAME_BELOW
    stack_hi = rbp + FRAME_ABOVE
    span_records = set()
    for a, b, _ in case.get("spans", []):
        span_records.update(range(start + a + 1, start + b))
    clock_write = {}
    for a, b, kind in case.get("spans", []):
        if kind == "clock":
            call_index = start + a
            rdi = trace[call_index][1][5]
            for off in range(16):
                clock_write[rdi + off] = off
    static = set()
    names = ["frame"] + [w[0] for w in WINDOWS]
    written = {n: set() for n in names}
    recovered = {n: {} for n in names}
    # Read-modify-write chains for bytes first touched by an RMW op:
    # list of (op, operand_value) transforms since segment entry, plus
    # the value observed at the first subsequent plain load.
    rmw_chain = {}
    resolved_load = {}
    pending_cmp = set()
    pending_sse = {}  # (cls,off) -> (xmm_idx, byte_in_xmm, record)
    clock_call_records = {start + a for a, b, k in case.get("spans", []) if k == "clock"}
    for index in range(start, end):
        if index in span_records:
            continue
        if index in clock_call_records:
            rdi = trace[index][1][5]
            for off in range(16):
                c = classify(rdi + off, stack_lo, stack_hi)
                if c is not None:
                    written[c[0]].add(c[1])
        ip, registers = trace[index]
        rva = ip - LIB_BASE
        ins = decoder.dis(rva)
        if ins is None:
            raise ValueError(f"{case['name']}: undecodable pc {rva:#x} at {index}")
        if ins.mnemonic == "push":
            # stack-slot write at [rsp-8]: mark written for RBW tracking
            addr = (registers[7] - 8) & 0xFFFFFFFFFFFFFFFF
            for b in range(8):
                c = classify((addr + b) & 0xFFFFFFFFFFFFFFFF, stack_lo, stack_hi)
                if c is not None:
                    written[c[0]].add(c[1])
            continue
        if ins.mnemonic == "pop":
            # stack-slot load into the operand register: recover entry
            # bytes (e.g. a saved RBP pushed before this segment entry was
            # captured, popped at a callee epilogue inside the segment)
            addr = registers[7]
            dest_name = parent(ins.reg_name(ins.operands[0].reg)) if ins.operands and ins.operands[0].type == X86_OP_REG else None
            for b in range(8):
                c = classify((addr + b) & 0xFFFFFFFFFFFFFFFF, stack_lo, stack_hi)
                if c is not None and c[1] not in written[c[0]] and c[1] not in recovered[c[0]] and dest_name in REGN:
                    value = trace[index + 1][1][REGN.index(dest_name)]
                    recovered[c[0]][c[1]] = (value >> (8 * b)) & 0xFF
            continue
        if ins.mnemonic in ("call", "ret", "lea"):
            continue
        if ins.mnemonic.startswith("j"):
            continue
        for op_index, op in enumerate(ins.operands):
            if op.type != X86_OP_MEM:
                continue
            address = effective_address(ins, registers, op) & 0xFFFFFFFFFFFFFFFF
            is_read = (op.access & 1) and not is_write_only_destination(ins, op_index, op)
            if ins.mnemonic.startswith("set"):
                is_read = False  # setcc overwrites the destination byte entirely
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
                key = (cls, off)
                is_rmw_dest = is_write and op_index == 0 and ins.mnemonic not in ("mov", "movzx", "movsxd", "lea")
                if is_read and off not in written[cls] and off not in recovered[cls]:
                    if is_rmw_dest:
                        # record transform; initial byte resolved later from
                        # the first plain load of this byte (see below)
                        if ins.mnemonic in ("add", "sub", "xor") and len(ins.operands) == 2:
                            src = ins.operands[1]
                            if src.type == X86_OP_IMM:
                                operand_value = src.imm & ((1 << (8 * op.size)) - 1)
                            elif src.type == X86_OP_REG:
                                operand_value = registers[REGN.index(parent(ins.reg_name(src.reg)))]
                            else:
                                raise ValueError(f"{case['name']}: RMW form at {index}: {ins.mnemonic} {ins.op_str}")
                            rmw_chain.setdefault(key, []).append(
                                (ins.mnemonic, (operand_value >> (8 * b)) & 0xFF))
                        elif ins.mnemonic in ("inc", "dec"):
                            rmw_chain.setdefault(key, []).append(
                                ("add" if ins.mnemonic == "inc" else "sub", 1))
                        else:
                            raise ValueError(f"{case['name']}: RMW mnemonic {ins.mnemonic} at {index}")
                    elif op_index == 1 and ins.operands[0].type == X86_OP_REG:
                        dest_name = parent(ins.reg_name(ins.operands[0].reg))
                        if dest_name.startswith("xmm"):
                            # SSE load first-read: defer to GP extraction look-ahead
                            pending_sse[key] = (int(dest_name[3:]), b, index)
                            continue
                        if dest_name not in REGN:
                            raise ValueError(f"{case['name']}: bad dest reg {dest_name}")
                        dest_idx = REGN.index(dest_name)
                        next_regs = trace[index + 1][1]
                        if ins.mnemonic in ("mov", "movzx", "movsxd"):
                            value = next_regs[dest_idx]
                        elif ins.mnemonic == "add":
                            value = (next_regs[dest_idx] - registers[dest_idx]) & 0xFFFFFFFFFFFFFFFF
                        elif ins.mnemonic == "xor":
                            value = next_regs[dest_idx] ^ registers[dest_idx]
                        elif ins.mnemonic == "sub":
                            value = (registers[dest_idx] - next_regs[dest_idx]) & 0xFFFFFFFFFFFFFFFF
                        else:
                            raise ValueError(f"{case['name']}: RBW read mnemonic {ins.mnemonic} at {index}")
                        byte_value = (value >> (8 * b)) & 0xFF
                        if key in rmw_chain:
                            resolved_load[key] = byte_value
                        else:
                            recovered[cls][off] = byte_value
                            pending_cmp.discard(key)
                    elif ins.mnemonic in ("cmp", "test") and op_index == 0:
                        byte_value = recover_cmp_test(case, decoder, index, ins, op, b, registers)
                        if byte_value is None:
                            # defer: resolve from a later plain load before any write
                            pending_cmp.add(key)
                        else:
                            recovered[cls][off] = byte_value
                    else:
                        raise ValueError(f"{case['name']}: RBW read form not recoverable at {index}: "
                                         f"{ins.mnemonic} {ins.op_str}")
                elif key in rmw_chain and key not in resolved_load and is_read and not is_rmw_dest:
                    # a later plain load observes the transformed byte
                    if op_index == 1 and ins.operands[0].type == X86_OP_REG and ins.mnemonic in ("mov", "movzx", "movsxd"):
                        dest_name = parent(ins.reg_name(ins.operands[0].reg))
                        if dest_name in REGN:
                            dest_idx = REGN.index(dest_name)
                            resolved_load[key] = (trace[index + 1][1][dest_idx] >> (8 * b)) & 0xFF
                if is_write:
                    if op_index == 0 and ins.mnemonic in ("mov", "movabs"):
                        # full overwrite kills any pending RMW chain
                        rmw_chain.pop(key, None)
                        resolved_load.pop(key, None)
                        if key in pending_cmp:
                            raise ValueError(f"{case['name']}: pending cmp byte {key} overwritten unread at {index}")
                    written[cls].add(off)
    # Resolve SSE-load first-reads via later GP extractions of the same
    # XMM register before it is overwritten.
    for key, (xmm_idx, byte_in_xmm, rec_index) in list(pending_sse.items()):
        resolved = None
        for j in range(rec_index + 1, min(rec_index + 400, len(trace))):
            cins = decoder.dis(trace[j][0] - LIB_BASE)
            if cins is None:
                break
            if (cins.mnemonic in ("movd", "pextrd", "movq", "pextrq") and len(cins.operands) >= 2
                    and cins.operands[1].type == X86_OP_REG
                    and cins.reg_name(cins.operands[1].reg) == f"xmm{xmm_idx}"):
                dest_name = parent(cins.reg_name(cins.operands[0].reg))
                if dest_name in REGN:
                    lane = cins.operands[2].imm if len(cins.operands) > 2 and cins.operands[2].type == X86_OP_IMM else 0
                    lane_size = 8 if cins.mnemonic in ("movq", "pextrq") else 4
                    lane_base = lane * lane_size
                    if lane_base <= byte_in_xmm < lane_base + lane_size:
                        gp_value = trace[j + 1][1][REGN.index(dest_name)]
                        resolved = (gp_value >> (8 * (byte_in_xmm - lane_base))) & 0xFF
                        break
                    continue
            if (cins.operands and cins.operands[0].type == X86_OP_REG
                    and cins.reg_name(cins.operands[0].reg) == f"xmm{xmm_idx}"):
                break
        if resolved is None:
            # Value feeds a SIMD cascade without GP extraction: resolve the
            # entry byte by the same backward scan as deferred cmp bytes.
            pending_cmp.add(key)
            continue
        recovered[key[0]][key[1]] = resolved

    if pending_cmp:
        # Backward resolution: entry value = last plain store before the
        # segment entry, forward-transformed through any RMW ops between
        # that store and the entry. (cmp only constrained the value via
        # flag outcomes; the actual entry bytes are whatever the last
        # writer left.)
        pending = {}
        for cls, off in pending_cmp:
            base = {"frame": stack_lo, "table": TABLE_ADDRESS}.get(cls)
            if base is None:
                continue
            pending.setdefault(base + off, {"cls": cls, "off": off, "rms": []})
        idx = start - 1
        while pending and idx >= max(0, start - 300000):
            ip_b, regs_b = trace[idx]
            ins_b = decoder.dis(ip_b - LIB_BASE)
            if ins_b is not None and ins_b.mnemonic not in ("lea",):
                for op_index_b, op_b in enumerate(ins_b.operands):
                    if op_b.type != X86_OP_MEM:
                        continue
                    try:
                        ea_b = effective_address(ins_b, regs_b, op_b) & 0xFFFFFFFFFFFFFFFF
                    except Exception:
                        continue
                    is_write_b = op_b.access & 2
                    for bpos in range(op_b.size):
                        addr_b = (ea_b + bpos) & 0xFFFFFFFFFFFFFFFF
                        if addr_b not in pending:
                            continue
                        entry = pending.pop(addr_b) if ins_b.mnemonic in ("mov", "movabs") and op_index_b == 0 else None
                        if entry is not None:
                            src_b = ins_b.operands[1]
                            if src_b.type == X86_OP_IMM:
                                stored = src_b.imm
                            elif src_b.type == X86_OP_REG:
                                stored = regs_b[REGN.index(parent(ins_b.reg_name(src_b.reg)))]
                            else:
                                raise ValueError(f"{case['name']}: backward store source at {idx}: {ins_b.mnemonic} {ins_b.op_str}")
                            value_b = (stored >> (8 * bpos)) & 0xFF
                            for rop, operand_b in reversed(entry["rms"]):
                                if rop == "add":
                                    value_b = (value_b + operand_b) & 0xFF
                                elif rop == "sub":
                                    value_b = (value_b - operand_b) & 0xFF
                                elif rop == "xor":
                                    value_b = value_b ^ operand_b
                            recovered[entry["cls"]][entry["off"]] = value_b
                        elif is_write_b and ins_b.mnemonic in ("add", "sub", "xor") and op_index_b == 0 and len(ins_b.operands) == 2:
                            src_b = ins_b.operands[1]
                            if src_b.type == X86_OP_IMM:
                                operand_b = src_b.imm & 0xFF
                            elif src_b.type == X86_OP_REG:
                                operand_b = regs_b[REGN.index(parent(ins_b.reg_name(src_b.reg)))] & 0xFF
                            else:
                                continue
                            pending[addr_b]["rms"].append((ins_b.mnemonic, operand_b))
            idx -= 1
        if pending:
            raise ValueError(f"{case['name']}: unresolved cmp-first-read bytes: {sorted(pending)[:8]}")

    # Resolve RMW chains by inverting transforms from first-load values.
    for key, chain in rmw_chain.items():
        if key in resolved_load:
            value = resolved_load[key]
            for op, operand in reversed(chain):
                if op == "add":
                    value = (value - operand) & 0xFF
                elif op == "sub":
                    value = (value + operand) & 0xFF
                elif op == "xor":
                    value = value ^ operand
            recovered[key[0]][key[1]] = value
        elif key[1] not in written[key[0]]:
            raise ValueError(f"{case['name']}: unresolved RMW chain for {key}")
        # else: byte overwritten by a plain store before any load; its
        # initial value cannot affect outputs, entry byte stays zero.

    # Second pass over the following generator segment: bytes the
    # generator reads at its entry but this segment neither reads nor
    # writes pass through untouched, so their entry values are recovered
    # from the generator's first loads and merged into this entry state.
    gap_written = {n: set(written[n]) for n in written}
    gen_written = {n: set(written[n]) for n in written}
    gen_end = case["gen_end"]
    for index in range(case["gen_start"], gen_end):
        ip, registers = trace[index]
        rva = ip - LIB_BASE
        ins = decoder.dis(rva)
        if ins is None or ins.mnemonic in ("lea", "call", "ret", "push", "pop") or ins.mnemonic.startswith("j"):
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
                    continue
                cls, off = c
                if (is_read and off not in gen_written[cls] and off not in gap_written[cls]
                        and off not in recovered[cls]):
                    if op_index != 1 or ins.operands[0].type != X86_OP_REG:
                        continue
                    dest_name = parent(ins.reg_name(ins.operands[0].reg))
                    if dest_name not in REGN:
                        continue
                    dest_idx = REGN.index(dest_name)
                    next_regs = trace[index + 1][1]
                    if ins.mnemonic in ("mov", "movzx", "movsxd"):
                        value = next_regs[dest_idx]
                    elif ins.mnemonic == "add":
                        value = (next_regs[dest_idx] - registers[dest_idx]) & 0xFFFFFFFFFFFFFFFF
                    elif ins.mnemonic == "xor":
                        value = next_regs[dest_idx] ^ registers[dest_idx]
                    elif ins.mnemonic == "sub":
                        value = (registers[dest_idx] - next_regs[dest_idx]) & 0xFFFFFFFFFFFFFFFF
                    else:
                        continue
                    recovered[cls][off] = (value >> (8 * b)) & 0xFF
                if is_write:
                    gen_written[cls].add(off)
    return dict(static=static, rbp=rbp, recovered=recovered, entry_regs=entry_regs)


def load_case(spec):
    name, root = spec.split("=", 1)
    root = Path(root)
    trace = read_trace(root / "unified.trace.bin")
    start, end, next_start = locate_segment(trace)
    case_gen_start = end
    # pass-through merge window: the first source32c circuit iteration
    # after the checkpoint entry (0x148936 repeats every 3440-record pass)
    case_next_end = next(
        (i for i in range(end + 1, min(end + 20000, len(trace)))
         if trace[i][0] - LIB_BASE == NEXT_SEG_PC),
        end + 3440)
    print(f"{name}: segment records {start}..{end} ({end - start} instructions)")
    return dict(name=name, root=root, trace=trace, start=start, end=end, next_start=next_start,
                gen_start=case_gen_start, gen_end=case_next_end)


FLAG_NEUTRAL = {
    "mov", "movabs", "movzx", "movsxd", "lea", "cdqe", "not",
    "sete", "setne", "seta", "setb", "setbe", "setae", "setg", "setl",
    "cmove", "cmovne", "cmova", "cmovae", "cmovb", "jmp", "push", "pop", "call", "ret",
    "je", "jne", "ja", "jb", "jae", "jbe", "jg", "jl", "jge", "jle",
    "pand", "por", "pxor", "paddd", "psubd", "movdqa", "movaps", "movups", "movdqu",
    "pshufd", "pmovzxdq", "pextrq", "movq", "movd", "pinsrd", "pextrd",
    "punpckldq", "punpckhdq", "punpcklqdq", "pmuludq", "pmulld", "pslld", "psrld",
}
FLAG_CONSUMERS = {
    "sete", "setne", "seta", "setb", "setbe", "setae", "setg", "setl",
    "cmove", "cmovne", "cmova", "cmovae", "cmovb", "adc",
    "je", "jne", "ja", "jb", "jae", "jbe", "jg", "jl", "jge", "jle",
}
FLAG_PRODUCERS = ("cmp", "test", "and", "or", "xor", "neg", "add", "sub", "shl", "shr")


def audit_flags(insns):
    source = None
    for ins in insns:
        mn = ins.mnemonic
        if mn in FLAG_CONSUMERS:
            if source not in FLAG_PRODUCERS:
                raise ValueError("unproven flag source at %#x: %s" % (ins.address, ins.op_str))
            if mn == "adc":
                source = None
        elif mn in FLAG_PRODUCERS:
            source = mn
        elif mn not in FLAG_NEUTRAL:
            source = None


def emit_gap(ins):
    mn = ins.mnemonic
    if mn == "jmp":
        return ["// measured CFF dispatch; structured Rust supplies the successor"]
    if mn.startswith("j"):
        # one-time conditional on the measured path; outcome is a function
        # of layout constants (memcpy-style dispatch), identical on both
        # lineages. Structured Rust execution follows the traced successor.
        return ["// measured conditional dispatch on layout constants; traced path taken"]
    if mn == "call":
        return [
            "s.regs.rsp = s.regs.rsp.wrapping_sub(8);",
            "s.store(s.regs.rsp, 8, %#x);" % (ins.address + ins.size),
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
    if mn in ("shl", "shr") and len(ins.operands) == 2:
        width = bits(ins)
        lines = emit(ins)
        lines.append("s.zf = _v == 0;")
        lines.append("s.sf = ((_v >> %d) & 1) != 0;" % (width - 1))
        if mn == "shl":
            lines.append("s.cf = if shift_count(%d, _b) == 0 { s.cf } else { ((_a & mask(%d)) >> (%d - shift_count(%d, _b))) & 1 != 0 };" % (width, width, width, width))
        else:
            lines.append("s.cf = if shift_count(%d, _b) == 0 { s.cf } else { ((_a & mask(%d)) >> (shift_count(%d, _b) - 1)) & 1 != 0 };" % (width, width, width))
        return lines
    if mn in ("sete", "setne", "seta", "setb", "setbe", "setae", "setg", "setl") and len(ins.operands) == 1 and bits(ins) == 8:
        predicate = {
            "sete": "s.zf", "setne": "!s.zf", "seta": "!s.cf && !s.zf",
            "setb": "s.cf", "setbe": "s.cf || s.zf", "setae": "!s.cf",
            "setg": "!s.zf && (s.sf == s.of)", "setl": "s.sf != s.of",
        }[mn]
        return ["let _v = if %s { 1 } else { 0 };" % predicate] + write_op(ins, 0)

    # --- SSE (128-bit lane) forms ---
    def xmm_idx(op):
        return int(ins.reg_name(op.reg)[3:])
    def src128(op_index):
        op = ins.operands[op_index]
        if op.type == X86_OP_REG:
            return "s.xmm[%d]" % xmm_idx(op)
        return "s.load128(%s)" % address(ins, op)
    if mn == "pmulld" and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG:
        d = xmm_idx(ins.operands[0])
        return ["s.xmm[%d] = pmulld_lanes(&s.xmm[%d], &(%s));" % (d, d, src128(1))]
    if mn in ("paddd", "psubd") and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG:
        d = xmm_idx(ins.operands[0])
        return ["s.xmm[%d] = %s_lanes(&s.xmm[%d], &(%s));" % (d, mn, d, src128(1))]
    if mn in ("pand", "por", "pxor") and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG:
        d = xmm_idx(ins.operands[0])
        return ["s.xmm[%d] = %s_bytes(&s.xmm[%d], &(%s));" % (d, mn, d, src128(1))]
    if mn in ("movdqa", "movaps", "movups", "movdqu") and len(ins.operands) == 2:
        if ins.operands[0].type == X86_OP_REG:
            d = xmm_idx(ins.operands[0])
            return ["s.xmm[%d] = %s;" % (d, src128(1))]
        return ["let _v = %s;" % src128(1),
                "s.store128(%s, &_v);" % address(ins, ins.operands[0])]
    if mn == "pshufd" and len(ins.operands) == 3 and ins.operands[0].type == X86_OP_REG:
        d = xmm_idx(ins.operands[0])
        imm = ins.operands[2].imm & 0xFF
        return ["s.xmm[%d] = pshufd_lanes(&(%s), %#x);" % (d, src128(1), imm)]
    if mn == "pmovzxdq" and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG:
        d = xmm_idx(ins.operands[0])
        return ["s.xmm[%d] = pmovzxdq_lanes(&(%s));" % (d, src128(1))]
    if mn == "pextrq" and len(ins.operands) == 3 and ins.operands[1].type == X86_OP_REG:
        src = xmm_idx(ins.operands[1])
        lane = ins.operands[2].imm
        lines = ["let _v = u64::from_le_bytes(s.xmm[%d][%d..%d].try_into().unwrap());" % (src, lane * 8, lane * 8 + 8)]
        if ins.operands[0].type == X86_OP_REG:
            return lines + write_op(ins, 0)
        return lines + ["s.store(%s, 8, _v);" % address(ins, ins.operands[0])]
    if mn == "pextrd" and len(ins.operands) == 3 and ins.operands[1].type == X86_OP_REG:
        src = xmm_idx(ins.operands[1])
        lane = ins.operands[2].imm
        lines = ["let _v = u32::from_le_bytes(s.xmm[%d][%d..%d].try_into().unwrap()) as u64;" % (src, lane * 4, lane * 4 + 4)]
        if ins.operands[0].type == X86_OP_REG:
            return lines + write_op(ins, 0)
        return lines + ["s.store(%s, 4, _v);" % address(ins, ins.operands[0])]
    if mn == "pinsrd" and len(ins.operands) == 3 and ins.operands[0].type == X86_OP_REG:
        d = xmm_idx(ins.operands[0])
        lane = ins.operands[2].imm
        return ["let _v = (%s) as u32;" % read_op(ins, 1),
                "insert_lane(&mut s.xmm[%d], %d, _v);" % (d, lane)]
    if mn == "div" and len(ins.operands) == 1:
        width = bits(ins, 0)
        if width == 32:
            return [
                "let _divisor = (%s) & mask(32);" % read_op(ins, 0),
                "let _dividend = (((s.regs.rdx & mask(32)) as u128) << 32) | ((s.regs.rax & mask(32)) as u128);",
                "s.regs.rax = (_dividend / (_divisor as u128)) as u64;",
                "s.regs.rdx = (_dividend % (_divisor as u128)) as u64;",
            ]
        return [
            "let _divisor = (%s) & mask(64);" % read_op(ins, 0),
            "let _dividend = (((s.regs.rdx) as u128) << 64) | ((s.regs.rax) as u128);",
            "s.regs.rax = (_dividend / (_divisor as u128)) as u64;",
            "s.regs.rdx = (_dividend % (_divisor as u128)) as u64;",
        ]
    if mn == "movd" and len(ins.operands) == 2:
        if ins.operands[0].type == X86_OP_REG and ins.reg_name(ins.operands[0].reg).startswith("xmm"):
            d = xmm_idx(ins.operands[0])
            return ["let _v = (%s) as u32;" % read_op(ins, 1),
                    "insert_lane(&mut s.xmm[%d], 0, _v);" % d]
        if ins.operands[0].type == X86_OP_REG:
            src = xmm_idx(ins.operands[1])
            return ["let _v = u32::from_le_bytes(s.xmm[%d][0..4].try_into().unwrap()) as u64;" % src] + write_op(ins, 0)
        src = xmm_idx(ins.operands[1])
        return ["s.store(%s, 4, u32::from_le_bytes(s.xmm[%d][0..4].try_into().unwrap()) as u64);" % (address(ins, ins.operands[0]), src)]
    if mn == "movq" and len(ins.operands) == 2:
        if ins.operands[0].type == X86_OP_REG and ins.reg_name(ins.operands[0].reg).startswith("xmm"):
            d = xmm_idx(ins.operands[0])
            return ["s.xmm[%d] = movq128((%s) & mask(64));" % (d, read_op(ins, 1))]
        if ins.operands[0].type == X86_OP_REG:
            src = xmm_idx(ins.operands[1])
            return ["let _v = u64::from_le_bytes(s.xmm[%d][0..8].try_into().unwrap());" % src] + write_op(ins, 0)
        return ["s.store(%s, 8, u64::from_le_bytes(s.xmm[%d][0..8].try_into().unwrap()));" % (address(ins, ins.operands[0]), xmm_idx(ins.operands[1]))]
    if mn in ("pslld", "psrld") and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG:
        d = xmm_idx(ins.operands[0])
        if ins.operands[1].type == X86_OP_IMM:
            return ["s.xmm[%d] = %s_lanes_u32(&s.xmm[%d], %d);" % (d, mn, d, ins.operands[1].imm & 31)]
        return ["s.xmm[%d] = %s_lanes_cnt(&s.xmm[%d], &(%s));" % (d, mn, d, src128(1))]
    return emit(ins)


def find_loop(pcs, pos, positions):
    first = pcs[pos]
    occ = positions.get(first, [])
    # binary search first occurrence > pos
    lo, hi = 0, len(occ)
    while lo < hi:
        mid = (lo + hi) // 2
        if occ[mid] <= pos:
            lo = mid + 1
        else:
            hi = mid
    for j in occ[lo:lo + 120]:
        if j - pos > 60000:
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
    from array import array
    positions = {}
    for idx, tok in enumerate(pcs):
        positions.setdefault(tok, []).append(idx)
    nodes = []
    pos = 0
    block = []
    while pos < len(pcs):
        found = find_loop(pcs, pos, positions)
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
        if pos % 30000 == 0:
            print(f"  decompose progress {pos}/{len(pcs)}", flush=True)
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

    def render_block(self, tokens, indent, out):
        for start in range(0, len(tokens), 512):
            chunk = tokens[start:start + 512]
            if len(tokens) > 512:
                name = self.fresh("blk")
                lines = []
                self.render_insns(chunk, 8, lines)
                self.functions.append((name, lines))
                out.append(" " * indent + f"{name}(s);")
            else:
                self.render_insns(chunk, indent, out)

    def render_insns(self, tokens, indent, out):
        pad = " " * indent
        for tok in tokens:
            if tok < 0:
                if tok == -1000:
                    out.append(pad + "// free(ptr): no modeled effect on core state")
                elif tok == -2000:
                    out.append(pad + "s.stub_clock_gettime();")
                else:
                    out.append(pad + f"s.stub_malloc({-tok - 1});")
                continue
            ins = self.decoder.dis(tok)
            out.append(pad + "// %#x: %s %s" % (tok, ins.mnemonic, ins.op_str))
            out.append(pad + "s.site = 0x%x;" % tok)
            out.append(pad + "{")
            for line in emit_gap(ins):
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
// GENERATED by tools/transpile_preg4.py. Regenerate; do not hand-edit.

//! Source60 -> generator-4 transition with the frozen-time clock
//! boundary.
//!
//! Contains an in-image callee call (0xa5e1c) and one Bionic
//! `clock_gettime` call modeled by writing the explicit epoch into the
//! caller timespec and returning 0. No conditional branches. Entry
//! state genesis remains an explicit boundary. No Apple image, capture
//! read or native subprocess is used.

use crate::preg4_tables;

pub(crate) const LIB_BASE: u64 = 0x7ffff7679000;
const FRAME_BELOW: u64 = 0x4500;
const FRAME_LEN: usize = 0x4500 + 0x50;
const ARENA_ADDRESS: u64 = 0x7ffff78c8000;
const ARENA_LEN: usize = 0x4000;
const HEAP64_ADDRESS: u64 = 0x7ffff77ff000;
const HEAP64_LEN: usize = 0x200;
const DEPOT_SRC_ADDRESS: u64 = 0x7ffff780f240;
const DEPOT_SRC_LEN: usize = 0x84;
const INPUT_BUF_ADDRESS: u64 = 0x7ffff7877d40;
const INPUT_BUF_LEN: usize = 0x60;
const COLD_ADDRESS: u64 = 0x7ffff78a22a0;
const COLD_LEN: usize = 0xb0;
/// Number of modeled malloc calls in the segment.
pub const MALLOC_CALLS: usize = 0;
const TABLE_ADDRESS: u64 = 0x7ffff77fc000;
const TABLE_LEN: usize = 0x3000;

/// Explicit semantic state at segment entry (second-session copy end).
#[derive(Clone)]
pub struct Preg4State {
    pub registers: [u64; 16],
    pub frame: Vec<u8>,
    pub arena: [u8; ARENA_LEN],
    pub table: [u8; TABLE_LEN],
    pub heap64: [u8; HEAP64_LEN],
    pub depot_src: [u8; DEPOT_SRC_LEN],
    pub input_buf: [u8; INPUT_BUF_LEN],
    pub cold: [u8; COLD_LEN],
    /// Frozen-time epoch written into the clock_gettime timespec.
    pub clock_sec: u64,
    /// Allocator return-pointer sequence for the eight malloc calls.
    pub alloc_ptrs: [u64; MALLOC_CALLS],
    pub alloc_rdx: [u64; MALLOC_CALLS],
    pub alloc_rdi: [u64; MALLOC_CALLS],
    /// XMM register file (entry values are never read before written in
    /// this segment; zero-initialized by callers).
    pub xmm: [[u8; 16]; 16],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidPreg4Frame;

impl core::fmt::Display for InvalidPreg4Frame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "preg4 frame must be exactly {FRAME_LEN} bytes")
    }
}

impl std::error::Error for InvalidPreg4Frame {}

#[derive(Clone, Default)]
struct Registers {
    rax: u64, rbx: u64, rcx: u64, rdx: u64,
    rsi: u64, rdi: u64, rbp: u64, rsp: u64,
    r8: u64, r9: u64, r10: u64, r11: u64,
    r12: u64, r13: u64, r14: u64, r15: u64,
}

struct Preg4Core {
    regs: Registers,
    site: u64,
    zf: bool,
    cf: bool,
    sf: bool,
    of: bool,
    stack_bottom: u64,
    frame: Vec<u8>,
    arena: [u8; ARENA_LEN],
    table: [u8; TABLE_LEN],
    heap64: [u8; HEAP64_LEN],
    depot_src: [u8; DEPOT_SRC_LEN],
    input_buf: [u8; INPUT_BUF_LEN],
    cold: [u8; COLD_LEN],
    clock_sec: u64,
    alloc_ptrs: [u64; MALLOC_CALLS],
    alloc_rdx: [u64; MALLOC_CALLS],
    alloc_rdi: [u64; MALLOC_CALLS],
    xmm: [[u8; 16]; 16],
}

impl Preg4Core {
    fn new(state: &Preg4State) -> Self {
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
            arena: state.arena,
            table: state.table,
            heap64: state.heap64,
            depot_src: state.depot_src,
            input_buf: state.input_buf,
            cold: state.cold,
            clock_sec: state.clock_sec,
            alloc_ptrs: state.alloc_ptrs,
            alloc_rdx: state.alloc_rdx,
            alloc_rdi: state.alloc_rdi,
            xmm: state.xmm,
        }
    }

    fn finish(self, state: &mut Preg4State) {
        let r = self.regs;
        state.registers = [
            r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp,
            r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15,
        ];
        state.frame = self.frame;
        state.arena = self.arena;
        state.table = self.table;
        state.heap64 = self.heap64;
        state.depot_src = self.depot_src;
        state.input_buf = self.input_buf;
        state.cold = self.cold;
        state.xmm = self.xmm;
    }

    #[allow(dead_code)]
    fn stub_clock_gettime(&mut self) {
        // Bionic clock_gettime(rdi=timespec*, rsi=0): writes tv_sec/tv_nsec,
        // returns 0 in rax; only rax is read after the call before rewrite.
        let addr = self.regs.rdi;
        self.store(addr, 8, self.clock_sec);
        self.store(addr.wrapping_add(8), 8, 0);
        self.regs.rax = 0;
    }

    #[allow(dead_code)]
    fn stub_malloc(&mut self, index: usize) {
        // Bionic malloc clobbers caller-saved rdx/rdi (observed values are
        // part of the explicit allocator boundary for this segment,
        // which ends at the return point).
        self.regs.rax = self.alloc_ptrs[index];
        self.regs.rdx = self.alloc_rdx[index];
        self.regs.rdi = self.alloc_rdi[index];
    }

    #[allow(dead_code)]
    fn load128(&self, address: u64) -> [u8; 16] {
        let mut bytes = [0u8; 16];
        for (i, slot) in bytes.iter_mut().enumerate() {
            *slot = self.read8(address.wrapping_add(i as u64));
        }
        bytes
    }

    #[allow(dead_code)]
    fn store128(&mut self, address: u64, value: &[u8; 16]) {
        for (i, byte) in value.iter().enumerate() {
            self.store(address.wrapping_add(i as u64), 1, *byte as u64);
        }
    }

    fn read8(&self, address: u64) -> u8 {
        if address >= self.stack_bottom && address < self.stack_bottom + FRAME_LEN as u64 {
            return self.frame[(address - self.stack_bottom) as usize];
        }
        if (TABLE_ADDRESS..TABLE_ADDRESS + TABLE_LEN as u64).contains(&address) {
            return self.table[(address - TABLE_ADDRESS) as usize];
        }
        if (ARENA_ADDRESS..ARENA_ADDRESS + ARENA_LEN as u64).contains(&address) {
            return self.arena[(address - ARENA_ADDRESS) as usize];
        }
        if (HEAP64_ADDRESS..HEAP64_ADDRESS + HEAP64_LEN as u64).contains(&address) {
            return self.heap64[(address - HEAP64_ADDRESS) as usize];
        }
        if (DEPOT_SRC_ADDRESS..DEPOT_SRC_ADDRESS + DEPOT_SRC_LEN as u64).contains(&address) {
            return self.depot_src[(address - DEPOT_SRC_ADDRESS) as usize];
        }
        if (INPUT_BUF_ADDRESS..INPUT_BUF_ADDRESS + INPUT_BUF_LEN as u64).contains(&address) {
            return self.input_buf[(address - INPUT_BUF_ADDRESS) as usize];
        }
        if (COLD_ADDRESS..COLD_ADDRESS + COLD_LEN as u64).contains(&address) {
            return self.cold[(address - COLD_ADDRESS) as usize];
        }
        if let Some(byte) = preg4_tables::read8(address) {
            return byte;
        }
        panic!("unclassified preg4 read at {address:#x}, site {:#x}", self.site);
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
        if (TABLE_ADDRESS..TABLE_ADDRESS + TABLE_LEN as u64).contains(&address) {
            let offset = (address - TABLE_ADDRESS) as usize;
            self.table[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        if (ARENA_ADDRESS..ARENA_ADDRESS + ARENA_LEN as u64).contains(&address) {
            let offset = (address - ARENA_ADDRESS) as usize;
            self.arena[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        if (HEAP64_ADDRESS..HEAP64_ADDRESS + HEAP64_LEN as u64).contains(&address) {
            let offset = (address - HEAP64_ADDRESS) as usize;
            self.heap64[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        if (DEPOT_SRC_ADDRESS..DEPOT_SRC_ADDRESS + DEPOT_SRC_LEN as u64).contains(&address) {
            let offset = (address - DEPOT_SRC_ADDRESS) as usize;
            self.depot_src[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        if (INPUT_BUF_ADDRESS..INPUT_BUF_ADDRESS + INPUT_BUF_LEN as u64).contains(&address) {
            let offset = (address - INPUT_BUF_ADDRESS) as usize;
            self.input_buf[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        if (COLD_ADDRESS..COLD_ADDRESS + COLD_LEN as u64).contains(&address) {
            let offset = (address - COLD_ADDRESS) as usize;
            self.cold[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        panic!("unclassified preg4 write at {address:#x}, site {:#x}", self.site);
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
fn lanes(v: &[u8; 16]) -> [u32; 4] {
    let mut out = [0u32; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u32::from_le_bytes(v[i * 4..i * 4 + 4].try_into().unwrap());
    }
    out
}
#[allow(dead_code)]
fn from_lanes(l: [u32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, lane) in l.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&lane.to_le_bytes());
    }
    out
}
#[allow(clippy::all)]
#[allow(dead_code)]
fn paddd_lanes(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let (x, y) = (lanes(a), lanes(b));
    from_lanes(core::array::from_fn(|i| x[i].wrapping_add(y[i])))
}
#[allow(clippy::all)]
#[allow(dead_code)]
fn psubd_lanes(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let (x, y) = (lanes(a), lanes(b));
    from_lanes(core::array::from_fn(|i| x[i].wrapping_sub(y[i])))
}
#[allow(clippy::all)]
#[allow(dead_code)]
fn pmulld_lanes(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let (x, y) = (lanes(a), lanes(b));
    from_lanes(core::array::from_fn(|i| x[i].wrapping_mul(y[i])))
}
#[allow(clippy::all)]
#[allow(dead_code)]
fn pand_bytes(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    core::array::from_fn(|i| a[i] & b[i])
}
#[allow(clippy::all)]
#[allow(dead_code)]
fn por_bytes(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    core::array::from_fn(|i| a[i] | b[i])
}
#[allow(clippy::all)]
#[allow(dead_code)]
fn pxor_bytes(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    core::array::from_fn(|i| a[i] ^ b[i])
}
#[allow(clippy::all)]
#[allow(dead_code)]
fn pshufd_lanes(a: &[u8; 16], imm: u8) -> [u8; 16] {
    let x = lanes(a);
    from_lanes(core::array::from_fn(|i| x[((imm >> (i * 2)) & 3) as usize]))
}
#[allow(clippy::all)]
#[allow(dead_code)]
fn pmovzxdq_lanes(a: &[u8; 16]) -> [u8; 16] {
    let x = lanes(a);
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&x[0].to_le_bytes());
    out[8..12].copy_from_slice(&x[1].to_le_bytes());
    out
}
#[allow(clippy::all)]
#[allow(dead_code)]
fn pslld_lanes_u32(a: &[u8; 16], n: i64) -> [u8; 16] {
    let x = lanes(a);
    from_lanes(core::array::from_fn(|i| x[i] << (n & 31)))
}
#[allow(clippy::all)]
#[allow(dead_code)]
fn psrld_lanes_u32(a: &[u8; 16], n: i64) -> [u8; 16] {
    let x = lanes(a);
    from_lanes(core::array::from_fn(|i| x[i] >> (n & 31)))
}
#[allow(clippy::all)]
#[allow(dead_code)]
fn pslld_lanes_cnt(a: &[u8; 16], cnt: &[u8; 16]) -> [u8; 16] {
    let n = lanes(cnt)[0] & 31;
    pslld_lanes_u32(a, n as i64)
}
#[allow(clippy::all)]
#[allow(dead_code)]
fn psrld_lanes_cnt(a: &[u8; 16], cnt: &[u8; 16]) -> [u8; 16] {
    let n = lanes(cnt)[0] & 31;
    psrld_lanes_u32(a, n as i64)
}
#[allow(dead_code)]
fn insert_lane(dst: &mut [u8; 16], lane: usize, value: u32) {
    dst[lane * 4..lane * 4 + 4].copy_from_slice(&value.to_le_bytes());
}
#[allow(dead_code)]
fn movq128(value: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&value.to_le_bytes());
    out
}

/// Execute segment A through the following segment entry.
pub fn transform_preg4(state: &mut Preg4State) {
    let mut core = Preg4Core::new(state);
    preg4_core_fn(&mut core);
    core.finish(state);
}

#[allow(clippy::all, unused_parens)]
fn preg4_core_fn(s: &mut Preg4Core) {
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
    image = Path(args.image).read_bytes()
    decoder = Decoder(image)

    # Process one lineage at a time: a unified trace is ~500MB of Python
    # objects, so the trace is dropped before loading the next case.
    processed = []
    for spec in (args.case1, args.case2):
        case = load_case(spec)
        stream = build_stream(case, decoder)
        info = census_and_entry(case, decoder)
        bundle_tail = (info, case["alloc_ptrs"] + case["alloc_rdx"] + case["alloc_rdi"], case["trace"][case["end"]][1])
        processed.append((stream, bundle_tail))
        del case
    (stream, _), (stream2, _) = processed[0], processed[1]
    if stream != stream2:
        raise ValueError("independent inputs execute different gap-a streams")
    rvas = [t for t in stream if t >= 0]
    print(f"segment: {len(stream)} tokens, {len(set(rvas))} unique PCs", flush=True)

    for rva in set(rvas):
        ins = decoder.dis(rva)
        if ins is None:
            raise ValueError(f"undecodable pc {rva:#x}")
    audit_flags([decoder.dis(t) for t in stream if t >= 0])
    for rva in set(rvas):
        emit_gap(decoder.dis(rva))

    static = set()
    for _, (info, _, _) in processed:
        static |= info["static"]
        rec = info["recovered"]
        print("recovered RBW bytes " + " ".join(f"{k}={len(v)}" for k, v in rec.items()), flush=True)

    nodes = decompose(stream)
    rebuilt = reconstruct(nodes, [])
    if rebuilt != stream:
        raise ValueError("loop decomposition does not reconstruct the stream")

    emitter = Emitter(decoder)
    body = []
    emitter.render_nodes(nodes, 4, body)
    funcs = []
    for name, lines in emitter.functions:
        funcs.append("#[allow(clippy::all, unused_parens)]")
        funcs.append(f"fn {name}(s: &mut Preg4Core) {{")
        funcs.extend(lines)
        funcs.append("}")
        funcs.append("")
    core_rust = TEMPLATE.replace("{{BODY}}", "\n".join(body)).replace("{{FUNCS}}", "\n".join(funcs))

    tables, zero_ranges, pages = tables_rust(image, static)
    tables = tables.replace("super::end_tag_round_core::LIB_BASE", "super::preg4_core::LIB_BASE")
    tables = tables.replace("GENERATED by tools/transpile_end_tag.py", "GENERATED by tools/transpile_preg4.py")
    tables = tables.replace("End tag-round arithmetic core", "preg4 arithmetic core")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "preg4_tables.rs").write_text(tables)
    (out_dir / "preg4_core.rs").write_text(core_rust)

    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    sizes = {"frame": FRAME_LEN, "arena": ARENA_LEN, "table": TABLE_LEN,
             "heap64": HEAP64_LEN, "depot_src": DEPOT_SRC_LEN, "input_buf": INPUT_BUF_LEN,
             "cold": COLD_LEN}
    for idx, (_, (info, alloc_ptrs, final_regs)) in enumerate(processed):
        parts = [struct.pack("<16Q", *info["entry_regs"])]
        for name in ["frame", "arena", "table", "heap64", "depot_src", "input_buf", "cold"]:
            buf = bytearray(sizes[name])
            for off, byte in info["recovered"][name].items():
                buf[off] = byte
            parts.append(bytes(buf))
        if alloc_ptrs:
            parts.append(struct.pack("<3Q", *alloc_ptrs))
        parts.append(struct.pack("<Q", EPOCH))
        parts.append(struct.pack("<16Q", *final_regs))
        path = state_dir / f"case{idx + 1}.bin"
        path.write_bytes(b"".join(parts))
        os.chmod(path, 0o600)
    print(f"preg4: {len(stream)} tokens; {zero_ranges} page-zero ranges and {pages} data pages; {len(emitter.functions)} helper functions")


if __name__ == "__main__":
    main()

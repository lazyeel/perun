#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Transpile the measured 384-byte warm-source producer to pure Rust.

Development oracle only. Two Android lineages must execute the same 23 full
periods and the same final partial period. Unicorn is used only to export
same-process semantic checkpoints after proving every replay PC against the
native stream. Production receives arithmetic and static read-only lookups,
never an Apple image, executable bytes, capture reads or expected output.
"""

import argparse
import os
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_MEM
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
import unicorn.x86_const as x86

from planter_replay import UC_GPR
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
DATA_ADDRESS = 0x7FFFF77FB000
DATA_LEN = 0x5000
SOURCE_ADDRESS = 0x7FFFF78A9380
OUTPUT_LEN = 384
TAIL_LEN = 16
DIRECT_TAIL_LEN = 4
DIRECT_WINDOW_END = OUTPUT_LEN + DIRECT_TAIL_LEN
DIRECT_TAIL_WRITES = (0, 1, 2, 3, 4, 6, 7, 8, 10, 12, 13, 14, 15)
DIRECT_COVERAGE = tuple(range(OUTPUT_LEN)) + tuple(OUTPUT_LEN + index for index in DIRECT_TAIL_WRITES)
SOURCE_STATE_LEN = OUTPUT_LEN + TAIL_LEN
PTM_ADDRESS = 0x55555555E828
PTM_FILE_OFFSET = 0x28
PTM_LEN = 0x180
FRAME_LEN = 0xC00
RW_OFFSETS = (0x2110, 0x2488, 0x25B8, 0x27B0, 0x2828,
              0x2A50, 0x2B00, 0x2C00, 0x2C40, 0x2F68)
RW_WORD_COUNT = len(RW_OFFSETS)
PERIOD_RECORDS = 9511
REC = 152
START_RVA = 0xF9FAB
MODES = {
    "source": dict(
        trace_records=219338, final_record=219335, full_rounds=23,
        final_prefix=582, final_store=0xFA817, final_boundary=0xFA81B,
        trace_name="loop.trace.bin", final_stem="final", ptm_read_len=0x170,
        source_coverage=tuple(range(OUTPUT_LEN)),
    ),
    "direct": dict(
        trace_records=228744, final_record=228743, full_rounds=24,
        final_prefix=479, final_store=0xFA6B9, final_boundary=0xFA6C1,
        trace_name="direct.trace.bin", final_stem="direct", ptm_read_len=0x180,
        source_coverage=DIRECT_COVERAGE,
    ),
}
STATE_LEN = 128 + FRAME_LEN + SOURCE_STATE_LEN


def checkpoint_indices(mode):
    final = MODES[mode]["final_record"]
    return [index * PERIOD_RECORDS for index in range(MODES[mode]["full_rounds"] + 1)] + [final]


def bundle_len(mode):
    size = RW_WORD_COUNT * 8 + PTM_LEN + len(checkpoint_indices(mode)) * STATE_LEN
    return size + (OUTPUT_LEN if mode == "direct" else 0)


def read_trace(path, expected_records):
    data = Path(path).read_bytes()
    if len(data) != expected_records * REC:
        raise ValueError(f"{path}: expected {expected_records} records, got {len(data) // REC}")
    rows = []
    for at in range(0, len(data), REC):
        rows.append((struct.unpack_from("<Q", data, at)[0],
                     struct.unpack_from("<16Q", data, at + 8)))
    return rows


def load_case(spec, mode):
    cfg = MODES[mode]
    final_record = cfg["final_record"]
    name, path = spec.split("=", 1)
    root = Path(path)
    trace = read_trace(root / cfg["trace_name"], cfg["trace_records"])
    if trace[0][0] != LIB_BASE + START_RVA:
        raise ValueError(f"{name}: wrong entry {trace[0][0] - LIB_BASE:#x}")
    if trace[final_record - 1][0] != LIB_BASE + cfg["final_store"]:
        raise ValueError(f"{name}: final-store boundary moved")
    if trace[final_record][0] != LIB_BASE + cfg["final_boundary"]:
        raise ValueError(f"{name}: wrong final checkpoint")
    base = [ip for ip, _ in trace[:PERIOD_RECORDS]]
    for round_index in range(1, cfg["full_rounds"]):
        start = round_index * PERIOD_RECORDS
        if [ip for ip, _ in trace[start:start + PERIOD_RECORDS]] != base:
            raise ValueError(f"{name}: round {round_index} has a different PC period")
    start = cfg["full_rounds"] * PERIOD_RECORDS
    if [ip for ip, _ in trace[start:final_record]] != base[:cfg["final_prefix"]]:
        raise ValueError(f"{name}: final partial round differs from the measured prefix")

    registers = trace[0][1]
    rbp = registers[6]
    stack = (root / "start_stack.bin").read_bytes()
    heap = (root / "start_heap.bin").read_bytes()
    data = (root / "start_ca_rw.bin").read_bytes()
    final_stack = (root / f"{cfg['final_stem']}_stack.bin").read_bytes()
    final_heap = (root / f"{cfg['final_stem']}_heap.bin").read_bytes()
    final_data = (root / f"{cfg['final_stem']}_ca_rw.bin").read_bytes()
    if (len(stack) != STACK_LEN or len(final_stack) != STACK_LEN or
            len(heap) != HEAP_LEN or len(final_heap) != HEAP_LEN or
            len(data) != DATA_LEN or len(final_data) != DATA_LEN):
        raise ValueError(f"{name}: truncated memory state")
    frame_start = rbp - FRAME_LEN
    frame_at = frame_start - STACK_BASE
    source_at = SOURCE_ADDRESS - HEAP_BASE
    frame = stack[frame_at:frame_at + FRAME_LEN]
    expected_frame = final_stack[frame_at:frame_at + FRAME_LEN]
    source = heap[source_at:source_at + OUTPUT_LEN]
    tail = heap[source_at + OUTPUT_LEN:source_at + SOURCE_STATE_LEN]
    expected_source = final_heap[source_at:source_at + OUTPUT_LEN]
    expected_tail = final_heap[source_at + OUTPUT_LEN:source_at + SOURCE_STATE_LEN]
    if (len(frame) != FRAME_LEN or len(expected_frame) != FRAME_LEN or
            len(source) != OUTPUT_LEN or len(expected_source) != OUTPUT_LEN or
            len(tail) != TAIL_LEN or len(expected_tail) != TAIL_LEN):
        raise ValueError(f"{name}: truncated semantic state")
    rw = b"".join(data[offset:offset + 8] for offset in RW_OFFSETS)
    expected_rw = b"".join(final_data[offset:offset + 8] for offset in RW_OFFSETS)
    if len(rw) != RW_WORD_COUNT * 8 or rw != expected_rw:
        raise ValueError(f"{name}: semantic RW words changed or are truncated")
    ptm_file = (root / "finish/ptm.bin").read_bytes()
    ptm = ptm_file[PTM_FILE_OFFSET:PTM_FILE_OFFSET + PTM_LEN]
    if len(ptm) != PTM_LEN:
        raise ValueError(f"{name}: truncated PTM input")
    if (root / "start_ptm16.bin").read_bytes() != ptm[:16]:
        raise ValueError(f"{name}: native PTM prefix differs from the provisioning input")
    expected_direct = None
    if mode == "direct":
        if (root / "source24.bin").read_bytes() != expected_source:
            raise ValueError(f"{name}: the first 384 bytes changed after round 24")
        source_at_cea = (root / "source_at_cea39.bin").read_bytes()
        complete_source = expected_source + expected_tail
        if source_at_cea != complete_source[:DIRECT_WINDOW_END]:
            raise ValueError(f"{name}: required source bytes changed before the copy consumer")
        expected_direct = (root / "direct_at_cea39.bin").read_bytes()
        if expected_direct != complete_source[DIRECT_TAIL_LEN:DIRECT_WINDOW_END]:
            raise ValueError(f"{name}: native direct copy is not source[4..388]")
    return dict(name=name, root=root, mode=mode, trace=trace, registers=registers, rbp=rbp,
                frame=frame, source=source, tail=tail, rw=rw, ptm=ptm,
                expected_registers=trace[final_record][1],
                expected_frame=expected_frame, expected_source=expected_source,
                expected_tail=expected_tail, expected_direct=expected_direct,
                final_record=final_record, ptm_read_len=cfg["ptm_read_len"],
                source_coverage=cfg["source_coverage"])


def decode_and_census(case, image, md, cache):
    static = set()
    data_bytes = set()
    ptm_bytes = set()
    source_writes = set()
    bottom = case["rbp"] - FRAME_LEN
    for index, (ip, registers) in enumerate(case["trace"][:case["final_record"]]):
        if registers[6] != case["rbp"]:
            raise ValueError(f"{case['name']}: RBP changes at record {index}")
        rva = ip - LIB_BASE
        if rva not in cache:
            cache[rva] = next(md.disasm(image[rva:rva + 15], ip, count=1), None)
        ins = cache[rva]
        if ins is None:
            raise ValueError(f"cannot decode {rva:#x}")
        if ins.mnemonic in ("call", "ret") or (ins.mnemonic.startswith("j") and ins.mnemonic != "jmp"):
            raise ValueError(f"unsupported warm-source control flow at {rva:#x}")
        if ins.mnemonic == "lea":
            continue
        for op_index, op in enumerate(ins.operands):
            if op.type != X86_OP_MEM:
                continue
            address = effective_address(ins, registers, op)
            if op.access & 1 and not is_write_only_destination(ins, op_index, op):
                for byte_index in range(op.size):
                    current = (address + byte_index) & 0xFFFFFFFFFFFFFFFF
                    if bottom <= current < case["rbp"]:
                        continue
                    if SOURCE_ADDRESS <= current < SOURCE_ADDRESS + SOURCE_STATE_LEN:
                        raise ValueError(f"{case['name']}: source is read at record {index}")
                    for offset in RW_OFFSETS:
                        if DATA_ADDRESS + offset <= current < DATA_ADDRESS + offset + 8:
                            data_bytes.add(current)
                            break
                    else:
                        if PTM_ADDRESS <= current < PTM_ADDRESS + PTM_LEN:
                            ptm_bytes.add(current)
                            continue
                        rva_read = current - LIB_BASE
                        if RODATA_START <= rva_read < RODATA_END:
                            static.add(rva_read)
                            continue
                        raise ValueError(
                            f"{case['name']}: unclassified read {current:#x} at {rva:#x}, record {index}")
            if op.access & 2:
                for byte_index in range(op.size):
                    current = (address + byte_index) & 0xFFFFFFFFFFFFFFFF
                    if bottom <= current < case["rbp"]:
                        continue
                    if SOURCE_ADDRESS <= current < SOURCE_ADDRESS + SOURCE_STATE_LEN:
                        source_writes.add(current - SOURCE_ADDRESS)
                        continue
                    raise ValueError(
                        f"{case['name']}: unclassified write {current:#x} at {rva:#x}, record {index}")
    expected_data = {DATA_ADDRESS + offset + byte for offset in RW_OFFSETS for byte in range(8)}
    if data_bytes != expected_data:
        raise ValueError(f"{case['name']}: incomplete semantic RW census")
    if ptm_bytes != set(range(PTM_ADDRESS, PTM_ADDRESS + case["ptm_read_len"])):
        raise ValueError(f"{case['name']}: incomplete PTM census")
    if source_writes != set(case["source_coverage"]):
        raise ValueError(f"{case['name']}: source is not completely overwritten")
    return static


def checkpoint(uc, rbp):
    registers = [uc.reg_read(UC_GPR[name]) for name in REGISTER_ORDER]
    return (struct.pack("<16Q", *registers)
            + bytes(uc.mem_read(rbp - FRAME_LEN, FRAME_LEN))
            + bytes(uc.mem_read(SOURCE_ADDRESS, SOURCE_STATE_LEN)))


def replay_checkpoints(case, image):
    """Prove replay PC parity and export same-process semantic checkpoints."""
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(LIB_BASE, HEAP_BASE - LIB_BASE, 7)
    uc.mem_write(LIB_BASE, image)
    uc.mem_map(HEAP_BASE, HEAP_LEN, 7)
    uc.mem_write(HEAP_BASE, (case["root"] / "start_heap.bin").read_bytes())
    uc.mem_map(STACK_BASE, STACK_LEN, 7)
    uc.mem_write(STACK_BASE, (case["root"] / "start_stack.bin").read_bytes())
    uc.mem_write(DATA_ADDRESS, (case["root"] / "start_ca_rw.bin").read_bytes())
    native_page = PTM_ADDRESS & ~0xFFF
    uc.mem_map(native_page, 0x1000, 7)
    uc.mem_write(PTM_ADDRESS, case["ptm"])
    for index, register in enumerate(REGISTER_ORDER):
        uc.reg_write(UC_GPR[register], case["registers"][index])
    start = LIB_BASE + START_RVA
    uc.reg_write(x86.UC_X86_REG_RIP, start)
    final_record = case["final_record"]
    indices = checkpoint_indices(case["mode"])
    wanted = set(indices)
    checkpoints = {}

    def hook(uc, address, size, data):
        index = data["index"]
        if index >= final_record + 1 or address != case["trace"][index][0]:
            uc.emu_stop()
            raise ValueError(f"{case['name']}: replay PC divergence at record {index}")
        if index in wanted:
            checkpoints[index] = checkpoint(uc, case["rbp"])
        data["index"] += 1
        if index == final_record:
            uc.emu_stop()
        return True

    data = {"index": 0}
    uc.hook_add(UC_HOOK_CODE, hook, user_data=data)
    uc.emu_start(start, 0xFFFFFFFFFFFFFFFF, count=final_record + 1)
    if data["index"] != final_record + 1 or set(checkpoints) != wanted:
        raise ValueError(f"{case['name']}: incomplete replay checkpoint chain")
    expected = (struct.pack("<16Q", *case["expected_registers"])
                + case["expected_frame"] + case["expected_source"] + case["expected_tail"])
    if checkpoints[final_record] != expected:
        raise ValueError(f"{case['name']}: replay final semantic state differs from native")
    return [checkpoints[index] for index in indices]


def emit_source(ins):
    if ins.mnemonic == "jmp":
        return ["// measured CFF dispatch; structured Rust supplies the successor"]
    return emit(ins)


def render_body(insns):
    body = []
    for ins in insns:
        body.append("        // %#x: %s %s" % (ins.address - LIB_BASE, ins.mnemonic, ins.op_str))
        body.append("        s.site = 0x%x;" % (ins.address - LIB_BASE))
        body.append("        {")
        body.extend("            " + line for line in emit_source(ins))
        body.append("        }")
    return "\n".join(body)


def render_chunked(insns, stem):
    calls = []
    functions = []
    for index, start in enumerate(range(0, len(insns), 512)):
        name = f"{stem}_{index:03d}"
        calls.append(f"    {name}(s);")
        functions.append(
            "#[allow(clippy::all, unused_parens)]\n"
            f"fn {name}(s: &mut WarmSourceCore) {{\n" +
            render_body(insns[start:start + 512]) + "\n}\n"
        )
    return "\n".join(calls), "\n".join(functions)


TEMPLATE = r'''// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0
//
// GENERATED by tools/transpile_warm_source.py. Regenerate; do not hand-edit.

//! Exact warm-source arithmetic. No Apple machine code, image or capture input.

use crate::warm_source_tables;

pub(crate) const LIB_BASE: u64 = 0x7ffff7679000;
const DATA_ADDRESS: u64 = 0x7ffff77fb000;
const SOURCE_ADDRESS: u64 = 0x7ffff78a9380;
const PTM_ADDRESS: u64 = 0x55555555e828;
pub const FRAME_LEN: usize = 0xc00;
pub const PTM_LEN: usize = 0x180;
pub const OUTPUT_LEN: usize = 384;
pub const TAIL_LEN: usize = 16;
pub const DIRECT_TAIL_LEN: usize = 4;
pub const RW_WORD_COUNT: usize = 10;
pub const FULL_ROUNDS: usize = 23;
pub const DIRECT_FULL_ROUNDS: usize = 24;
const RW_OFFSETS: [u64; RW_WORD_COUNT] = [
    0x2110, 0x2488, 0x25b8, 0x27b0, 0x2828, 0x2a50, 0x2b00, 0x2c00, 0x2c40, 0x2f68,
];

/// Explicit semantic state at the first measured warm-source store.
/// Genesis of this state from earlier End stages is a separate boundary.
#[derive(Clone)]
pub struct WarmSourceState {
    pub registers: [u64; 16],
    pub frame: Vec<u8>,
    pub rw: [u64; RW_WORD_COUNT],
    pub ptm: [u8; PTM_LEN],
    /// Write-only workspace. Native reads no initial byte and overwrites all 384.
    pub source: [u8; OUTPUT_LEN],
    /// Following scratch block; only its first four bytes enter the direct window.
    pub tail: [u8; TAIL_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidWarmSourceFrame;

impl core::fmt::Display for InvalidWarmSourceFrame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "warm-source frame must be exactly {FRAME_LEN} bytes")
    }
}

impl std::error::Error for InvalidWarmSourceFrame {}

impl WarmSourceState {
    pub fn new(
        registers: [u64; 16],
        frame: Vec<u8>,
        rw: [u64; RW_WORD_COUNT],
        ptm: [u8; PTM_LEN],
    ) -> Result<Self, InvalidWarmSourceFrame> {
        if frame.len() != FRAME_LEN {
            return Err(InvalidWarmSourceFrame);
        }
        Ok(Self {
            registers,
            frame,
            rw,
            ptm,
            source: [0; OUTPUT_LEN],
            tail: [0; TAIL_LEN],
        })
    }
}

#[derive(Clone, Default)]
struct Registers {
    rax: u64, rbx: u64, rcx: u64, rdx: u64,
    rsi: u64, rdi: u64, rbp: u64, rsp: u64,
    r8: u64, r9: u64, r10: u64, r11: u64,
    r12: u64, r13: u64, r14: u64, r15: u64,
}

struct WarmSourceCore {
    regs: Registers,
    site: u64,
    zf: bool,
    cf: bool,
    frame: Vec<u8>,
    rw: [u64; RW_WORD_COUNT],
    ptm: [u8; PTM_LEN],
    source: [u8; OUTPUT_LEN],
    tail: [u8; TAIL_LEN],
}

impl WarmSourceCore {
    fn new(state: &WarmSourceState) -> Self {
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
            rw: state.rw,
            ptm: state.ptm,
            source: state.source,
            tail: state.tail,
        }
    }

    fn finish(self, state: &mut WarmSourceState) {
        let r = self.regs;
        state.registers = [
            r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp,
            r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15,
        ];
        state.frame = self.frame;
        state.source = self.source;
        state.tail = self.tail;
    }

    fn read8(&self, address: u64) -> u8 {
        let bottom = self.regs.rbp.wrapping_sub(FRAME_LEN as u64);
        if address >= bottom && address < self.regs.rbp {
            return self.frame[(address - bottom) as usize];
        }
        for (index, offset) in RW_OFFSETS.iter().enumerate() {
            let start = DATA_ADDRESS + offset;
            if (start..start + 8).contains(&address) {
                return self.rw[index].to_le_bytes()[(address - start) as usize];
            }
        }
        if (PTM_ADDRESS..PTM_ADDRESS + PTM_LEN as u64).contains(&address) {
            return self.ptm[(address - PTM_ADDRESS) as usize];
        }
        if let Some(byte) = warm_source_tables::read8(address) {
            return byte;
        }
        panic!("unclassified warm-source read at {address:#x}, site {:#x}", self.site);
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
        if address >= SOURCE_ADDRESS && address + size as u64 <= SOURCE_ADDRESS + OUTPUT_LEN as u64 {
            let offset = (address - SOURCE_ADDRESS) as usize;
            self.source[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        let tail = SOURCE_ADDRESS + OUTPUT_LEN as u64;
        if address >= tail && address + size as u64 <= tail + TAIL_LEN as u64 {
            let offset = (address - tail) as usize;
            self.tail[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        panic!("unclassified warm-source write at {address:#x}, site {:#x}", self.site);
    }
}

#[inline]
fn mask(bits: u32) -> u64 {
    if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 }
}
#[inline] fn alu_add(bits: u32, a: u64, b: u64) -> u64 { a.wrapping_add(b) & mask(bits) }
#[inline] fn alu_sub(bits: u32, a: u64, b: u64) -> u64 { a.wrapping_sub(b) & mask(bits) }
#[inline] fn alu_mul(bits: u32, a: u64, b: u64) -> u64 { a.wrapping_mul(b) & mask(bits) }
#[inline] fn alu_xor(bits: u32, a: u64, b: u64) -> u64 { (a ^ b) & mask(bits) }
#[inline] fn alu_and(bits: u32, a: u64, b: u64) -> u64 { (a & b) & mask(bits) }
#[inline] fn alu_or(bits: u32, a: u64, b: u64) -> u64 { (a | b) & mask(bits) }
#[inline] fn shift_count(bits: u32, count: u64) -> u32 { (count & if bits == 64 { 63 } else { 31 }) as u32 }
#[inline] fn alu_shl(bits: u32, a: u64, b: u64) -> u64 { ((a & mask(bits)) << shift_count(bits, b)) & mask(bits) }
#[inline] fn alu_shr(bits: u32, a: u64, b: u64) -> u64 { (a & mask(bits)) >> shift_count(bits, b) }
#[inline] fn alu_rol(bits: u32, a: u64, b: u64) -> u64 {
    let count = shift_count(bits, b);
    let value = a & mask(bits);
    ((value << count) | (value >> ((bits - count) % bits))) & mask(bits)
}

/// Generate all 384 source bytes, stopping immediately after the measured final store.
pub fn generate_warm_source(state: &mut WarmSourceState) -> [u8; OUTPUT_LEN] {
    let mut core = WarmSourceCore::new(state);
    for _ in 0..FULL_ROUNDS {
        round_core(&mut core);
    }
    final_core(&mut core);
    core.finish(state);
    state.source
}

/// Generate the warm direct-copy window, stopping after the last required tail store.
pub fn generate_warm_direct_copy(state: &mut WarmSourceState) -> [u8; OUTPUT_LEN] {
    let mut core = WarmSourceCore::new(state);
    for _ in 0..DIRECT_FULL_ROUNDS {
        round_core(&mut core);
    }
    direct_prefix_core(&mut core);
    core.finish(state);
    let mut output = [0u8; OUTPUT_LEN];
    output[..OUTPUT_LEN - DIRECT_TAIL_LEN].copy_from_slice(&state.source[DIRECT_TAIL_LEN..]);
    output[OUTPUT_LEN - DIRECT_TAIL_LEN..].copy_from_slice(&state.tail[..DIRECT_TAIL_LEN]);
    output
}

#[cfg(test)]
pub(crate) fn round_for_test(state: &mut WarmSourceState) {
    let mut core = WarmSourceCore::new(state);
    round_core(&mut core);
    core.finish(state);
}

#[cfg(test)]
pub(crate) fn final_round_for_test(state: &mut WarmSourceState) {
    let mut core = WarmSourceCore::new(state);
    final_core(&mut core);
    core.finish(state);
}

#[cfg(test)]
pub(crate) fn direct_prefix_for_test(state: &mut WarmSourceState) {
    let mut core = WarmSourceCore::new(state);
    direct_prefix_core(&mut core);
    core.finish(state);
}

#[allow(clippy::all, unused_parens)]
fn round_core(s: &mut WarmSourceCore) {
{{ROUND_CALLS}}
}

#[allow(clippy::all, unused_parens)]
fn final_core(s: &mut WarmSourceCore) {
{{FINAL_CALLS}}
}

#[allow(clippy::all, unused_parens)]
fn direct_prefix_core(s: &mut WarmSourceCore) {
{{DIRECT_CALLS}}
}
'''


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--case1", required=True, help="name=case-dir")
    ap.add_argument("--case2", required=True, help="name=case-dir")
    ap.add_argument("--image", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--state-dir", required=True)
    ap.add_argument("--mode", choices=sorted(MODES), default="source")
    args = ap.parse_args()
    cases = [load_case(spec, args.mode) for spec in (args.case1, args.case2)]
    end = MODES[args.mode]["final_record"] + 1
    if [ip for ip, _ in cases[0]["trace"][:end]] != [ip for ip, _ in cases[1]["trace"][:end]]:
        raise ValueError("independent inputs execute different warm-source PCs")
    image = Path(args.image).read_bytes()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    cache = {}
    static = decode_and_census(cases[0], image, md, cache)
    static |= decode_and_census(cases[1], image, md, cache)
    insns = [cache[ip - LIB_BASE] for ip, _ in cases[0]["trace"][:PERIOD_RECORDS]]
    audit_flags(insns)
    for ins in insns:
        if ins.mnemonic != "jmp":
            emit(ins)
    tables, zero_ranges, pages = tables_rust(image, static)
    tables = tables.replace("super::end_tag_round_core::LIB_BASE", "super::warm_source_core::LIB_BASE")
    tables = tables.replace("GENERATED by tools/transpile_end_tag.py", "GENERATED by tools/transpile_warm_source.py")
    tables = tables.replace("End tag-round arithmetic core", "warm-source arithmetic core")
    out_dir = Path(args.out_dir)
    (out_dir / "warm_source_tables.rs").write_text(tables)
    round_calls, round_chunks = render_chunked(insns, "round_chunk")
    final_calls, final_chunks = render_chunked(insns[:MODES["source"]["final_prefix"]], "final_chunk")
    direct_calls, direct_chunks = render_chunked(insns[:MODES["direct"]["final_prefix"]], "direct_chunk")
    text = (TEMPLATE.replace("{{ROUND_CALLS}}", round_calls)
            .replace("{{FINAL_CALLS}}", final_calls)
            .replace("{{DIRECT_CALLS}}", direct_calls))
    (out_dir / "warm_source_core.rs").write_text(text + round_chunks + final_chunks + direct_chunks)

    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    for case in cases:
        checkpoints = replay_checkpoints(case, image)
        blob = case["rw"] + case["ptm"] + b"".join(checkpoints)
        if args.mode == "direct":
            blob += case["expected_direct"]
        if len(blob) != bundle_len(args.mode):
            raise ValueError(f"{case['name']}: wrong checkpoint bundle length")
        path = state_dir / (case["name"] + ".bin")
        path.write_bytes(blob)
        os.chmod(path, 0o600)
    cfg = MODES[args.mode]
    print(f"transpiled {PERIOD_RECORDS} instructions x{cfg['full_rounds']} + {cfg['final_prefix']}; "
          f"{len(checkpoint_indices(args.mode))} checkpoints x2; {zero_ranges} page-zero ranges and {pages} data pages")


if __name__ == "__main__":
    main()

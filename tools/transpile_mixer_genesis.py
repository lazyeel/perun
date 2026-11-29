#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Transpile measured planter-tail-to-mixer circuits to pure Rust.

Development oracle only. Two same-process ptrace streams provide exact PC and
semantic checkpoint boundaries. Initial/final states stay in private
caller-selected directories. Production receives arithmetic and static
non-executable lookup data, never an Apple image, capture read or subprocess.
"""
import argparse
from array import array
import os
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_MEM

from planter_replay import LIB_BASE
from transpile_end_middle import render_chunked
from transpile_end_tag import (
    REC, TREC, RODATA_START, RODATA_END, effective_address,
    is_write_only_destination, tables_rust,
)
from transpile_mixer import emit_mixer
from transpile_planter import audit_flags

TRACE_RECORDS = 401312
PLANTER_TAIL_RECORD = 171016
FIRST_READ_RECORD = 401311
START_RVA = 0xDD511
PLANTER_TAIL_RVA = 0xE26DE
FIRST_READ_RVA = 0xE6B54
FRAME_LEN = 0x6000
STACK_SEED_BASE = 0x7FFFFFFEF000
STACK_DUMP_LEN = 0x10000
HEAP_SEED_BASE = 0x7FFFF77FF000
HEAP_DUMP_LEN = 0x201000
HEAP_BASE = 0x7FFFF78A22A0
HEAP_LEN = 0xB0
MIXER_HEAP_OFFSET = 0x10
DEPOT_BASE = 0x7FFFF780F300
DEPOT_LEN = 192
DATA_ADDRESS = 0x7FFFF77FB000
DATA_LEN = 0x5000
STAGES = {
    "prefix": (0, 130, 1),
    "loop759": (130, 120811, 159),
    "bridge": (120811, 121392, 1),
    "loop415": (121392, 227632, 256),
    # The final record is the first mixer instruction, not part of genesis.
    "tail": (227632, 230294, 1),
}
CHECKPOINT_FILES = {
    0: "prefix",
    130: "loop759",
    120811: "bridge",
    121392: "loop415",
    227632: "tail",
    230294: "expected",
}
STATE_LEN = 128 + FRAME_LEN + HEAP_LEN + DEPOT_LEN + DATA_LEN


def stage_at(index):
    for name, (start, end, _) in STAGES.items():
        if start <= index < end:
            return name
    raise ValueError(f"record {index} is outside measured stages")


def decode_one(md, code, address):
    stream = md.disasm(code, address, count=1)
    try:
        return next(stream, None)
    finally:
        stream.close()


def trace_record(path, index):
    with Path(path).open("rb") as handle:
        handle.seek(index * REC)
        data = handle.read(TREC)
    if len(data) != TREC:
        raise ValueError(f"{path}: missing record {index}")
    return struct.unpack_from("<Q", data)[0], struct.unpack_from("<16Q", data, 8)


def trace_rows(path, start, end):
    with Path(path).open("rb") as handle:
        handle.seek(start * REC)
        for index in range(start, end):
            header = handle.read(TREC)
            if len(header) != TREC:
                raise ValueError(f"{path}: truncated record {index}")
            yield (index, struct.unpack_from("<Q", header)[0],
                   struct.unpack_from("<16Q", header, 8))
            handle.seek(REC - TREC, 1)


class Decoder:
    def __init__(self, image):
        self.image = image
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True
        self.cache = {}

    def at(self, ip):
        rva = ip - LIB_BASE
        if rva not in self.cache:
            if not 0 <= rva < len(self.image):
                raise ValueError(f"instruction outside the development image: {rva:#x}")
            ins = decode_one(self.md, self.image[rva:rva + 15], ip)
            if ins is None:
                raise ValueError(f"cannot decode {rva:#x}")
            if (ins.mnemonic in ("call", "ret") or
                    (ins.mnemonic.startswith("j") and ins.mnemonic != "jmp")):
                raise ValueError(f"unsupported mixer-genesis control flow at {rva:#x}")
            self.cache[rva] = ins
        return self.cache[rva]


def memory_window(data, base, address, length, label):
    offset = address - base
    if len(data) == 0 or offset < 0 or offset + length > len(data):
        raise ValueError(f"truncated {label} semantic state")
    return data[offset:offset + length]


def load_checkpoints(name, root):
    trace = root / "mixer.trace.bin"
    if trace.stat().st_size != TRACE_RECORDS * REC:
        raise ValueError(f"{name}: expected {TRACE_RECORDS} trace records")
    if trace_record(trace, 0)[0] != LIB_BASE + START_RVA:
        raise ValueError(f"{name}: wrong trace entry")
    if trace_record(trace, PLANTER_TAIL_RECORD)[0] != LIB_BASE + PLANTER_TAIL_RVA:
        raise ValueError(f"{name}: wrong planter-tail boundary")
    checkpoints = {}
    for boundary, label in CHECKPOINT_FILES.items():
        ip, registers = trace_record(trace, PLANTER_TAIL_RECORD + 1 + boundary)
        if boundary == 230294 and ip != LIB_BASE + FIRST_READ_RVA:
            raise ValueError(f"{name}: final checkpoint is not the first mixer read")
        rbp = registers[6]
        stack = (root / f"{label}_stack.bin").read_bytes()
        heap_file = (root / f"{label}_heap.bin").read_bytes()
        data = (root / f"{label}_ca_rw.bin").read_bytes()
        if len(stack) != STACK_DUMP_LEN or len(heap_file) != HEAP_DUMP_LEN or len(data) != DATA_LEN:
            raise ValueError(f"{name}: truncated {label} checkpoint files")
        frame = memory_window(stack, STACK_SEED_BASE, rbp - 0x5000, FRAME_LEN,
                              f"{name}/{label} frame")
        heap = memory_window(heap_file, HEAP_SEED_BASE, HEAP_BASE, HEAP_LEN,
                             f"{name}/{label} heap")
        depot = memory_window(heap_file, HEAP_SEED_BASE, DEPOT_BASE, DEPOT_LEN,
                              f"{name}/{label} depot")
        blob = struct.pack("<16Q", *registers) + frame + heap + depot + data
        if len(blob) != STATE_LEN:
            raise ValueError(f"{name}: wrong semantic-state length")
        checkpoints[boundary] = blob
    return checkpoints


def census_case(spec, decoder):
    name, path = spec.split("=", 1)
    root = Path(path)
    trace = root / "mixer.trace.bin"
    checkpoints = load_checkpoints(name, root)
    pcs = array("Q")
    cores = {stage: [] for stage in STAGES}
    periods = {stage: [] for stage in STAGES}
    static = {stage: set() for stage in STAGES}
    first_suffix_record = PLANTER_TAIL_RECORD + 1
    for file_index, ip, registers in trace_rows(trace, first_suffix_record, TRACE_RECORDS):
        suffix_index = file_index - first_suffix_record
        pcs.append(ip)
        if suffix_index == 230294:
            if ip != LIB_BASE + FIRST_READ_RVA:
                raise ValueError(f"{name}: wrong final mixer-read record")
            continue
        stage = stage_at(suffix_index)
        start, end, iterations = STAGES[stage]
        period = (end - start) // iterations
        relative = suffix_index - start
        ins = decoder.at(ip)
        if relative < period:
            periods[stage].append(ip)
            cores[stage].append(ins)
        elif ip != periods[stage][relative % period]:
            raise ValueError(f"{name}: {stage} PC period differs at suffix record {suffix_index}")
        if ins.mnemonic == "lea":
            continue
        rbp = registers[6]
        for op_index, op in enumerate(ins.operands):
            if op.type != X86_OP_MEM or not (op.access & 1):
                continue
            if is_write_only_destination(ins, op_index, op):
                continue
            address_value = effective_address(ins, registers, op)
            for byte_index in range(op.size):
                current = (address_value + byte_index) & 0xFFFFFFFFFFFFFFFF
                if rbp - 0x5000 <= current < rbp + 0x1000:
                    continue
                if HEAP_BASE <= current < HEAP_BASE + HEAP_LEN:
                    continue
                if DEPOT_BASE <= current < DEPOT_BASE + DEPOT_LEN:
                    continue
                if DATA_ADDRESS <= current < DATA_ADDRESS + DATA_LEN:
                    continue
                rva_read = current - LIB_BASE
                if RODATA_START <= rva_read < RODATA_END:
                    static[stage].add(rva_read)
                    continue
                rva = ip - LIB_BASE
                raise ValueError(
                    f"{name}: unclassified mixer-genesis read at {current:#x}, site {rva:#x}")
    if len(pcs) != 230295:
        raise ValueError(f"{name}: unexpected suffix length {len(pcs)}")
    for stage, (start, end, iterations) in STAGES.items():
        period = (end - start) // iterations
        if len(cores[stage]) != period or len(periods[stage]) != period:
            raise ValueError(f"{name}: incomplete {stage} circuit")
    cpim = (root / "cap/cpim.bin").read_bytes()
    if len(cpim) != 0x114:
        raise ValueError(f"{name}: missing 276-byte private reference CPIM")
    return dict(name=name, pcs=pcs, checkpoints=checkpoints, cores=cores, static=static, cpim=cpim)


TEMPLATE = r'''// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0
//
// GENERATED by tools/transpile_mixer_genesis.py. Regenerate; do not hand-edit.

//! Exact measured mixer-genesis circuit. No Apple image or capture input.

use crate::mixer_genesis::{MixerGenesisState, DEPOT_LEN, FRAME_LEN, HEAP_LEN, DATA_LEN};
use crate::{{TABLE}};

pub(crate) const LIB_BASE: u64 = 0x7ffff7679000;
const HEAP_BASE: u64 = 0x7ffff78a22a0;
const DEPOT_BASE: u64 = 0x7ffff780f300;
const DATA_ADDRESS: u64 = 0x7ffff77fb000;

#[derive(Clone, Default)]
struct Registers {
    rax: u64, rbx: u64, rcx: u64, rdx: u64,
    rsi: u64, rdi: u64, rbp: u64, rsp: u64,
    r8: u64, r9: u64, r10: u64, r11: u64,
    r12: u64, r13: u64, r14: u64, r15: u64,
}

struct MixerGenesisCore {
    regs: Registers,
    site: u64,
    zf: bool,
    cf: bool,
    frame: Vec<u8>,
    heap: [u8; HEAP_LEN],
    depot: [u8; DEPOT_LEN],
    data: [u8; DATA_LEN],
}

impl MixerGenesisCore {
    fn new(state: &MixerGenesisState) -> Self {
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
            depot: state.depot,
            data: state.data,
        }
    }

    fn finish(self, state: &mut MixerGenesisState) {
        let r = self.regs;
        state.registers = [
            r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp,
            r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15,
        ];
        state.frame = self.frame;
        state.heap = self.heap;
        state.depot = self.depot;
        state.data = self.data;
    }

    fn read8(&self, address: u64) -> u8 {
        let bottom = self.regs.rbp.wrapping_sub(0x5000);
        if address >= bottom && address < bottom + FRAME_LEN as u64 {
            return self.frame[(address - bottom) as usize];
        }
        if (HEAP_BASE..HEAP_BASE + HEAP_LEN as u64).contains(&address) {
            return self.heap[(address - HEAP_BASE) as usize];
        }
        if (DEPOT_BASE..DEPOT_BASE + DEPOT_LEN as u64).contains(&address) {
            return self.depot[(address - DEPOT_BASE) as usize];
        }
        if (DATA_ADDRESS..DATA_ADDRESS + DATA_LEN as u64).contains(&address) {
            return self.data[(address - DATA_ADDRESS) as usize];
        }
        if let Some(byte) = {{TABLE}}::read8(address) {
            return byte;
        }
        panic!("unclassified mixer-genesis read at {address:#x}, site {:#x}", self.site);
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
        if address >= HEAP_BASE && address + size as u64 <= HEAP_BASE + HEAP_LEN as u64 {
            let offset = (address - HEAP_BASE) as usize;
            self.heap[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        if address >= DEPOT_BASE && address + size as u64 <= DEPOT_BASE + DEPOT_LEN as u64 {
            let offset = (address - DEPOT_BASE) as usize;
            self.depot[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
            return;
        }
        panic!("unclassified mixer-genesis write at {address:#x}");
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
    let count = shift_count(bits, b) % bits;
    let value = a & mask(bits);
    if count == 0 { value } else { ((value << count) | (value >> (bits - count))) & mask(bits) }
}
#[inline] fn alu_ror(bits: u32, a: u64, b: u64) -> u64 {
    let count = shift_count(bits, b) % bits;
    let value = a & mask(bits);
    if count == 0 { value } else { ((value >> count) | (value << (bits - count))) & mask(bits) }
}

pub fn {{FUNCTION}}(state: &mut MixerGenesisState) {
    let mut core = MixerGenesisCore::new(state);
{{LOOP}}
    core.finish(state);
}

#[allow(clippy::all, unused_parens)]
fn block_core(s: &mut MixerGenesisCore) {
{{BODY}}
}
'''


def remove_helper(text, helper):
    lines = text.split("\n")
    output = []
    index = 0
    marker = f"#[inline] fn {helper}("
    while index < len(lines):
        line = lines[index]
        if not line.startswith(marker):
            output.append(line)
            index += 1
            continue
        depth = line.count("{") - line.count("}")
        index += 1
        while index < len(lines) and depth > 0:
            depth += lines[index].count("{") - lines[index].count("}")
            index += 1
        if depth != 0:
            raise ValueError(f"unbalanced generated helper {helper}")
    return "\n".join(output)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--case1", required=True, help="name=case-dir")
    ap.add_argument("--case2", required=True, help="name=case-dir")
    ap.add_argument("--image", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--state-dir", required=True)
    ap.add_argument("--stage", choices=[*STAGES, "all"], default="all")
    args = ap.parse_args()
    decoder = Decoder(Path(args.image).read_bytes())
    cases = [census_case(spec, decoder) for spec in (args.case1, args.case2)]
    if cases[0]["pcs"] != cases[1]["pcs"]:
        first = next((index for index, pair in enumerate(zip(cases[0]["pcs"], cases[1]["pcs"]))
                      if pair[0] != pair[1]), None)
        raise ValueError(f"independent inputs execute different mixer-genesis PCs at {first}")
    selected = STAGES if args.stage == "all" else {args.stage: STAGES[args.stage]}
    out_dir = Path(args.out_dir)
    for stage, (start, end, iterations) in selected.items():
        insns = cases[0]["cores"][stage]
        static = cases[0]["static"][stage] | cases[1]["static"][stage]
        audit_flags(insns)
        for ins in insns:
            emit_mixer(ins)
        table_name = f"mixer_{stage}_tables"
        tables, zero_ranges, pages = tables_rust(decoder.image, static)
        tables = tables.replace("super::end_tag_round_core::LIB_BASE",
                                f"super::mixer_{stage}_core::LIB_BASE")
        tables = tables.replace("End tag-round arithmetic core", "mixer-genesis arithmetic core")
        (out_dir / f"{table_name}.rs").write_text(tables)
        loop = ("    block_core(&mut core);" if iterations == 1 else
                f"    for _ in 0..{iterations} {{\n        block_core(&mut core);\n    }}")
        text = TEMPLATE.replace("{{TABLE}}", table_name)
        text = text.replace("{{FUNCTION}}", f"transform_{stage}")
        text = text.replace("{{LOOP}}", loop)
        calls, chunks = render_chunked(insns, "MixerGenesisCore")
        text = text.replace("{{BODY}}", calls)
        used = {ins.mnemonic for ins in insns}
        for helper, mnemonic in [("alu_or", "or"), ("alu_mul", "imul"),
                                 ("alu_add", "add"), ("alu_sub", "sub"),
                                 ("alu_xor", "xor"), ("alu_and", "and")]:
            if mnemonic not in used:
                text = remove_helper(text, helper)
        for helper, mnemonic in [("alu_shl", "shl"), ("alu_shr", "shr"),
                                 ("alu_rol", "rol"), ("alu_ror", "ror")]:
            if mnemonic not in used:
                text = remove_helper(text, helper)
        if not used.intersection({"rol", "ror", "shl", "shr"}):
            text = remove_helper(text, "shift_count")
        (out_dir / f"mixer_{stage}_core.rs").write_text(text + chunks)
        print(f"{stage}: transpiled {len(insns)} instructions x{iterations}, "
              f"{zero_ranges} page-zero ranges and {pages} data pages")

    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    for case_name, case in zip(("case1", "case2"), cases):
        blob = b"".join(case["checkpoints"][boundary] for boundary in CHECKPOINT_FILES)
        path = state_dir / f"{case_name}.bin"
        path.write_bytes(blob)
        os.chmod(path, 0o600)
        cpim_path = state_dir / f"{case_name}.cpim.bin"
        cpim_path.write_bytes(case["cpim"])
        os.chmod(cpim_path, 0o600)
    print(f"semantic checkpoints: 2 cases x {len(CHECKPOINT_FILES)} same-process states")


if __name__ == "__main__":
    main()

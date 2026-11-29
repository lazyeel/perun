#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Measure initial dynamic reads in the post-planter mixer-genesis suffix.

Development oracle only. Reports region offsets, sizes and counters, never raw
semantic bytes. A byte is initial only when the measured suffix reads it before
any measured write to that address.
"""
import argparse
from collections import defaultdict
from pathlib import Path

from capstone.x86_const import X86_OP_MEM

from transpile_end_tag import (
    RODATA_START, RODATA_END, effective_address, is_write_only_destination,
)
from transpile_mixer_genesis import (
    DATA_ADDRESS, DATA_LEN, DEPOT_BASE, DEPOT_LEN, FIRST_READ_RVA, FRAME_LEN,
    HEAP_BASE, HEAP_LEN, LIB_BASE, PLANTER_TAIL_RECORD, TRACE_RECORDS,
    Decoder, stage_at, trace_record, trace_rows,
)

PLANTER_FRAME_OFFSET = 0xB60
PLANTER_REGIONS = {
    "schedule": (0x18D0, 0xF0),
    "extra_c50": (0x0C50, 0x100),
    "fam1": (0x0D60, 0x100),
    "extra1280": (0x1280, 0x100),
    "fam4": (0x1390, 0x100),
    "fam2": (0x1A00, 0x100),
    "fifth": (0x1F30, 0x100),
    "fam3": (0x2460, 0x100),
}


def ranges(values):
    values = sorted(values)
    if not values:
        return []
    output = []
    start = previous = values[0]
    for value in values[1:]:
        if value != previous + 1:
            output.append((start, previous - start + 1))
            start = value
        previous = value
    output.append((start, previous - start + 1))
    return output


def region(address, rbp):
    bottom = rbp - 0x5000
    if bottom <= address < bottom + FRAME_LEN:
        return "frame"
    if HEAP_BASE <= address < HEAP_BASE + HEAP_LEN:
        return "heap"
    if DEPOT_BASE <= address < DEPOT_BASE + DEPOT_LEN:
        return "depot"
    if DATA_ADDRESS <= address < DATA_ADDRESS + DATA_LEN:
        return "data"
    rva = address - LIB_BASE
    if RODATA_START <= rva < RODATA_END:
        return "static"
    raise ValueError(f"unclassified address {address:#x}")


def offset(address, name, rbp):
    if name == "frame":
        return address - (rbp - 0x5000)
    if name == "heap":
        return address - HEAP_BASE
    if name == "depot":
        return address - DEPOT_BASE
    if name == "data":
        return address - DATA_ADDRESS
    raise ValueError(name)


def frame_category(value):
    if not PLANTER_FRAME_OFFSET <= value < PLANTER_FRAME_OFFSET + 0x2700:
        return "frame_outside_planter"
    planter = value - PLANTER_FRAME_OFFSET
    for name, (start, length) in PLANTER_REGIONS.items():
        if start <= planter < start + length:
            return name
    return "planter_other"


def measure(spec, decoder):
    name, path = spec.split("=", 1)
    trace = Path(path) / "mixer.trace.bin"
    first = PLANTER_TAIL_RECORD + 1
    initial_rbp = trace_record(trace, first)[1][6]
    initial = defaultdict(set)
    initial_stage = {}
    written = defaultdict(set)
    for file_index, ip, registers in trace_rows(trace, first, TRACE_RECORDS):
        suffix = file_index - first
        if suffix == 230294:
            if ip != LIB_BASE + FIRST_READ_RVA:
                raise ValueError(f"{name}: wrong final record")
            continue
        stage = stage_at(suffix)
        ins = decoder.at(ip)
        if ins.mnemonic == "lea":
            continue
        rbp = registers[6]
        operands = []
        for op_index, op in enumerate(ins.operands):
            if op.type != X86_OP_MEM:
                continue
            address = effective_address(ins, registers, op)
            operands.append((op_index, op, address))
        for op_index, op, address in operands:
            if not (op.access & 1) or is_write_only_destination(ins, op_index, op):
                continue
            for byte_index in range(op.size):
                current = (address + byte_index) & 0xFFFFFFFFFFFFFFFF
                region_name = region(current, rbp)
                if region_name == "static" or current in written[region_name]:
                    continue
                initial[region_name].add(current)
                initial_stage.setdefault(current, stage)
        for op_index, op, address in operands:
            if not (op.access & 2):
                continue
            for byte_index in range(op.size):
                current = (address + byte_index) & 0xFFFFFFFFFFFFFFFF
                region_name = region(current, rbp)
                if region_name == "static":
                    raise ValueError(f"{name}: write to static lookup data")
                written[region_name].add(current)
    result = {}
    for region_name in ("frame", "heap", "depot", "data"):
        values = {offset(address, region_name, initial_rbp) for address in initial[region_name]}
        result[region_name] = values
        print(f"{name}/{region_name}: initial_bytes={len(values)} written_bytes={len(written[region_name])}")
        print("  initial_ranges", " ".join(f"{start:#x}+{length:#x}" for start, length in ranges(values)))
        if region_name == "frame":
            categories = defaultdict(int)
            for value in values:
                categories[frame_category(value)] += 1
            print("  categories", dict(sorted(categories.items())))
            stages = defaultdict(int)
            for address in initial[region_name]:
                stages[initial_stage[address]] += 1
            print("  first_read_stages", dict(sorted(stages.items())))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case1", required=True, help="name=case-dir")
    parser.add_argument("--case2", required=True, help="name=case-dir")
    parser.add_argument("--image", required=True)
    args = parser.parse_args()
    decoder = Decoder(Path(args.image).read_bytes())
    first = measure(args.case1, decoder)
    second = measure(args.case2, decoder)
    for region_name in first:
        print(f"compare/{region_name}: initial_address_offsets_equal={first[region_name] == second[region_name]} "
              f"union_bytes={len(first[region_name] | second[region_name])}")


if __name__ == "__main__":
    main()

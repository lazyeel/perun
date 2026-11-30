#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Pack and compare pre-planter identity/epoch attribution snapshots.

Development only. Reports changed offsets, counters and hashes, never raw
identity, SPIM, CPIM, register or state bytes.
"""
import argparse
import hashlib
import os
from pathlib import Path
import struct

FRAME_LEN = 0x6000
HEAP_LEN = 0xB0
DATA_LEN = 0x5000
CPIM_LEN = 0x114
PACKED_LEN = 128 + FRAME_LEN + HEAP_LEN + DATA_LEN + CPIM_LEN
FRAME_INPUT_RANGES = [
    (0xB30, 0x10), (0x17B0, 0x100), (0x1DE0, 0x100), (0x2430, 0xB0),
    (0x2A90, 0x100), (0x34E0, 0x100), (0x3E28, 8), (0x41D0, 8),
    (0x4200, 8), (0x4890, 4), (0x49B0, 8), (0x4DF8, 8),
    (0x4E80, 8), (0x4FD0, 8),
]
DATA_QWORDS = [
    0x2128, 0x21C8, 0x21F8, 0x2428, 0x2490, 0x26D8,
    0x2768, 0x27C0, 0x2930, 0x2C30, 0x2EF0, 0x2F20,
]
REGISTER_NAMES = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
]
CPIM_REGIONS = {
    "session": (4, 20),
    "bodyA_0_40": (0x18, 0x58),
    "bodyA_40_80": (0x58, 0x98),
    "bodyA_80_a0": (0x98, 0xB8),
    "digest": (0xB8, 0xD8),
    "bodyB": (0xD8, 0x114),
}


def pack(case, output):
    with (case / "pre.trace.bin").open("rb") as handle:
        header = handle.read(152)
    if len(header) != 152:
        raise ValueError(f"{case}: missing pre-planter record")
    registers = struct.unpack_from("<16Q", header, 8)
    rbp = registers[6]
    stack = (case / "pre_stack.bin").read_bytes()
    heap_file = (case / "pre_heap.bin").read_bytes()
    data = (case / "pre_ca_rw.bin").read_bytes()
    cpim = (case / "cap/cpim.bin").read_bytes()
    frame_at = rbp - 0x5000 - 0x7FFFFFFEF000
    heap_at = 0x7FFFF78A22A0 - 0x7FFFF77FF000
    frame = stack[frame_at:frame_at + FRAME_LEN]
    heap = heap_file[heap_at:heap_at + HEAP_LEN]
    if len(frame) != FRAME_LEN or len(heap) != HEAP_LEN or len(data) != DATA_LEN or len(cpim) != CPIM_LEN:
        raise ValueError(f"{case}: truncated attribution input")
    blob = header[8:136] + frame + heap + data + cpim
    if len(blob) != PACKED_LEN:
        raise ValueError("wrong packed length")
    output.write_bytes(blob)
    os.chmod(output, 0o600)
    print(f"{case.name}: snapshot_bytes={len(blob)}")


def load(path):
    blob = path.read_bytes()
    if len(blob) != PACKED_LEN:
        raise ValueError(f"{path}: expected {PACKED_LEN} bytes")
    heap_at = 128 + FRAME_LEN
    data_at = heap_at + HEAP_LEN
    return (
        blob[:128], blob[128:heap_at], blob[heap_at:data_at],
        blob[data_at:data_at + DATA_LEN], blob[-CPIM_LEN:],
    )


def ranges(values):
    output = []
    for value in values:
        if not output or value != output[-1][-1] + 1:
            output.append([value])
        else:
            output[-1].append(value)
    return [(hex(row[0]), hex(row[-1])) for row in output]


def compare(base_path, variant_path):
    base = load(base_path)
    variant = load(variant_path)
    print(f"compare/{base_path.stem}/{variant_path.stem}")
    changed_registers = [
        name for index, name in enumerate(REGISTER_NAMES)
        if base[0][index * 8:(index + 1) * 8] != variant[0][index * 8:(index + 1) * 8]
    ]
    print(" changed_registers", changed_registers)
    for offset, length in FRAME_INPUT_RANGES:
        differences = [index for index in range(length) if base[1][offset + index] != variant[1][offset + index]]
        if differences:
            print(f" frame {offset:#x}+{length:#x} changed={len(differences)} offsets={ranges(differences)}")
    heap_differences = [index for index in range(0xA0) if base[2][index] != variant[2][index]]
    print(" heap_initial_changed", len(heap_differences), "offsets", ranges(heap_differences))
    data_differences = [offset for offset in DATA_QWORDS if base[3][offset:offset + 8] != variant[3][offset:offset + 8]]
    print(" data_qwords_changed", [hex(offset) for offset in data_differences])
    for label, (start, end) in CPIM_REGIONS.items():
        left = base[4][start:end]
        right = variant[4][start:end]
        print(
            f" {label} changed={sum(a != b for a, b in zip(left, right))} "
            f"base_sha={hashlib.sha256(left).hexdigest()[:10]} "
            f"variant_sha={hashlib.sha256(right).hexdigest()[:10]}"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    pack_parser = subparsers.add_parser("pack")
    pack_parser.add_argument("--case", type=Path, required=True)
    pack_parser.add_argument("--out", type=Path, required=True)
    compare_parser = subparsers.add_parser("compare")
    compare_parser.add_argument("--base", type=Path, required=True)
    compare_parser.add_argument("--variant", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "pack":
        pack(args.case, args.out)
    else:
        compare(args.base, args.variant)


if __name__ == "__main__":
    main()

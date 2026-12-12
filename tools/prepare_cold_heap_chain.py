#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Prepare private same-process cold-heap and mixer-chain differential states.

The pre-planter heap is deliberately zeroed in the input state. The native heap
is exported separately as an expected-only oracle. Development tool: raw SPIM,
CPIM, registers and semantic states are written 0600 below a 0700 directory.
"""

import argparse
import hashlib
import os
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

from transpile_cold_stages import input_addresses

REC = 152
LIB_BASE = 0x7FFFF7679000
STACK_BASE = 0x7FFFFFFEF000
STACK_LEN = 0x10000
HEAP_BASE = 0x7FFFF77FF000
HEAP_DUMP_LEN = 0x201000
HIGH_ADDRESS = 0x7FFFF78C8000
HIGH_LEN = 0x4000
DATA_ADDRESS = 0x7FFFF77FB000
DATA_LEN = 0x5000
COLD_ADDRESS = 0x7FFFF78A22A0
COLD_LEN = 0xB0
DEPOT_ADDRESS = 0x7FFFF780F300
DEPOT_LEN = 192

PC_A = LIB_BASE + 0x1402FE
PC_B = LIB_BASE + 0x140C66
PC_C = LIB_BASE + 0x148936
PC_D4 = LIB_BASE + 0xCD4CF
PC_60 = LIB_BASE + 0xCDDF5
PC_F8 = LIB_BASE + 0xCFF1A
PC_PRE = LIB_BASE + 0xDD511
PC_POST = LIB_BASE + 0xE26E1
PC_FINAL = LIB_BASE + 0xE6B54
TARGETS = {
    "source32a": (PC_A, 1),
    "source32b": (PC_B, 1),
    "source32c": (PC_C, 1),
    "source32c_middle": (PC_C, 2),
    "d4": (PC_D4, 1),
    "source60": (PC_60, 1),
    "f8": (PC_F8, 1),
    "pre": (PC_PRE, 1),
    "post": (PC_POST, 1),
    "final": (PC_FINAL, 1),
}
WATCH = {pc for pc, _ in TARGETS.values()}


class TraceMetadata:
    def __init__(self, name):
        self.name = name
        self.seen = {pc: 0 for pc in WATCH}
        self.found = {}
        self.d4_rows = []

    def observe(self, index, record):
        ip = struct.unpack_from("<Q", record)[0]
        registers = struct.unpack_from("<16Q", record, 8)
        if ip in WATCH:
            self.seen[ip] += 1
            for name, (pc, occurrence) in TARGETS.items():
                if ip == pc and self.seen[ip] == occurrence:
                    if name in self.found:
                        raise ValueError(f"{self.name}: duplicate checkpoint {name}")
                    self.found[name] = (index, registers)
        d4 = self.found.get("d4")
        if d4 and d4[0] <= index < d4[0] + 226:
            self.d4_rows.append((ip, registers))

    def finish(self, record_count):
        missing = sorted(set(TARGETS) - set(self.found))
        if missing:
            raise ValueError(f"{self.name}: missing checkpoints {missing}")
        if len(self.d4_rows) != 226:
            raise ValueError(f"{self.name}: incomplete D4 window")
        if self.found["source32c_middle"][0] != self.found["source32c"][0] + 3436:
            raise ValueError(f"{self.name}: wrong second source32c pass boundary")
        if self.found["post"][0] != self.found["pre"][0] + 171017:
            raise ValueError(f"{self.name}: wrong post-planter boundary")
        if self.found["final"][0] != self.found["pre"][0] + 401311:
            raise ValueError(f"{self.name}: wrong first-mixer boundary")
        if self.found["final"][0] + 1 != record_count:
            raise ValueError(f"{self.name}: records follow the final boundary")


def scan_pair(path1, path2):
    first, second = TraceMetadata(path1.parent.name), TraceMetadata(path2.parent.name)
    digest = hashlib.sha256()
    count = 0
    with path1.open("rb") as left, path2.open("rb") as right:
        while True:
            a, b = left.read(REC), right.read(REC)
            if not a and not b:
                break
            if len(a) != REC or len(b) != REC:
                raise ValueError("truncated or unequal unified traces")
            if a[:8] != b[:8]:
                raise ValueError(f"independent inputs diverge at PC record {count}")
            digest.update(a[:8])
            first.observe(count, a)
            second.observe(count, b)
            count += 1
    first.finish(count)
    second.finish(count)
    return first, second, count, digest.hexdigest()


def window(data, base, address, length, label):
    offset = address - base
    if offset < 0 or offset + length > len(data):
        raise ValueError(f"truncated {label}")
    return data[offset:offset + length]


def memories(root, stem):
    stack = (root / f"{stem}_stack.bin").read_bytes()
    heap = (root / f"{stem}_heap.bin").read_bytes()
    data = (root / f"{stem}_ca_rw.bin").read_bytes()
    if len(stack) != STACK_LEN or len(heap) != HEAP_DUMP_LEN or len(data) != DATA_LEN:
        raise ValueError(f"{root}/{stem}: wrong checkpoint dimensions")
    return stack, heap, data


def source32_state(root, stem, registers, source_address):
    stack, heap, data = memories(root, stem)
    rbp = registers[6]
    frame = window(stack, STACK_BASE, rbp - 0x500, 0x4500, f"{stem} frame")
    high = window(heap, HEAP_BASE, HIGH_ADDRESS, HIGH_LEN, f"{stem} high heap")
    source = window(heap, HEAP_BASE, source_address, 0x20, f"{stem} source")
    tail = window(heap, HEAP_BASE, COLD_ADDRESS + 4, 0x20, f"{stem} tail")
    return struct.pack("<16Q", *registers) + frame + high + data + source + tail


def source60_state(root, registers):
    stack, heap, data = memories(root, "source60")
    rbp = registers[6]
    frame = window(stack, STACK_BASE, rbp - 0x500, 0x500, "source60 frame")
    high = window(heap, HEAP_BASE, HIGH_ADDRESS, HIGH_LEN, "source60 high heap")
    source = window(heap, HEAP_BASE, 0x7FFFF780F25C, 0x3C, "source60 source")
    tail = window(heap, HEAP_BASE, COLD_ADDRESS + 0x48, 0x3C, "source60 tail")
    return struct.pack("<16Q", *registers) + frame + high + data + source + tail


def cold_state(root, stem, registers, input_address, input_bytes):
    stack, heap, _ = memories(root, stem)
    rbp = registers[6]
    frame = window(stack, STACK_BASE, rbp - 0x4500, 0x4500, f"{stem} frame")
    cold = window(heap, HEAP_BASE, COLD_ADDRESS, COLD_LEN, f"{stem} cold heap")
    return (struct.pack("<16Q", *registers) + frame + cold
            + struct.pack("<Q", input_address) + input_bytes)


def mixer_state(root, stem, registers, zero_heap=False):
    stack, heap, data = memories(root, stem)
    rbp = registers[6]
    frame = window(stack, STACK_BASE, rbp - 0x5000, 0x6000, f"{stem} mixer frame")
    native_heap = window(heap, HEAP_BASE, COLD_ADDRESS, COLD_LEN, f"{stem} genesis heap")
    depot = window(heap, HEAP_BASE, DEPOT_ADDRESS, DEPOT_LEN, f"{stem} depot")
    selected_heap = bytes(COLD_LEN) if zero_heap else native_heap
    return struct.pack("<16Q", *registers) + frame + selected_heap + depot + data


def write_private(root, name, data):
    path = root / name
    path.write_bytes(data)
    os.chmod(path, 0o600)


def export_case(out, name, root, meta, image, entropy):
    registers = {key: value[1] for key, value in meta.found.items()}
    write_private(out, f"{name}.a.bin", source32_state(root, "source32a", registers["source32a"], 0x7FFFF780F2A4))
    write_private(out, f"{name}.b.bin", source32_state(root, "source32b", registers["source32b"], COLD_ADDRESS + 4))
    c_initial = source32_state(root, "source32c", registers["source32c"], COLD_ADDRESS + 4)
    c_middle = source32_state(root, "source32c_middle", registers["source32c_middle"], COLD_ADDRESS + 4)
    write_private(out, f"{name}.c.bin", c_initial + c_middle)
    write_private(out, f"{name}.source60.bin", source60_state(root, registers["source60"]))

    d4_case = {
        "name": name, "stage": "d4", "trace": meta.d4_rows,
        "rbp": registers["d4"][6],
    }
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    input_address, _ = input_addresses(d4_case, image, md, {})
    _, d4_heap, _ = memories(root, "d4")
    d4_input = window(d4_heap, HEAP_BASE, input_address, 31, "D4 input")
    write_private(out, f"{name}.d4.bin", cold_state(root, "d4", registers["d4"], input_address, d4_input))
    write_private(out, f"{name}.f8.bin", cold_state(root, "f8", registers["f8"], 0, bytes(31)))

    write_private(out, f"{name}.pre.bin", mixer_state(root, "pre", registers["pre"], zero_heap=True))
    write_private(out, f"{name}.post.bin", mixer_state(root, "post", registers["post"]))
    write_private(out, f"{name}.final.bin", mixer_state(root, "final", registers["final"]))
    pre_heap = (root / "pre_heap.bin").read_bytes()
    native_heap = window(pre_heap, HEAP_BASE, COLD_ADDRESS, COLD_LEN, "expected pre-planter heap")
    write_private(out, f"{name}.heap.bin", native_heap)
    spim = (root / "spim.bin").read_bytes()
    cpim = (root / "cap/cpim.bin").read_bytes()
    if len(spim) != 347 or len(cpim) != 276:
        raise ValueError(f"{root}: wrong SPIM/CPIM dimensions")
    if len(entropy) != 40:
        raise ValueError(f"{root}: expected 40 controlled entropy bytes")
    write_private(out, f"{name}.spim.bin", spim)
    write_private(out, f"{name}.cpim.bin", cpim)
    write_private(out, f"{name}.entropy.bin", entropy)
    write_private(out, f"{name}.epoch.bin", struct.pack(">I", 1794997800))
    print(name, "checkpoints", len(meta.found), "d4_window", len(meta.d4_rows),
          "pre_heap_input", "zeroed", "cpim_bytes", len(cpim))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case1", required=True, help="name=unified-capture-directory")
    parser.add_argument("--case2", required=True, help="name=unified-capture-directory")
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--entropy1-hex", required=True)
    parser.add_argument("--entropy2-hex", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    name1, root1 = args.case1.split("=", 1)
    name2, root2 = args.case2.split("=", 1)
    root1, root2 = Path(root1), Path(root2)
    first, second, count, digest = scan_pair(root1 / "unified.trace.bin", root2 / "unified.trace.bin")
    args.out.mkdir(parents=True, exist_ok=True)
    os.chmod(args.out, 0o700)
    image = args.image.read_bytes()
    export_case(args.out, name1, root1, first, image, bytes.fromhex(args.entropy1_hex))
    export_case(args.out, name2, root2, second, image, bytes.fromhex(args.entropy2_hex))
    print("aligned_pc_records", count, "pc_sha256", digest, "exact_stream_equality", True)


if __name__ == "__main__":
    main()

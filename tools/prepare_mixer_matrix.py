#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Prepare private Rust differential states from the native mixer matrix.

Development only. The PC streams must be identical before any checkpoint is
exported. Raw states, SPIM and CPIM stay in a caller-selected 0700 directory.
"""
import argparse
import os
from pathlib import Path
import struct

from analyze_mixer_matrix import EXPECTED_RECORDS, FIRST_READ_RVA, LIB_BASE, read_pcs

FRAME_LEN = 0x6000
STACK_BASE = 0x7FFFFFFEF000
STACK_LEN = 0x10000
HEAP_SEED_BASE = 0x7FFFF77FF000
HEAP_DUMP_LEN = 0x201000
HEAP_BASE = 0x7FFFF78A22A0
HEAP_LEN = 0xB0
DEPOT_BASE = 0x7FFFF780F300
DEPOT_LEN = 192
DATA_ADDRESS = 0x7FFFF77FB000
DATA_LEN = 0x5000
STATE_LEN = 128 + FRAME_LEN + HEAP_LEN + DEPOT_LEN + DATA_LEN
CHECKPOINTS = {"pre": 0, "post": 171017, "final": 401311}


def trace_record(path, index):
    with path.open("rb") as handle:
        handle.seek(index * 152)
        data = handle.read(152)
    if len(data) != 152:
        raise ValueError(f"{path}: missing record {index}")
    return struct.unpack_from("<Q", data)[0], struct.unpack_from("<16Q", data, 8)


def window(data, base, address, length, label):
    offset = address - base
    if offset < 0 or offset + length > len(data):
        raise ValueError(f"truncated {label}")
    return data[offset:offset + length]


def checkpoint(root, trace, label, index):
    ip, registers = trace_record(trace, index)
    expected_rva = {"pre": 0xDD511, "post": 0xE26E1, "final": FIRST_READ_RVA}[label]
    if ip - LIB_BASE != expected_rva:
        raise ValueError(f"{root.name}/{label}: wrong checkpoint RVA {ip - LIB_BASE:#x}")
    rbp = registers[6]
    stack = (root / f"{label}_stack.bin").read_bytes()
    heap_file = (root / f"{label}_heap.bin").read_bytes()
    data = (root / f"{label}_ca_rw.bin").read_bytes()
    if len(stack) != STACK_LEN or len(heap_file) != HEAP_DUMP_LEN or len(data) != DATA_LEN:
        raise ValueError(f"{root.name}/{label}: truncated checkpoint files")
    frame = window(stack, STACK_BASE, rbp - 0x5000, FRAME_LEN, f"{root.name}/{label} frame")
    heap = window(heap_file, HEAP_SEED_BASE, HEAP_BASE, HEAP_LEN, f"{root.name}/{label} heap")
    depot = window(heap_file, HEAP_SEED_BASE, DEPOT_BASE, DEPOT_LEN, f"{root.name}/{label} depot")
    blob = struct.pack("<16Q", *registers) + frame + heap + depot + data
    if len(blob) != STATE_LEN:
        raise ValueError(f"{root.name}/{label}: wrong state length")
    return blob


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("/home/admin/rig/cases"))
    parser.add_argument("--baseline", default="seq")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("cases", nargs="*")
    args = parser.parse_args()
    names = args.cases or [
        "seq", "a5", "ff", "one", "reverse", "prng", "spim-end2", "spim-serial1",
        "spim-prov1", "spim-prov2",
    ]
    baseline = read_pcs(args.root / f"tb-mixer-matrix-{args.baseline}" / "mixer.trace.bin")
    if len(baseline) != EXPECTED_RECORDS or baseline[-1] != FIRST_READ_RVA:
        raise ValueError("incomplete baseline")
    args.out.mkdir(parents=True, exist_ok=True)
    os.chmod(args.out, 0o700)
    for name in names:
        root = args.root / f"tb-mixer-matrix-{name}"
        trace = root / "mixer.trace.bin"
        pcs = read_pcs(trace)
        if pcs != baseline:
            raise ValueError(f"{name}: divergent PC stream")
        blob = b"".join(checkpoint(root, trace, label, index) for label, index in CHECKPOINTS.items())
        path = args.out / f"{name}.bin"
        path.write_bytes(blob)
        os.chmod(path, 0o600)
        for suffix, source in (("spim", root / "spim.bin"), ("cpim", root / "cap/cpim.bin")):
            data = source.read_bytes()
            expected = 347 if suffix == "spim" else 276
            if len(data) != expected:
                raise ValueError(f"{name}: wrong {suffix} length")
            destination = args.out / f"{name}.{suffix}.bin"
            destination.write_bytes(data)
            os.chmod(destination, 0o600)
        print(f"{name}: states=3 state_bytes={len(blob)} pc_verified=True")


if __name__ == "__main__":
    main()

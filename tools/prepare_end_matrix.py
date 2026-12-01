#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Export private middle2/middle3 checkpoints from the End input matrix.

Development only. Divergent PC streams are rejected. Raw GP/XMM/frame/heap/RW
state stays in a caller-selected 0700 directory with 0600 files.
"""
import argparse
import os
from pathlib import Path
import struct

from analyze_end_matrix import EXPECTED_RECORDS, NAMES, read_pcs

REC = 984
TREC = 152
XMM_OFF = 160
STACK_BASE = 0x7FFFFFFEF000
STACK_LEN = 0x10000
FRAME_LEN = 0x700
HEAP_SEED_BASE = 0x7FFFF77FF000
HEAP_DUMP_LEN = 0x201000
HEAP_ADDRESS = 0x7FFFF78C8000
HEAP_LEN = 0x4000
DATA_ADDRESS = 0x7FFFF77FB000
DATA_LEN = 0x5000
TAG_ADDRESS = 0x7FFFF78337D5
TAG_LEN = 16
STATE_LEN = 128 + 256 + FRAME_LEN + HEAP_LEN + DATA_LEN + TAG_LEN
CHECKPOINTS = {"middle2": 33096, "middle3": 37612, "tagfinal": 51362}


def trace_record(path, index):
    with path.open("rb") as handle:
        handle.seek(index * REC)
        data = handle.read(REC)
    if len(data) != REC:
        raise ValueError(f"{path}: missing record {index}")
    registers = struct.unpack_from("<16Q", data, 8)
    xmm = b"".join(data[TREC + XMM_OFF + i * 16:TREC + XMM_OFF + (i + 1) * 16] for i in range(16))
    return registers, xmm


def window(data, base, address, length, label):
    offset = address - base
    if offset < 0 or offset + length > len(data):
        raise ValueError(f"truncated {label}")
    return data[offset:offset + length]


def checkpoint(root, trace, label):
    registers, xmm = trace_record(trace, CHECKPOINTS[label])
    rbp = registers[6]
    stack = (root / f"{label}_stack.bin").read_bytes()
    heap_file = (root / f"{label}_heap.bin").read_bytes()
    data = (root / f"{label}_ca_rw.bin").read_bytes()
    if len(stack) != STACK_LEN or len(heap_file) != HEAP_DUMP_LEN or len(data) != DATA_LEN:
        raise ValueError(f"{root.name}/{label}: truncated checkpoint")
    frame = window(stack, STACK_BASE, rbp - FRAME_LEN, FRAME_LEN, f"{root.name}/{label} frame")
    heap = window(heap_file, HEAP_SEED_BASE, HEAP_ADDRESS, HEAP_LEN, f"{root.name}/{label} heap")
    tag = window(heap_file, HEAP_SEED_BASE, TAG_ADDRESS, TAG_LEN, f"{root.name}/{label} tag")
    blob = struct.pack("<16Q", *registers) + xmm + frame + heap + data + tag
    if len(blob) != STATE_LEN:
        raise ValueError(f"{root.name}/{label}: wrong state length")
    return blob


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("/home/admin/rig/cases"))
    parser.add_argument("--baseline", default="end1")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("cases", nargs="*")
    args = parser.parse_args()
    names = args.cases or NAMES
    baseline = read_pcs(args.root / f"tb-end-matrix2-{args.baseline}" / "end.trace.bin")
    if len(baseline) != EXPECTED_RECORDS:
        raise ValueError("incomplete baseline")
    args.out.mkdir(parents=True, exist_ok=True)
    os.chmod(args.out, 0o700)
    for name in names:
        root = args.root / f"tb-end-matrix2-{name}"
        trace = root / "end.trace.bin"
        if read_pcs(trace) != baseline:
            raise ValueError(f"{name}: divergent PC stream")
        blob = b"".join(checkpoint(root, trace, label) for label in CHECKPOINTS)
        path = args.out / f"{name}.bin"
        path.write_bytes(blob)
        os.chmod(path, 0o600)
        print(f"{name}: checkpoints=3 state_bytes={len(blob)} pc_verified=True")


if __name__ == "__main__":
    main()

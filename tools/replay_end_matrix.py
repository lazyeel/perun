#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Replay measured post-validation End semantic-state mutations.

Development oracle only. Baseline must match every native PC through record
51,362. These are CFF robustness inputs, not successful provisioning attempts.
Only counts, RVAs and hashes are reported; checkpoints stay private.
"""
import argparse
from array import array
import hashlib
import os
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UcError
import unicorn.x86_const as x86

from analyze_end_matrix import STAGES, digest, read_pcs
from planter_replay import Lab, UC_GPR

LIB_BASE = 0x7FFFF7679000
LIBC_BASE = 0x7FFFF7B5D000
STACK_BASE = 0x7FFFFFFEF000
HEAP_SEED_BASE = 0x7FFFF77FF000
HEAP_DUMP_LEN = 0x201000
FRAME_LEN = 0x700
HEAP_ADDRESS = 0x7FFFF78C8000
HEAP_LEN = 0x4000
DATA_ADDRESS = 0x7FFFF77FB000
DATA_LEN = 0x5000
TAG_ADDRESS = 0x7FFFF78337D5
TAG_LEN = 16
STATE_LEN = 128 + 256 + FRAME_LEN + HEAP_LEN + DATA_LEN + TAG_LEN
REGISTER_ORDER = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
]
CHECKPOINTS = {33096, 37612, 51362}
VARIANTS = ["baseline", "heap64", "heap128", "tagzero", "tagff", "pagezero", "pageff", "pageprng"]


def checkpoint(uc, rbp):
    registers = [uc.reg_read(UC_GPR[name]) for name in REGISTER_ORDER]
    xmm = b"".join(
        uc.reg_read(getattr(x86, f"UC_X86_REG_XMM{index}")).to_bytes(16, "little")
        for index in range(16)
    )
    return (
        struct.pack("<16Q", *registers) + xmm
        + bytes(uc.mem_read(rbp - FRAME_LEN, FRAME_LEN))
        + bytes(uc.mem_read(HEAP_ADDRESS, HEAP_LEN))
        + bytes(uc.mem_read(DATA_ADDRESS, DATA_LEN))
        + bytes(uc.mem_read(TAG_ADDRESS, TAG_LEN))
    )


def replay(args, name):
    header = (args.case / "entry.trace.bin").read_bytes()[:984]
    if len(header) != 984:
        raise ValueError("missing End-entry record")
    registers = struct.unpack_from("<16Q", header, 8)
    start = struct.unpack_from("<Q", header)[0]
    heap = bytearray((args.case / "round_heap.bin").read_bytes())
    tag_offset = TAG_ADDRESS - HEAP_SEED_BASE
    heap_offset = HEAP_ADDRESS - HEAP_SEED_BASE
    if name == "heap64":
        heap[heap_offset + 64] ^= 1
    elif name == "heap128":
        heap[heap_offset + 128] ^= 0x80
    elif name == "tagzero":
        heap[tag_offset:tag_offset + TAG_LEN] = bytes(TAG_LEN)
    elif name == "tagff":
        heap[tag_offset:tag_offset + TAG_LEN] = bytes([0xFF]) * TAG_LEN
    elif name in ("pagezero", "pageff", "pageprng"):
        if name == "pagezero":
            page = bytes(HEAP_LEN)
        elif name == "pageff":
            page = bytes([0xFF]) * HEAP_LEN
        else:
            page = b"".join(
                hashlib.sha256(b"perun-end-state-matrix" + index.to_bytes(2, "little")).digest()
                for index in range(512)
            )[:HEAP_LEN]
        heap[heap_offset:heap_offset + HEAP_LEN] = page
    elif name != "baseline":
        raise ValueError(name)

    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(LIB_BASE, HEAP_SEED_BASE - LIB_BASE, 7)
    uc.mem_map(HEAP_SEED_BASE, HEAP_DUMP_LEN, 7)
    uc.mem_write(LIB_BASE, args.coreadi.read_bytes())
    uc.mem_map(STACK_BASE, 0x10000, 7)
    uc.mem_write(STACK_BASE, (args.case / "round_stack.bin").read_bytes())
    uc.mem_write(HEAP_SEED_BASE, bytes(heap))
    uc.mem_write(DATA_ADDRESS, (args.case / "round_ca_rw.bin").read_bytes())
    libc = args.libc.read_bytes()
    uc.mem_map(LIBC_BASE, (len(libc) + 0xFFF) & ~0xFFF, 7)
    uc.mem_write(LIBC_BASE, libc)
    uc.mem_write(LIBC_BASE, (args.case / "libc.bin").read_bytes())

    support = Lab(args.support_core)
    fs = support.regs["fs_base"]
    page = fs & ~0xFFF
    uc.mem_map(page, 0x1000, 7)
    uc.mem_write(page, bytes(support.uc.mem_read(page, 0x1000)))
    uc.reg_write(x86.UC_X86_REG_FS_BASE, fs)
    uc.reg_write(x86.UC_X86_REG_GS_BASE, support.regs["gs_base"])
    for index, register in enumerate(REGISTER_ORDER):
        uc.reg_write(UC_GPR[register], registers[index])
    for index in range(16):
        value = int.from_bytes(header[152 + 160 + index * 16:152 + 160 + (index + 1) * 16], "little")
        uc.reg_write(getattr(x86, f"UC_X86_REG_XMM{index}"), value)
    uc.reg_write(x86.UC_X86_REG_RIP, start)

    native = read_pcs(args.native_trace)
    target = LIB_BASE + native[51362]
    pcs = array("Q")
    checkpoints = {}

    def hook(uc, address, size, data):
        index = len(pcs)
        if index in CHECKPOINTS:
            checkpoints[index] = checkpoint(uc, uc.reg_read(UC_GPR["rbp"]))
        pcs.append(address - LIB_BASE)
        if address == target:
            uc.emu_stop()
        return True

    uc.hook_add(UC_HOOK_CODE, hook)
    try:
        uc.emu_start(start, 0xFFFFFFFFFFFFFFFF, count=100000)
    except UcError as exc:
        if name == "baseline":
            raise ValueError(f"baseline replay error: {exc}")
        print(f"{name}: replay_error={exc} records={len(pcs)} rip={uc.reg_read(x86.UC_X86_REG_RIP):#x}")
        return False
    if len(pcs) != 51363:
        if name == "baseline":
            raise ValueError(f"baseline is incomplete: {len(pcs)} records")
        print(f"{name}: incomplete records={len(pcs)}")
        return False
    expected = native[:51362]
    identical = pcs[:51362] == expected
    first = next((index for index, pair in enumerate(zip(pcs, expected)) if pair[0] != pair[1]), None)
    stage_results = {
        stage: digest(pcs[start:end]) == digest(native[start:end])
        for stage, (start, end) in STAGES.items() if end <= 51362
    }
    print(f"{name}: records={len(pcs)} pc_identical={identical} first_difference={first} stage_hashes={stage_results}")
    if name == "baseline" and not identical:
        raise ValueError("baseline replay diverged from native")
    if identical:
        blob = b"".join(checkpoints[index] for index in sorted(CHECKPOINTS))
        if len(blob) != 3 * STATE_LEN:
            raise ValueError(f"{name}: wrong checkpoint length")
        path = args.out / f"{name}.bin"
        path.write_bytes(blob)
        os.chmod(path, 0o600)
    return identical


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", type=Path, required=True)
    parser.add_argument("--native-trace", type=Path, required=True)
    parser.add_argument("--coreadi", type=Path, required=True)
    parser.add_argument("--libc", type=Path, required=True)
    parser.add_argument("--support-core", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("variants", nargs="*", default=VARIANTS)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    os.chmod(args.out, 0o700)
    matched = 0
    for name in args.variants:
        matched += replay(args, name)
    print(f"pc_identical_cases={matched}/{len(args.variants)}")


if __name__ == "__main__":
    main()

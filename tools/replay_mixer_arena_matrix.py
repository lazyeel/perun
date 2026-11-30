#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Replay extreme arena inputs through the complete native mixer interval.

Development oracle only. This bypasses wrapper-level SPIM rejection, not any
part of the measured computation. PC streams are compared with the native
baseline; private initial/final states and variant SPIMs stay 0600.
"""
import argparse
from array import array
import gc
import hashlib
import os
from pathlib import Path
import struct

from unicorn import UcError, UC_HOOK_CODE

from analyze_mixer_matrix import EXPECTED_RECORDS, FIRST_READ_RVA, LIB_BASE, STAGES, digest, read_pcs
from planter_replay import ARENA, Lab, START_RVA, UC_GPR

REGISTER_ORDER = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
]
FRAME_LEN = 0x6000
HEAP_BASE = 0x7FFFF78A22A0
HEAP_LEN = 0xB0
DEPOT_BASE = 0x7FFFF780F300
DEPOT_LEN = 192
DATA_ADDRESS = 0x7FFFF77FB000
DATA_LEN = 0x5000
STATE_LEN = 128 + FRAME_LEN + HEAP_LEN + DEPOT_LEN + DATA_LEN


def state_blob(uc):
    registers = [uc.reg_read(UC_GPR[name]) for name in REGISTER_ORDER]
    rbp = registers[6]
    return (
        struct.pack("<16Q", *registers)
        + bytes(uc.mem_read(rbp - 0x5000, FRAME_LEN))
        + bytes(uc.mem_read(HEAP_BASE, HEAP_LEN))
        + bytes(uc.mem_read(DEPOT_BASE, DEPOT_LEN))
        + bytes(uc.mem_read(DATA_ADDRESS, DATA_LEN))
    )


def variant_spim(baseline, name):
    data = bytearray(baseline)
    if name in ("zero", "ff"):
        data[168:248] = bytes([0 if name == "zero" else 0xFF]) * 80
    elif name == "prng":
        data[168:248] = b"".join(
            hashlib.sha256(b"perun-mixer-matrix-arena" + bytes([index])).digest()
            for index in range(3)
        )[:80]
    else:
        raise ValueError(name)
    return bytes(data)


def replay(core, arena):
    lab = Lab(core)
    lab._reset()
    lab.hits[0] = -1_000_000_000
    initial = state_blob(lab.uc)
    lab.uc.mem_write(ARENA, arena)
    pcs = array("Q")

    def hook(uc, address, size, data):
        pcs.append(address - LIB_BASE)
        if address - LIB_BASE == FIRST_READ_RVA:
            uc.emu_stop()
        return True

    lab.uc.hook_add(UC_HOOK_CODE, hook)
    lab.uc.ctl_flush_tb()
    try:
        lab.uc.emu_start(LIB_BASE + START_RVA, 0xFFFFFFFFFFFFFFFF, count=20_000_000)
    except UcError:
        pass
    if len(pcs) != EXPECTED_RECORDS or pcs[-1] != FIRST_READ_RVA:
        raise ValueError(f"incomplete arena replay: {len(pcs)} records")
    final = state_blob(lab.uc)
    if len(initial) != STATE_LEN or len(final) != STATE_LEN:
        raise ValueError("wrong arena state length")
    del lab
    gc.collect()
    return pcs, initial, final


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--spim", type=Path, required=True)
    parser.add_argument("--baseline-trace", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    baseline_pcs = read_pcs(args.baseline_trace)
    baseline_spim = args.spim.read_bytes()
    args.out.mkdir(parents=True, exist_ok=True)
    os.chmod(args.out, 0o700)
    for name in ("zero", "ff", "prng"):
        spim = variant_spim(baseline_spim, name)
        pcs, initial, final = replay(args.core, spim[8:248])
        stage_results = {
            stage: digest(pcs[start:end]) == digest(baseline_pcs[start:end])
            for stage, (start, end) in STAGES.items()
        }
        if pcs != baseline_pcs:
            first = next((index for index, pair in enumerate(zip(pcs, baseline_pcs)) if pair[0] != pair[1]), None)
            raise ValueError(f"arena-{name}: PC divergence at {first}; stages={stage_results}")
        path = args.out / f"arena-{name}.bin"
        path.write_bytes(initial + final)
        os.chmod(path, 0o600)
        spim_path = args.out / f"arena-{name}.spim.bin"
        spim_path.write_bytes(spim)
        os.chmod(spim_path, 0o600)
        print(f"arena-{name}: records={len(pcs)} full_sha256={digest(pcs)[:16]} stages={stage_results}")


if __name__ == "__main__":
    main()

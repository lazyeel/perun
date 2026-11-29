#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Measure the instruction suffix from planter entry to the first mixer read.

Development oracle only. Reports record/PC counts and RVAs, never raw semantic
state or secret bytes.
"""
import argparse
import hashlib
from pathlib import Path

from unicorn import UcError, UC_HOOK_CODE

from planter_replay import Lab, LIB_BASE, START_RVA

FIRST_READ = LIB_BASE + 0xE6B54
PLANTER_TAIL = LIB_BASE + 0xE26DE


def measure(core):
    lab = Lab(core)
    lab.hits[0] = -1_000_000_000
    pcs = []

    def hook(uc, address, size, data):
        pcs.append(address)
        if address == FIRST_READ:
            uc.emu_stop()
        return True

    lab.uc.hook_add(UC_HOOK_CODE, hook)
    lab.uc.ctl_flush_tb()
    try:
        lab.uc.emu_start(LIB_BASE + START_RVA, 0xFFFFFFFFFFFFFFFF, count=20_000_000)
    except UcError:
        pass
    return pcs


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--core1", required=True)
    ap.add_argument("--core2", required=True)
    args = ap.parse_args()
    streams = [measure(args.core1), measure(args.core2)]
    for index, pcs in enumerate(streams, 1):
        rvas = [pc - LIB_BASE for pc in pcs]
        tail_hits = [i for i, rva in enumerate(rvas) if rva == 0xE26DE]
        read_hits = [i for i, rva in enumerate(rvas) if rva == 0xE6B54]
        digest = hashlib.sha256(b"".join(pc.to_bytes(8, "little") for pc in pcs)).hexdigest()
        print(f"case{index}: records={len(pcs)} unique_pcs={len(set(pcs))} pc_sha256={digest[:16]}")
        print(f"  planter_tail_hits={len(tail_hits)} first_read_hits={len(read_hits)}")
        if tail_hits:
            last = tail_hits[-1]
            suffix = rvas[last + 1:]
            print(f"  after_last_planter_tail records={len(suffix)} unique_pcs={len(set(suffix))}")
            print("  suffix head:", " ".join(hex(value) for value in suffix[:16]))
            print("  suffix tail:", " ".join(hex(value) for value in suffix[-16:]))
        if read_hits:
            print(f"  first_mixer_read_record={read_hits[0]}")
    if len(streams[0]) == len(streams[1]):
        first = next((i for i, pair in enumerate(zip(streams[0], streams[1])) if pair[0] != pair[1]), None)
        print(f"pc_streams_equal={streams[0] == streams[1]} first_difference={first}")


if __name__ == "__main__":
    main()

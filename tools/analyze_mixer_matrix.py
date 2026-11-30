#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Compare native mixer PC streams across the development input matrix.

Only record counts, RVAs and SHA-256 values are reported. Raw provisioning and
semantic-state bytes never appear in the report.
"""
import argparse
from array import array
import hashlib
from pathlib import Path
import struct

LIB_BASE = 0x7FFFF7679000
FIRST_READ_RVA = 0xE6B54
REC = 152
STAGES = {
    "planter": (0, 171017),
    "prefix": (171017, 171147),
    "loop759": (171147, 291828),
    "bridge": (291828, 292409),
    "loop415": (292409, 398649),
    "tail": (398649, 401311),
    "mixer_boundary": (401311, 401312),
}
EXPECTED_RECORDS = 401312


def read_pcs(path):
    pcs = array("Q")
    with path.open("rb") as handle:
        while True:
            header = handle.read(REC)
            if not header:
                break
            if len(header) != REC:
                raise ValueError(f"{path}: truncated record")
            ip = struct.unpack_from("<Q", header)[0]
            pcs.append(ip - LIB_BASE)
    return pcs


def digest(values):
    return hashlib.sha256(b"".join(struct.pack("<Q", value) for value in values)).hexdigest()


def first_difference(left, right):
    for index, pair in enumerate(zip(left, right)):
        if pair[0] != pair[1]:
            return index, pair[0], pair[1]
    if len(left) != len(right):
        index = min(len(left), len(right))
        return index, None, None
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("/home/admin/rig/cases"))
    parser.add_argument("--baseline", default="seq")
    parser.add_argument("cases", nargs="*")
    args = parser.parse_args()
    names = args.cases or [
        "seq", "a5", "ff", "one", "reverse", "prng", "spim-end2", "spim-serial1",
        "spim-prov1", "spim-prov2",
    ]
    streams = {}
    for name in names:
        path = args.root / f"tb-mixer-matrix-{name}" / "mixer.trace.bin"
        if not path.exists() or path.stat().st_size == 0:
            print(f"{name}: missing_or_empty")
            continue
        pcs = read_pcs(path)
        streams[name] = pcs
        last = pcs[-1] if pcs else None
        artifacts = all(
            (path.parent / filename).exists()
            for filename in (
                "pre_stack.bin", "pre_heap.bin", "pre_ca_rw.bin",
                "post_stack.bin", "post_heap.bin", "post_ca_rw.bin",
                "final_stack.bin", "final_heap.bin", "final_ca_rw.bin",
                "cap/cpim.bin",
            )
        )
        print(
            f"{name}: records={len(pcs)} last_rva={last:#x} "
            f"full_sha256={digest(pcs)[:16]} checkpoint_artifacts={artifacts}"
        )
    if args.baseline not in streams:
        raise ValueError(f"baseline {args.baseline} has no complete trace")
    baseline = streams[args.baseline]
    if len(baseline) != EXPECTED_RECORDS or baseline[-1] != FIRST_READ_RVA:
        raise ValueError("baseline does not cover the complete measured interval")
    baseline_hashes = {
        stage: digest(baseline[start:end]) for stage, (start, end) in STAGES.items()
    }
    print("baseline_stage_hashes", {name: value[:16] for name, value in baseline_hashes.items()})
    for name, pcs in streams.items():
        if name == args.baseline:
            continue
        difference = first_difference(baseline, pcs)
        stage_results = {}
        if len(pcs) == EXPECTED_RECORDS:
            for stage, (start, end) in STAGES.items():
                stage_results[stage] = digest(pcs[start:end]) == baseline_hashes[stage]
        print(f"compare/{name}: identical={not difference} stage_hash_matches={stage_results}")
        if difference:
            index, expected, actual = difference
            expected_text = "eof" if expected is None else f"{expected:#x}"
            actual_text = "eof" if actual is None else f"{actual:#x}"
            print(f"  first_difference record={index} baseline={expected_text} actual={actual_text}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
"""Compare independent End tag PC streams, especially flat middle2/middle3.

Only counts, RVAs and SHA-256 values are reported; no provisioning bytes.
"""
import argparse
from array import array
import hashlib
from pathlib import Path
import struct

LIB_BASE = 0x7FFFF7679000
REC = 984
EXPECTED_RECORDS = 52066
START_RVA = 0x149170
STAGES = {
    "pre_middle2": (0, 33096),
    "middle2": (33096, 37612),
    "middle3": (37612, 51362),
    "suffix": (51362, EXPECTED_RECORDS),
}
NAMES = ["end1", "serial1", "end-break1", "end-noaslr", "write1"]


def read_pcs(path):
    pcs = array("Q")
    base = None
    with path.open("rb") as handle:
        while True:
            header = handle.read(REC)
            if not header:
                break
            if len(header) != REC:
                raise ValueError(f"{path}: truncated record")
            ip = struct.unpack_from("<Q", header)[0]
            if base is None:
                base = ip - START_RVA
            pcs.append(ip - base)
    return pcs


def digest(values):
    return hashlib.sha256(b"".join(struct.pack("<Q", value) for value in values)).hexdigest()


def first_difference(left, right):
    for index, pair in enumerate(zip(left, right)):
        if pair[0] != pair[1]:
            return index, pair[0], pair[1]
    if len(left) != len(right):
        return min(len(left), len(right)), None, None
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("/home/admin/rig/cases"))
    parser.add_argument("--baseline", default="end1")
    parser.add_argument("cases", nargs="*")
    args = parser.parse_args()
    names = args.cases or NAMES
    streams = {}
    for name in names:
        path = args.root / f"tb-end-matrix2-{name}" / "end.trace.bin"
        if not path.exists() or path.stat().st_size == 0:
            print(f"{name}: missing_or_empty")
            continue
        pcs = read_pcs(path)
        streams[name] = pcs
        artifacts = all(
            (path.parent / filename).exists()
            for label in ("middle2", "middle3", "tagfinal")
            for filename in (f"{label}_stack.bin", f"{label}_heap.bin", f"{label}_ca_rw.bin")
        )
        print(f"{name}: records={len(pcs)} full_sha256={digest(pcs)[:16]} checkpoint_artifacts={artifacts}")
    if args.baseline not in streams:
        raise ValueError("baseline has no trace")
    baseline = streams[args.baseline]
    if len(baseline) != EXPECTED_RECORDS:
        raise ValueError(f"baseline has {len(baseline)} records, expected {EXPECTED_RECORDS}")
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

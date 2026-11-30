#!/usr/bin/env bash
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
# Development-only native PC-stream and checkpoint matrix. No production use.
set -euo pipefail
umask 077

R=${RIG_ROOT:-/home/admin/rig}
export RIG_ROOT="$R"
P=${PERUN_ROOT:-/home/admin/perun}/target/private-cores
BASE_SPIM=$P/mttwist32nd-seq/spim.bin
BASE_ID=$P/mttwist32nd-seq/adi_identifier

make_case() {
  local name=$1 spim=$2 identity=$3
  local D=$R/cases/tb-mixer-matrix-$name
  if [ -e "$D" ]; then
    if [ "${MIXER_MATRIX_CONTINUE:-0}" = "1" ]; then
      return 0
    fi
    echo "refusing to overwrite $D" >&2
    return 2
  fi
  mkdir -p "$D/cap"
  chmod 700 "$D" "$D/cap"
  cp "$spim" "$D/spim.bin"
  cp "$identity" "$D/adi_identifier"
  chmod 600 "$D/spim.bin" "$D/adi_identifier"
}

run_case() {
  local name=$1 rng=$2
  local D=$R/cases/tb-mixer-matrix-$name
  if [[ " ${MIXER_MATRIX_SKIP:-} " == *" $name "* ]]; then
    echo "$name skipped"
    return 0
  fi
  if [ "${MIXER_MATRIX_CONTINUE:-0}" = "1" ] && [ -s "$D/mixer.trace.bin" ]; then
    echo "$name already captured"
    return 0
  fi
  (
    cd "$D"
    sudo -n env ADI_CAPTURE_DIR="$D/cap" ADI_OFFLINE_SPIM="$D/spim.bin" \
      ADI_FORCE_START=1 ADI_TRACE_START_ONLY=1 \
      CA_BUNDLE=$R/certs/apple_chain.pem \
      LD_LIBRARY_PATH="$R/WORK/libs:$R/WORK/sysroot/lib64" \
      ANDROID_ROOT=/system ANDROID_DATA=/data ANDROID_RUNTIME_ROOT=/apex/com.android.runtime \
      unshare -pf --mount-proc --fork setpriv --reuid=admin --regid=users --init-groups \
      timeout 1200 $R/tools/adi_freeze4 --epoch=1794997800 --no-aslr \
      --rng-hex="$rng" --urandom-hex="$rng" --trace-max=500000 --trace-noxs \
      --trace-stop-rva=0xE6B54 \
      --dump-start=0x7ffffffef000:0x10000:$D/pre_stack.bin \
      --dump-start=0x7ffff77ff000:0x201000:$D/pre_heap.bin \
      --dump-start=0x7ffff77fb000:0x5000:$D/pre_ca_rw.bin \
      --dump-rec=171016:0x7ffffffef000:0x10000:$D/post_stack.bin \
      --dump-rec=171016:0x7ffff77ff000:0x201000:$D/post_heap.bin \
      --dump-rec=171016:0x7ffff77fb000:0x5000:$D/post_ca_rw.bin \
      --dump-mem=0x7ffffffef000:0x10000:$D/final_stack.bin \
      --dump-mem=0x7ffff77ff000:0x201000:$D/final_heap.bin \
      --dump-mem=0x7ffff77fb000:0x5000:$D/final_ca_rw.bin \
      --trace-lib=libCoreADI.so --trace-rva=0xDD511 \
      --trace-out="$D/mixer.trace.bin" -- $R/WORK/adi_native_offline $R/WORK/libs \
      >console.log 2>freeze.log
  )
  echo "$name records=$(( $(stat -c %s "$D/mixer.trace.bin") / 152 ))"
}

ZERO=$(python3 -c 'print("00" * 40)')
FF=$(python3 -c 'print("ff" * 40)')
ONE=$(python3 -c 'print("01" * 40)')
A5=$(python3 -c 'print("a5" * 40)')
SEQ=$(python3 -c 'print(bytes(range(40)).hex())')
REVERSE=$(python3 -c 'print(bytes(range(39, -1, -1)).hex())')
PRNG=$(python3 -c 'import hashlib; print(b"".join(hashlib.sha256(b"perun-mixer-matrix-entropy" + bytes([i])).digest() for i in range(2))[:40].hex())')

make_case seq "$BASE_SPIM" "$BASE_ID"
make_case a5 "$BASE_SPIM" "$BASE_ID"
make_case zero "$BASE_SPIM" "$BASE_ID"
make_case ff "$BASE_SPIM" "$BASE_ID"
make_case one "$BASE_SPIM" "$BASE_ID"
make_case reverse "$BASE_SPIM" "$BASE_ID"
make_case prng "$BASE_SPIM" "$BASE_ID"
make_case arena-zero "$BASE_SPIM" "$BASE_ID"
make_case arena-ff "$BASE_SPIM" "$BASE_ID"
make_case arena-prng "$BASE_SPIM" "$BASE_ID"
make_case spim-end2 "$R/cases/tb-end2/cap/spim.bin" "$R/cases/tb-end2/adi_identifier"
make_case spim-serial1 "$R/cases/tb-serial1/cap/spim.bin" "$R/cases/tb-serial1/adi_identifier"
make_case spim-prov1 "$R/cases/tb-prov1/cap/spim.bin" "$R/cases/tb-prov1/adi_identifier"
make_case spim-prov2 "$R/cases/tb-prov2/cap/spim.bin" "$R/cases/tb-prov2/adi_identifier"

python3 - <<'PY'
import os
from pathlib import Path
import hashlib
root = Path(os.environ["RIG_ROOT"]) / "cases"
for name, fill in (("zero", 0), ("ff", 255)):
    path = root / f"tb-mixer-matrix-arena-{name}/spim.bin"
    data = bytearray(path.read_bytes())
    data[168:248] = bytes([fill]) * 80
    path.write_bytes(data)
path = root / "tb-mixer-matrix-arena-prng/spim.bin"
data = bytearray(path.read_bytes())
data[168:248] = b"".join(
    hashlib.sha256(b"perun-mixer-matrix-arena" + bytes([index])).digest()
    for index in range(3)
)[:80]
path.write_bytes(data)
PY

run_case seq "$SEQ"
run_case a5 "$A5"
run_case zero "$ZERO"
run_case ff "$FF"
run_case one "$ONE"
run_case reverse "$REVERSE"
run_case prng "$PRNG"
run_case arena-zero "$SEQ"
run_case arena-ff "$SEQ"
run_case arena-prng "$SEQ"
run_case spim-end2 "$SEQ"
run_case spim-serial1 "$SEQ"
run_case spim-prov1 "$SEQ"
run_case spim-prov2 "$SEQ"

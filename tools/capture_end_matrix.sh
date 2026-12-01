#!/usr/bin/env bash
# Copyright 2026 lazyeel (https://github.com/lazyeel)
# SPDX-License-Identifier: Apache-2.0
# Development-only End tag PC-stream and checkpoint matrix. No production use.
set -euo pipefail
umask 077

R=${RIG_ROOT:-/home/admin/rig}
A5=a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5

make_case() {
  local name=$1 source=$2
  local S=$R/cases/$source
  local D=$R/cases/tb-end-matrix2-$name
  if [ -e "$D" ]; then
    if [ "${END_MATRIX_CONTINUE:-0}" = "1" ]; then return 0; fi
    echo "refusing to overwrite $D" >&2
    return 2
  fi
  mkdir -p "$D/cap" "$D/finish"
  chmod 700 "$D" "$D/cap" "$D/finish"
  cp "$S/adi_identifier" "$D/adi_identifier"
  cp "$S/cap/spim.bin" "$D/spim.bin"
  cp "$S/cap/ptm.bin" "$D/finish/ptm.bin"
  cp "$S/cap/tk.bin" "$D/finish/tk.bin"
  chmod 600 "$D/adi_identifier" "$D/spim.bin" "$D/finish/ptm.bin" "$D/finish/tk.bin"
}

run_case() {
  local name=$1
  local epoch=$2
  local D=$R/cases/tb-end-matrix2-$name
  if [[ " ${END_MATRIX_SKIP:-} " == *" $name "* ]]; then
    echo "$name skipped"
    return 0
  fi
  if [ "${END_MATRIX_CONTINUE:-0}" = "1" ] && [ -s "$D/end.trace.bin" ]; then
    echo "$name already captured"
    return 0
  fi
  ln -sfn "$R/WORK/sysroot/bin/linker64" /tmp/pa.so
  if ! (
    cd "$D"
    sudo -n env ADI_CAPTURE_DIR="$D/cap" ADI_OFFLINE_SPIM="$D/spim.bin" \
      ADI_OFFLINE_FINISH="$D/finish" ADI_FORCE_START=1 ADI_TRACE_END_ONLY=1 \
      CA_BUNDLE=$R/certs/apple_chain.pem \
      LD_LIBRARY_PATH="$R/WORK/libs:$R/WORK/sysroot/lib64" \
      ANDROID_ROOT=/system ANDROID_DATA=/data ANDROID_RUNTIME_ROOT=/apex/com.android.runtime \
      unshare -pf --mount-proc --fork setpriv --reuid=admin --regid=users --init-groups \
      timeout 1200 $R/tools/adi_freeze4 --epoch="$epoch" --no-aslr \
      --rng-hex="$A5" --urandom-hex="$A5" --trace-max=60000 \
      --dump-rec=33095:0x7ffffffef000:0x10000:$D/middle2_stack.bin \
      --dump-rec=33095:0x7ffff77ff000:0x201000:$D/middle2_heap.bin \
      --dump-rec=33095:0x7ffff77fb000:0x5000:$D/middle2_ca_rw.bin \
      --dump-rec=37611:0x7ffffffef000:0x10000:$D/middle3_stack.bin \
      --dump-rec=37611:0x7ffff77ff000:0x201000:$D/middle3_heap.bin \
      --dump-rec=37611:0x7ffff77fb000:0x5000:$D/middle3_ca_rw.bin \
      --dump-rec=51361:0x7ffffffef000:0x10000:$D/tagfinal_stack.bin \
      --dump-rec=51361:0x7ffff77ff000:0x201000:$D/tagfinal_heap.bin \
      --dump-rec=51361:0x7ffff77fb000:0x5000:$D/tagfinal_ca_rw.bin \
      --maps-out="$D/maps.txt" --trace-lib=libCoreADI.so --trace-rva=0x149170 \
      --trace-out="$D/end.trace.bin" -- $R/WORK/adi_native_offline $R/WORK/libs \
      >console.log 2>freeze.log
  ); then
    echo "$name native_failed"
    return 0
  fi
  echo "$name records=$(( $(stat -c %s "$D/end.trace.bin") / 984 ))"
}

make_case end1 tb-end1
make_case serial1 tb-serial1
make_case end-break1 tb-end-break1
make_case end-noaslr tb-end-noaslr
make_case write1 tb-write1

run_case end1 1794997800
run_case serial1 1794999600
run_case end-break1 1794999600
run_case end-noaslr 1794999600
run_case write1 1794999600

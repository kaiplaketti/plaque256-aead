#!/usr/bin/env bash
# cryptanalysis/v04_gpu2/run_all.sh - locked v04_gpu2 battery (PREREG.md), sequential on one GPU.
set -u
cd "$(dirname "$0")"
PY=~/.venvs/cuda-backends/bin/python
mkdir -p logs
{ date -u +%FT%TZ
  $PY gpu_multi.py lin 0 20; $PY gpu_multi.py lin 1 28
  $PY gpu_multi.py dl 2 20
  for R in 3 4 5; do $PY gpu_multi.py dl $R 28; done
  for R in 4 5 6; do $PY gpu_multi.py lin $R 32; done
  date -u +%FT%TZ; } > logs/gpu_multi.txt 2>&1

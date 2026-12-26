#!/bin/sh
# cryptanalysis/v04_lin_r3_calib/run_all.sh: locked run of PREREG.md (N = 2^44).
cd "$(dirname "$0")"
PY=~/.venvs/cuda-backends/bin/python
mkdir -p logs
date -u +%FT%TZ > logs/start.txt
$PY lincal.py run 44 > logs/run.txt 2>&1
echo "rc=$?" >> logs/run.txt
date -u +%FT%TZ >> logs/start.txt

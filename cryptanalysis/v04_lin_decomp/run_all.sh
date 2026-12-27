#!/bin/sh
# cryptanalysis/v04_lin_decomp/run_all.sh: locked run of PREREG.md (parts 1-3).
cd "$(dirname "$0")"
SMT=~/.venvs/plaque-smt/bin/python
GPU=~/.venvs/cuda-backends/bin/python
mkdir -p logs
date -u +%FT%TZ > logs/start.txt
# part 1 (CPU, in parallel with the GPU jobs)
$SMT hull.py 2 13 100000 1800 > logs/hull_R2.txt 2>&1 &
$SMT hull.py 3 26 100000 1800 > logs/hull_R3.txt 2>&1 &
$SMT hull.py 4 50 100000 1800 > logs/hull_R4.txt 2>&1 &
# parts 2 and 3 (GPU, one after the other)
$GPU decomp.py run 2 40 0x7630346400000010 0 > logs/decomp_R2_f0.txt 2>&1
$GPU decomp.py run 3 42 0x7630346400000011 0 > logs/decomp_R3_f0_A.txt 2>&1
$GPU decomp.py run 3 42 0x7630346400000012 0 > logs/decomp_R3_f0_B.txt 2>&1
$GPU decomp.py run 2 36 0x7630346400000020 1 > logs/decomp_R2_f1.txt 2>&1
$GPU decomp.py run 3 42 0x7630346400000021 1 > logs/decomp_R3_f1.txt 2>&1
wait
date -u +%FT%TZ >> logs/start.txt

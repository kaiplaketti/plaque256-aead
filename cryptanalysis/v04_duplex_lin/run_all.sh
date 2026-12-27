#!/bin/sh
# cryptanalysis/v04_duplex_lin/run_all.sh: locked run of PREREG.md 3-4.
set -e
cd "$(dirname "$0")"
SMT=~/.venvs/plaque-smt/bin/python
GPU=~/.venvs/cuda-backends/bin/python
mkdir -p logs
date -u +%FT%TZ > logs/start.txt
$SMT -P duplexlin.py selftest > logs/selftest_model.txt 2>&1
# wave A: primary, OUT = all, R = 2..8, both regimes, 7200 s per job
for G in 1 2; do for R in 2 3 4 5 6 7 8; do
  $SMT -P duplexlin.py search $G $R all 7200 > logs/search_D${G}_R${R}_all.txt 2>&1 &
done; done
wait
date -u +%FT%TZ >> logs/start.txt
# wave B: secondary, OUT = rate / cap, R = 2..5, both regimes, 3600 s per job
for G in 1 2; do for R in 2 3 4 5; do for O in rate cap; do
  $SMT -P duplexlin.py search $G $R $O 3600 > logs/search_D${G}_R${R}_${O}.txt 2>&1 &
done; done; done
wait
date -u +%FT%TZ >> logs/start.txt
# part 2: GPU measurement of every exact minimum with model weight <= 14
$GPU duplexmeas.py run logs > logs/measure.txt 2>&1
date -u +%FT%TZ >> logs/start.txt

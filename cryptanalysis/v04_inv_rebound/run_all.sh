#!/bin/sh
# cryptanalysis/v04_inv_rebound/run_all.sh: re-run of v04_inv_zerosum_rebound.c
# (unchanged since 2026-12-24) with a log; fixed thread count, since the
# per-thread seeding depends on it.
set -e
cd "$(dirname "$0")"
mkdir -p logs
export OMP_NUM_THREADS=16
gcc -O3 -march=native -fopenmp v04_inv_zerosum_rebound.c -lm -o v04_inv_zerosum_rebound
gcc -O2 -fopenmp -Dmain=rebound_main -o ref_check ref_check.c -lm
{ date -u +%FT%TZ; gcc --version | head -1; echo "OMP_NUM_THREADS=$OMP_NUM_THREADS"
  sha256sum v04_inv_zerosum_rebound.c
  ./ref_check
  ./v04_inv_zerosum_rebound
  date -u +%FT%TZ; } > logs/rebound.txt 2>&1

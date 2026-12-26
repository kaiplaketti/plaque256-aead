#!/bin/sh
# cryptanalysis/v04_rowparity/run_all.sh: locked run of PREREG.md 2.
set -e
cd "$(dirname "$0")"
mkdir -p logs
gcc -O2 -fopenmp -o rowpar rowpar.c -lm
{ date -u +%FT%TZ; gcc --version | head -1; ./rowpar 36; date -u +%FT%TZ; } > logs/rowpar.txt 2>&1

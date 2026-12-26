#!/usr/bin/env bash
# cryptanalysis/v04_night/run_all.sh JOB   (JOB = build | J1 | J2 | J3 | J4 | J5)
# Runs the locked v04_night battery (PREREG.md). Logs go to logs/ (not in git).
set -u
cd "$(dirname "$0")"
P=~/tools/PractRand-0.96/PractRand/RNG_test
PY=~/.venvs/cuda-backends/bin/python
mkdir -p logs
pr() {  # pr MODE R GB
    local n=$(( ($3 + 2) * 1073741824 ))
    { echo "# ./stream $1 $2 $n | RNG_test stdin64 -tlmin 256MB -tlmax $3GB"; date -u +%FT%TZ
      ./stream "$1" "$2" "$n" | "$P" stdin64 -tlmin 256MB -tlmax "$3"GB
      echo "rc=${PIPESTATUS[*]}"; date -u +%FT%TZ; } > "logs/pr_$1_r$2_$3g.txt" 2>&1
}
case "${1:-}" in
  build)
    gcc -O3 -march=native -Wall -Wextra -I../../include stream.c ../../src/plaque256.c ../../src/plaque256_perm.c -o stream
    gcc -O3 -march=native -fopenmp -Wall -Wextra rot.c -lm -o rot
    ./stream selftest && $PY gpu_lin.py selftest ;;
  J1) pr fwd 4 256 ;;
  J2) pr inv 3 16; pr inv 4 64; pr inv 5 64; pr inv 6 64; pr fwd 3 16 ;;
  J3) pr aead 8 64; pr fwd 5 128 ;;
  J4) { date -u +%FT%TZ; OMP_NUM_THREADS=10 ./rot 32 6; date -u +%FT%TZ; } > logs/rot_n32.txt 2>&1 ;;
  J5) { date -u +%FT%TZ; $PY gpu_lin.py 20 0; $PY gpu_lin.py 32 1 2 3; $PY gpu_lin.py 34 4 5; date -u +%FT%TZ; } > logs/gpu_lin.txt 2>&1 ;;
  *) echo "usage: $0 build|J1|J2|J3|J4|J5"; exit 2 ;;
esac

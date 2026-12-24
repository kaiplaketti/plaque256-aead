#!/usr/bin/env bash
# PLAQUE-256 v0.4.0 deep 4-part battery driver (cryptanalysis/V04_DEEP_AUDIT.md).
# SPDX-License-Identifier: MIT
# Run from the repository root:
#   bash cryptanalysis/v04_deep/run_all.sh build       # compile + check_ref + thresholds
#   bash cryptanalysis/v04_deep/run_all.sh practrand   # test 4b, 64 GiB at R = 4 (long, run in background)
#   bash cryptanalysis/v04_deep/run_all.sh main        # tests 1, 2, 3, 4a
set -euo pipefail
D=cryptanalysis/v04_deep
L=$D/logs
mkdir -p "$L" build
export OMP_NUM_THREADS=${OMP_NUM_THREADS:-12}
NICE="nice -n 10"
T="/usr/bin/time -f %e"
case "${1:-main}" in
build)
    for t in chain cube aead symm; do
        gcc -O3 -march=native -fopenmp $D/$t.c -lm -o build/v04d_$t
    done
    python3 $D/check_ref.py build/v04d_chain build/v04d_cube build/v04d_aead build/v04d_symm | tee "$L/check_ref.txt"
    for t in chain cube aead symm; do build/v04d_$t thresholds; done > "$L/thresholds.txt"
    git rev-parse HEAD > "$L/commit.txt"; git status --porcelain --untracked-files=no -- $D ref >> "$L/commit.txt"
    ;;
practrand)
    # 72 GiB of stream; RNG_test stops at 64 GiB (then the generator ends with SIGPIPE 141)
    set +o pipefail
    ( $T build/v04d_symm stream 4 77309411328 2> "$L/practrand_r4_gen.time" ) \
        | $T ~/tools/PractRand-0.96/PractRand/RNG_test stdin64 -multithreaded -tlmin 256MB -tlmax 64GB \
        > "$L/practrand_r4_64g.txt" 2> "$L/practrand_r4_64g.time"
    echo "pipe status: ${PIPESTATUS[*]}" >> "$L/practrand_r4_64g.txt"
    ;;
main)
    # test 1
    for R in 2 3 4 5 6; do $T $NICE build/v04d_chain chain $R 23 > "$L/chain_R$R.txt" 2> "$L/chain_R$R.time"; done
    for R in 2 3 4 5 6; do $T $NICE build/v04d_chain boom $R 23 > "$L/boom_R$R.txt" 2> "$L/boom_R$R.time"; done
    # test 2
    for R in 2 3 4 5; do $T $NICE build/v04d_cube cube $R > "$L/cube_R$R.txt" 2> "$L/cube_R$R.time"; done
    for R in 1 2 3 4; do $T $NICE build/v04d_cube anf $R > "$L/anf_R$R.txt" 2> "$L/anf_R$R.time"; done
    # test 3 (R = 1, 2 pipeline controls, R = 3 reduced control, R = 4, 5, 8 tested)
    for R in 1 2 3 4 5 8; do
        for m in diff misuse domain; do $T $NICE build/v04d_aead $m $R 18 > "$L/aead_${m}_R$R.txt" 2> "$L/aead_${m}_R$R.time"; done
    done
    # test 4a
    $T $NICE build/v04d_symm sym > "$L/sym.txt" 2> "$L/sym.time"
    for R in 1 2 3 4 8; do $T $NICE build/v04d_symm cycle $R 20 > "$L/cycle_R$R.txt" 2> "$L/cycle_R$R.time"; done
    ;;
*) echo "usage: $0 [build|practrand|main]" >&2; exit 2 ;;
esac

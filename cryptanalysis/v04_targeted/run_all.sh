#!/usr/bin/env bash
# PLAQUE-256 v0.4.0 targeted 1 h battery driver (cryptanalysis/V04_TARGETED_1H.md).
# SPDX-License-Identifier: MIT
# Run from the repository root:  bash cryptanalysis/v04_targeted/run_all.sh [main|calib]
set -euo pipefail
L=cryptanalysis/v04_targeted/logs
mkdir -p "$L" build
export OMP_NUM_THREADS=${OMP_NUM_THREADS:-10}
NICE="nice -n 10"
T="/usr/bin/time -f %e"
case "${1:-main}" in
main)
    for t in dl3 ddt rk; do
        gcc -O3 -march=native -fopenmp cryptanalysis/v04_targeted/$t.c -lm -o build/v04t_$t
    done
    python3 cryptanalysis/v04_targeted/check_ref.py build/v04t_dl3 build/v04t_ddt build/v04t_rk | tee "$L/check_ref.txt"
    git rev-parse HEAD > "$L/commit.txt"; git status --porcelain --untracked-files=no -- cryptanalysis/v04_targeted ref >> "$L/commit.txt"
    # test 1
    $T $NICE build/v04t_dl3 3 20 > "$L/dl3_R3.txt" 2> "$L/dl3_R3.time"
    for R in 4 5 6; do
        $T $NICE build/v04t_dl3 $R 23 --confirm 26 > "$L/dl3_R$R.txt" 2> "$L/dl3_R$R.time"
    done
    # test 2
    $T $NICE build/v04t_ddt ddt 26 > "$L/ddt.txt" 2> "$L/ddt.time"
    $T $NICE build/v04t_ddt table 26 --table "$L/ddt_table.txt" > "$L/ddt_table_run.txt" 2> "$L/ddt_table.time"
    # test 3
    for a in 2 3 4 5 8; do
        $T $NICE build/v04t_rk $a 17 > "$L/rk_a$a.txt" 2> "$L/rk_a$a.time"
    done
    ;;
calib)
    # post-hoc, not a preregistered test (V04_TARGETED_1H.md section 2.3)
    python3 cryptanalysis/v04_targeted/milp_calib.py "$L/ddt_table.txt" \
        cryptanalysis/v04_extra/logs/milp.jsonl cryptanalysis/v04_extra/logs/milp_gen600_posthoc.jsonl \
        > "$L/milp_calib_posthoc.txt"
    ;;
*) echo "usage: $0 [main|calib]" >&2; exit 2 ;;
esac

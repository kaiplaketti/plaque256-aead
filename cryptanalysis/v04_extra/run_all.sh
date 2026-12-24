#!/usr/bin/env bash
# PLAQUE-256 v0.4.0 extra audit driver (cryptanalysis/V04_EXTRA_AUDIT.md).
# SPDX-License-Identifier: MIT
# Run from the repository root:  bash cryptanalysis/v04_extra/run_all.sh <cpu|milp|neural>
# The three parts are independent and may run at the same time.
set -euo pipefail
L=cryptanalysis/v04_extra/logs
mkdir -p "$L" build
export OMP_NUM_THREADS=${OMP_NUM_THREADS:-6}
NICE="nice -n 15"
case "${1:-}" in
cpu)
    for t in rank4 linscan integral; do
        gcc -O3 -march=native -fopenmp cryptanalysis/v04_extra/$t.c -lm -o build/v04x_$t
    done
    python3 cryptanalysis/v04_extra/check_ref.py build/v04x_rank4 build/v04x_linscan build/v04x_integral \
        | tee "$L/check_ref.txt"
    for vr in "Y2 4" "Y2 3" "Y2 5" "V03 4" "V03 5"; do
        set -- $vr
        /usr/bin/time -v $NICE build/v04x_rank4 $1 $2 --flagged "$L/rank_${1}_R$2_flagged.txt" \
            > "$L/rank_${1}_R$2.txt" 2> "$L/rank_${1}_R$2.time"
    done
    for R in 0 1 2 3 4 5; do
        $NICE build/v04x_linscan Y2 $R 24 > "$L/linscan_Y2_R$R.txt"
    done
    $NICE build/v04x_integral integral > "$L/integral.txt"
    $NICE build/v04x_integral --dump-keys > "$L/keys_list.txt"
    $NICE build/v04x_integral keys 20 > "$L/keys.txt"
    ;;
milp)
    ~/.venvs/cuda-backends/bin/python -P cryptanalysis/v04_extra/milp_y2.py --selftest | tee "$L/milp_selftest.txt"
    $NICE ~/.venvs/cuda-backends/bin/python -P cryptanalysis/v04_extra/milp_y2.py --time-limit 60 --jobs 4 \
        --log "$L/milp.jsonl" > "$L/milp.txt"
    ;;
neural)
    ~/.venvs/pytorch-cu118/bin/python -P cryptanalysis/v04_extra/neural.py --selftest | tee "$L/neural_selftest.txt"
    rm -f "$L/neural.jsonl"
    $NICE ~/.venvs/pytorch-cu118/bin/python -P cryptanalysis/v04_extra/neural.py --rounds 2,3,4,5 --epochs 20 \
        --log "$L/neural.jsonl" > "$L/neural.txt"
    ;;
*) echo "usage: $0 cpu|milp|neural" >&2; exit 2 ;;
esac

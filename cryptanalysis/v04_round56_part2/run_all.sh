#!/usr/bin/env bash
# PLAQUE-256 v0.4.0 round 5-6 part 2 driver (cryptanalysis/v04_round56_part2/PREREG.md).
# SPDX-License-Identifier: MIT
# Run from the repository root:  bash cryptanalysis/v04_round56_part2/run_all.sh build|C1|C2|sums
set -euo pipefail
D=cryptanalysis/v04_round56_part2
L=$D/logs
mkdir -p "$L" build
export OMP_NUM_THREADS=${OMP_NUM_THREADS:-14}
NICE="nice -n 10"
T="/usr/bin/time -f %e"
case "${1:-}" in
build)
    for t in actmodel idverify2 zerosum; do gcc -O3 -march=native -fopenmp $D/$t.c -lm -o build/v0456b_$t; done
    python3 $D/check_ref.py build/v0456b_actmodel build/v0456b_idverify2 build/v0456b_zerosum | tee "$L/check_ref.txt"
    build/v0456b_zerosum thresholds > "$L/thresholds.txt"
    git rev-parse HEAD > "$L/commit_build.txt"
    ;;
C1)
    git rev-parse HEAD > "$L/commit_C1.txt"
    # engine 2: row table, its empirical check, search, verification
    python3 $D/rowtable.py > "$L/C1_rowtable.txt"
    $T $NICE build/v0456b_actmodel rowcheck "$L/C1_rowtable.txt" 24 > "$L/C1_rowcheck.txt" 2> "$L/C1_rowcheck.time"
    $T $NICE build/v0456b_actmodel search "$L/C1_rowtable.txt" "$L/C1_engine2_selection.txt" > "$L/C1_engine2_search.txt" 2> "$L/C1_engine2_search.time"
    $T $NICE build/v0456b_actmodel verify "$L/C1_rowtable.txt" "$L/C1_engine2_selection.txt" > "$L/C1_engine2_verify.txt" 2> "$L/C1_engine2_verify.time"
    # engine 1: wider patterns in the part-1 class + bit-0 model, verification, mutation control
    $T python3 $D/model_ext.py "$L/C1_engine1_spec.txt" 5 6 7 > "$L/C1_engine1_search.txt" 2> "$L/C1_engine1_search.time"
    $T $NICE build/v0456b_idverify2 states "$L/C1_engine1_spec.txt" > "$L/C1_engine1_states.txt" 2> "$L/C1_engine1_states.time"
    build/v0456b_idverify2 states "$L/C1_engine1_spec.txt" --mutate > "$L/C1_engine1_mutation.txt"
    $T $NICE build/v0456b_idverify2 e2e "$L/C1_engine1_spec.txt" > "$L/C1_engine1_e2e.txt" 2> "$L/C1_engine1_e2e.time"
    xz -9 -f "$L/C1_engine1_spec.txt"
    ;;
C2)
    git rev-parse HEAD > "$L/commit_C2.txt"
    $T $NICE build/v0456b_zerosum pilot > "$L/C2_pilot.txt" 2> "$L/C2_pilot.time"
    awk '$1=="CHOSEN"{print $2, $3}' "$L/C2_pilot.txt" | while read -r d p; do
        $T $NICE build/v0456b_zerosum main "$d" "$p" > "$L/C2_main_d$d.txt" 2> "$L/C2_main_d$d.time"
    done
    ;;
sums)
    (cd "$L" && rm -f SHA256SUMS && sha256sum $(ls | grep -v '^SHA256SUMS$') > SHA256SUMS)
    ;;
*) echo "usage: $0 build|C1|C2|sums" >&2; exit 2 ;;
esac

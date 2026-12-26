#!/usr/bin/env bash
# PLAQUE-256 v0.4.0 round 5-6 battery driver (cryptanalysis/v04_round56/PREREG.md).
# SPDX-License-Identifier: MIT
# Run from the repository root:
#   bash cryptanalysis/v04_round56/run_all.sh build   # compile, check_ref, thresholds
#   bash cryptanalysis/v04_round56/run_all.sh A       # test A: scan R = 2..6, A3 confirmation
#   bash cryptanalysis/v04_round56/run_all.sh B       # test B: model search, verification, mutation control
#   bash cryptanalysis/v04_round56/run_all.sh sums    # logs/SHA256SUMS
set -euo pipefail
D=cryptanalysis/v04_round56
L=$D/logs
mkdir -p "$L" build
export OMP_NUM_THREADS=${OMP_NUM_THREADS:-14}
NICE="nice -n 10"
T="/usr/bin/time -f %e"
case "${1:-}" in
build)
    for t in rotdiff idverify; do gcc -O3 -march=native -fopenmp $D/$t.c -lm -o build/v0456_$t; done
    python3 $D/check_ref.py build/v0456_rotdiff build/v0456_idverify | tee "$L/check_ref.txt"
    build/v0456_rotdiff thresholds > "$L/thresholds.txt"
    git rev-parse HEAD > "$L/commit_build.txt"
    ;;
A)
    git rev-parse HEAD > "$L/commit_A.txt"
    for R in 2 3 4 5 6; do $T $NICE build/v0456_rotdiff scan $R 23 > "$L/A_scan_R$R.txt" 2> "$L/A_scan_R$R.time"; done
    for R in 4 5 6; do
        C=$(awk '$1=="TOP"{printf "%s:%s:%s ", $3, $4, $5}' "$L/A_scan_R$R.txt")
        $T $NICE build/v0456_rotdiff confirm $R $C > "$L/A_confirm_R$R.txt" 2> "$L/A_confirm_R$R.time"
    done
    # zero-word cells, only if any were flagged at R = 4..6 (PREREG A3)
    M=$(cat "$L"/A_scan_R[456].txt | awk '/^# R=/{for(i=1;i<=NF;i++) if($i=="flagged") s+=$(i+1)} END{print s+0}')
    if [ "$M" -gt 0 ]; then
        for R in 4 5 6; do
            Z=$(awk '$1=="diff"{d=$2} $1=="zero"{for(i=3;i<=NF;i++){split($i,a,":"); sub("w","",a[1]); printf "%s:%s ", d, a[1]}}' "$L/A_scan_R$R.txt")
            # post-run fix (REPORT.md 3): was `[ -n "$Z" ] && ...`, which ended the script under set -e
            # when a round had no flagged cell (after R = 4; R = 5, 6 had none, so nothing was skipped)
            if [ -n "$Z" ]; then build/v0456_rotdiff confirmzw $R $M $Z > "$L/A_confirmzw_R$R.txt"; fi
        done
    fi
    ;;
B)
    git rev-parse HEAD > "$L/commit_B.txt"
    $T python3 $D/model.py search 3 4 5 6 7 > "$L/B_model_search.txt" 2> "$L/B_model_search.time"
    $T $NICE build/v0456_idverify states "$L/model_spec.txt" > "$L/B_verify_states.txt" 2> "$L/B_verify_states.time"
    $T $NICE build/v0456_idverify e2e "$L/model_spec.txt" > "$L/B_verify_e2e.txt" 2> "$L/B_verify_e2e.time"
    python3 $D/mutate_spec.py "$L/model_spec.txt" build/v0456_spec_mut.txt > "$L/B_mutation_control.txt"
    build/v0456_idverify states build/v0456_spec_mut.txt | tail -1 >> "$L/B_mutation_control.txt"
    xz -9 -k -f "$L/model_spec.txt" && rm "$L/model_spec.txt"
    ;;
sums)
    (cd "$L" && rm -f SHA256SUMS && sha256sum $(ls | grep -v '^SHA256SUMS$') > SHA256SUMS)
    ;;
*) echo "usage: $0 build|A|B|sums" >&2; exit 2 ;;
esac

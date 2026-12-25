#!/usr/bin/env bash
# PLAQUE-256 v0.4.0 SAT/SMT bit-level battery driver (cryptanalysis/v04_smt_bit/PREREG.md).
# SPDX-License-Identifier: MIT
# Run from the repository root:  bash cryptanalysis/v04_smt_bit/run_all.sh verify|D1D2|D3|D2b|sums
# Python: the venv ~/.venvs/plaque-smt (z3-solver, python-sat, bitwuzla); override with PY=...
set -euo pipefail
D=cryptanalysis/v04_smt_bit
L=$D/logs
PY=${PY:-$HOME/.venvs/plaque-smt/bin/python}
mkdir -p "$L" build
export OMP_NUM_THREADS=${OMP_NUM_THREADS:-14}
case "${1:-}" in
verify)
    git rev-parse HEAD > "$L/commit_verify.txt"
    $PY -c "import z3, pysat, bitwuzla, sys; print('python', sys.version.split()[0]); print('z3', z3.get_version_string()); print('pysat', pysat.__version__); print('bitwuzla', bitwuzla.version())" > "$L/versions.txt"
    gcc --version | head -1 >> "$L/versions.txt"
    gcc -O3 -march=native -fopenmp $D/d2b_measure.c -lm -o build/v04smt_d2b
    python3 $D/check_ref.py build/v04smt_d2b | tee "$L/check_ref.txt"
    (cd $D && $PY -u verify_models.py) | tee "$L/V_models.txt"
    ;;
D1D2)
    git rev-parse HEAD > "$L/commit_D1D2.txt"
    cd $D
    for j in 0 1 2 3; do for m in fixed any; do
        nice -n 5 $PY -u d1_row.py $j $m > logs/D1_row${j}_$m.txt 2>&1 &
    done; done
    for R in 1 2 3 4 5; do for m in fixed free; do
        nice -n 5 $PY -u d2_trail.py $R $m > logs/D2_trail_R${R}_$m.txt 2>&1 &
    done; done
    wait
    ;;
D3)
    git rev-parse HEAD > "$L/commit_D3.txt"
    cd $D
    $PY -u d3_id.py relaxed > logs/D3_relaxed.txt 2>&1 &
    $PY -u d3_id.py exact > logs/D3_exact.txt 2>&1 &
    wait
    ;;
D2b)
    git rev-parse HEAD > "$L/commit_D2b.txt"
    for R in 2 3 4; do for m in fixed free; do grep -h '^TRAIL' "$L/D2_trail_R${R}_$m.txt" || true; done; done > "$L/D2b_trails.txt"
    build/v04smt_d2b "$L/D2b_trails.txt" > "$L/D2b_measure.txt"
    ;;
sums)
    (cd "$L" && rm -f SHA256SUMS && sha256sum $(ls | grep -v '^SHA256SUMS$') > SHA256SUMS)
    ;;
*) echo "usage: $0 verify|D1D2|D3|D2b|sums" >&2; exit 2 ;;
esac

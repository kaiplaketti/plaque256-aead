#!/bin/sh
# cryptanalysis/v04_lintrail/run_all.sh: locked run of PREREG.md 3-4.
set -e
cd "$(dirname "$0")"
PY=~/.venvs/plaque-smt/bin/python
mkdir -p logs
gcc -O2 -fopenmp -o lincheck lincheck.c -lm
date -u +%FT%TZ > logs/start.txt
$PY -P lintrail.py selftest > logs/selftest.txt 2>&1
for R in 1 2 3 4 5 6 7 8; do
  $PY -P lintrail.py search $R > logs/search_R$R.txt 2>&1 &
done
wait
: > logs/lincheck.txt
for R in 1 2 3 4 5 6 7 8; do
  W=$(sed -n "s/^RESULT R=$R: exact min weight \([0-9]*\).*/\1/p" logs/search_R$R.txt)
  if [ -n "$W" ] && [ "$W" -le 16 ]; then
    M=$(sed -n "s/^TRAIL R=$R IN \(.*\) OUT \(.*\)$/\1 \2/p" logs/search_R$R.txt)
    echo "# R=$R model weight $W" >> logs/lincheck.txt
    ./lincheck $R 36 $M >> logs/lincheck.txt 2>&1
  fi
done
date -u +%FT%TZ >> logs/start.txt

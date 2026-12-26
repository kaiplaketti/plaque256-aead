#!/usr/bin/env bash
# cryptanalysis/v04_invpr/run_all.sh: locked run of PREREG.md (J0 build/selftest,
# J1 layout matrix, J2 per-word localization). Logs in logs/ (not in git).
set -u
cd "$(dirname "$0")"
P=~/tools/PractRand-0.96/PractRand/RNG_test
mkdir -p logs
pr() {  # pr BASE CW GB [WORD]
    local n=$(( ($3 + 2) * 1073741824 )) w=${4:--1} f
    if [ "$w" = -1 ]; then f="logs/j1_$1_p$2.txt"; else f="logs/j2_$1_p$2_w$w.txt"; fi
    { echo "# ./istream $1 $2 4 $n $w | RNG_test stdin64 -tlmin 256MB -tlmax $3GB"; date -u +%FT%TZ
      ./istream "$1" "$2" 4 "$n" "$w" | "$P" stdin64 -tlmin 256MB -tlmax "$3"GB
      echo "rc=${PIPESTATUS[*]}"; date -u +%FT%TZ; } > "$f" 2>&1
}
export -f pr; export P
date -u +%FT%TZ > logs/start.txt
# J0
gcc -O3 -march=native -Wall -Wextra istream.c -o istream
{ ./istream selftest
  cmp <(./istream orig 0 4 67108864) <(../v04_night/stream inv 4 67108864) \
    && echo "orig P=0 first 64 MiB == v04_night stream inv 4: PASS" || echo "... FAIL"; } > logs/selftest.txt 2>&1
grep -q FAIL logs/selftest.txt && { echo "selftest FAIL"; exit 1; }
# J1: 3 bases x counter word {0,4,8,12}, 16 GiB, 6 in parallel
for b in orig s1 s2; do for c in 0 4 8 12; do echo "$b $c"; done; done \
  | xargs -P 6 -L 1 bash -c 'pr "$0" "$1" 16'
# J2: per output word, 4 GiB, for orig P=0 and every J1 stream that FAILed
for f in logs/j1_*.txt; do
  if grep -q 'FAIL' "$f"; then
    t=${f#logs/j1_}; t=${t%.txt}; b=${t%_p*}; c=${t#*_p}
    for w in $(seq 0 15); do echo "$b $c $w"; done
  fi
done | sort -u > logs/j2_list.txt
grep -q '^orig 0 ' logs/j2_list.txt || for w in $(seq 0 15); do echo "orig 0 $w"; done >> logs/j2_list.txt
xargs -P 8 -L 1 bash -c 'pr "$0" "$1" 4 "$2"' < logs/j2_list.txt
date -u +%FT%TZ >> logs/start.txt

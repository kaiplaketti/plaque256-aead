# Cortex-M0 software timings

Run from the repository root with the dependencies for `make m0` and Capstone 5.
The scripts use the Unicorn emulator and a zero-wait-state instruction model.
The two cycle columns assume one and 32 cycles for MULS, respectively.
The results are estimates. Use the Pico example for board measurements.

```sh
make test m0
python3 -B benchmarks/m0/variants.py
python3 -B benchmarks/m0/test_ops.py
python3 -B benchmarks/m0/arm.py > build/metrics.csv
```

Experiment 163 uses variant 0 as its baseline. For variants 0–7 the flag
bits select the state wipe (1), seed (2) and key injection (4). Variants 8
and 9 change the injection schedule to 3+3+2 words or a two-word loop.
Variant 10 adds variable-length buffer clearing to variant 8 and is the
default Pico build.

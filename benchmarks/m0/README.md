# Cortex-M0 software timings

Run from the repository root with the dependencies for `make m0` and Capstone 5.
The scripts use the Unicorn emulator and a zero-wait-state instruction model.
The two cycle columns assume one and 32 cycles for MULS, respectively.
The results are estimates. Use the Pico example for board measurements.

```sh
make test m0
python3 -B benchmarks/m0/variants.py
python3 -B benchmarks/m0/test_ops.py
python3 -B tests/test_blocks.py
python3 -B benchmarks/m0/arm.py > build/metrics.csv
```

Experiment 164 uses the selected experiment 163 implementation as variant 0.
Variant 1 groups state transfers, variant 2 joins the block operation to the
permutation and variant 3 also groups source loads. The Pico build uses
variant 4, which keeps the first four state words in registers until use.

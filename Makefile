# SPDX-License-Identifier: MIT
CC ?= cc
AR ?= ar
ARM_PREFIX ?= arm-none-eabi-
ARM_CC := $(ARM_PREFIX)gcc
PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)
CFLAGS ?= -O2
WARN := -std=c99 -Wall -Wextra -Wpedantic
INC := -DSAVE_STATE -DSHORT_REPLAY -DWORD_TAIL -Iinclude
C_SRC := src/plaque256.c src/plaque256_perm.c
HDR := include/plaque256.h include/j7.h
ASM := src/arch/cortex_m0/plaque256_block.S src/arch/cortex_m0/plaque256_perm.s
M0 := build/m0
M0FLAGS := $(INC) $(WARN) -Os -mcpu=cortex-m0 -mthumb -ffreestanding \
           -frename-registers -fno-tree-loop-distribute-patterns -fno-move-loop-invariants
SAN := -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
       -fno-sanitize-recover=all -fno-pie -no-pie
LWC := vectors/LWC_AEAD_KAT_256_96.txt
FIX := vectors/experiment_158.txt

.PHONY: all test check-python normal portable sanitize m0 measured pico clean
all: build/libplaque256.a

build $(M0):
	mkdir -p $@

build/%.o: src/%.c $(HDR) | build
	$(CC) $(CPPFLAGS) $(INC) $(CFLAGS) $(WARN) -c $< -o $@
build/libplaque256.a: build/plaque256.o build/plaque256_perm.o
	rm -f $@
	$(AR) rcs $@ $^

check-python:
	$(PYTHON) -B vectors/check.py
	$(PYTHON) -B benchmarks/check_tables.py
build/test_%: tests/test_%.c build/libplaque256.a $(HDR) | build
	$(CC) $(CPPFLAGS) $(INC) $(CFLAGS) $(WARN) $< build/libplaque256.a $(LDFLAGS) -o $@
build/portable_%: tests/test_%.c $(C_SRC) $(HDR) | build
	$(CC) $(CPPFLAGS) $(INC) $(CFLAGS) $(WARN) -DPLAQUE256_PORTABLE $< $(C_SRC) $(LDFLAGS) -o $@
build/san_%: tests/test_%.c $(C_SRC) $(HDR) | build
	$(CC) $(CPPFLAGS) $(INC) $(WARN) $(SAN) $< $(C_SRC) $(LDFLAGS) -o $@

define run_suite
	build/$(1)_aead
	build/$(1)_kat $(LWC) 1089
	build/$(1)_kat $(FIX) 14
endef
normal: build/test_aead build/test_kat
	$(call run_suite,test)
portable: build/portable_aead build/portable_kat
	$(call run_suite,portable)
sanitize: build/san_aead build/san_kat
	$(call run_suite,san)
test: check-python normal portable sanitize

OPSFLAGS := -DPLAQUE256_CTX_REPLAY -DSAVE_STATE -DSHORT_REPLAY -DWORD_TAIL -DFAST_WIPE -DFAST_SEED -DFAST_INJECT -DINJECT3 -DFAST_BUFFER_WIPE -DBLOCK_ASM -DBLOCK_JOIN -DBLOCK_QUAD -DBLOCK_KEEP
$(M0)/ops.o: src/arch/cortex_m0/plaque256_ops.S src/arch/cortex_m0/replay_names.h | $(M0)
	$(ARM_CC) -mcpu=cortex-m0 -mthumb $(OPSFLAGS) -c $< -o $@
$(M0)/plaque256.o: src/plaque256.c $(HDR) | $(M0)
	$(ARM_CC) $(M0FLAGS) -DPLAQUE256_THUMB_TAKE $(OPSFLAGS) -c $< -o $@
$(M0)/perm.o: $(ASM) | $(M0)
	$(ARM_CC) -mcpu=cortex-m0 -mthumb $(OPSFLAGS) -c $< -o $@
$(M0)/take.o: src/arch/cortex_m0/plaque256_take_entry.S src/arch/cortex_m0/plaque256_take.s src/arch/cortex_m0/replay_names.h | $(M0)
	$(ARM_CC) -mcpu=cortex-m0 -mthumb $(OPSFLAGS) -c $< -o $@
$(M0)/libplaque256.a: $(M0)/plaque256.o $(M0)/perm.o $(M0)/take.o $(M0)/ops.o
	rm -f $@
	$(ARM_PREFIX)ar rcs $@ $^
$(M0)/library.elf: $(M0)/libplaque256.a examples/pico/image.ld
	$(ARM_CC) $(M0FLAGS) -nostdlib -Wl,-e,plaque256_r_seal,-T,examples/pico/image.ld,--build-id=none,-z,noexecstack \
	  -Wl,--whole-archive $< -Wl,--no-whole-archive -lgcc -o $@
measured: | $(M0)
	$(PYTHON) -B examples/pico/build_image.py $(M0) $(ARM_CC)
m0: $(M0)/library.elf measured
	$(ARM_PREFIX)size $(M0)/library.elf $(M0)/measured.elf $(M0)/perm.o
	$(PYTHON) -B tests/test_m0.py $(M0)

pico:
	cmake -S examples/pico -B build/pico -G Ninja -DPICO_BOARD=pico \
	  -DCMAKE_BUILD_TYPE=Release -DPython3_EXECUTABLE="$$($(PYTHON) -c 'import sys; print(sys.executable)')"
	cmake --build build/pico
.PHONY: check-pico
check-pico:
	$(PYTHON) -B tests/test_pico.py build/pico

clean:
	$(RM) -r build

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
ASM := src/plaque256_m0.S
M0 = build/m0
# Host builds keep SAVE_STATE. Cortex-M0 C frames stay inside 168 B without
# that snapshot. The Thumb-1 V2 permutation itself uses 16 B.
M0FLAGS := -Iinclude $(WARN) -Os -mcpu=cortex-m0 -mthumb -ffreestanding \
           -frename-registers -fno-tree-loop-distribute-patterns -fno-move-loop-invariants
SAN := -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
       -fno-sanitize-recover=all -fno-pie -no-pie
LWC := vectors/LWC_AEAD_KAT_256_96_v040_normal.txt
FIX := vectors/LWC_AEAD_KAT_256_96_v040_extra_safe.txt
WYC := vectors/wycheproof_plaque256_v040.json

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
	build/$(1)_kat $(LWC) 1089 8
	build/$(1)_kat $(FIX) 1089 12
	build/$(1)_wycheproof $(WYC) 20
endef
normal: build/test_aead build/test_kat build/test_wycheproof
	$(call run_suite,test)
portable: build/portable_aead build/portable_kat build/portable_wycheproof
	$(call run_suite,portable)
sanitize: build/san_aead build/san_kat build/san_wycheproof
	$(call run_suite,san)
test: check-python normal portable sanitize

$(M0)/plaque256.o: src/plaque256.c $(HDR) | $(M0)
	$(ARM_CC) $(M0FLAGS) $(CORE_FLAGS) -DPLAQUE256_THUMB_TAKE -c $< -o $@
$(M0)/perm.o: $(ASM) src/plaque256_rounds.inc src/arch/cortex_m0/plaque256_fast.inc | $(M0)
	$(ARM_CC) -mcpu=cortex-m0 -mthumb $(CORE_FLAGS) -c $< -o $@
$(M0)/take.o: src/arch/cortex_m0/plaque256_take.s | $(M0)
	$(ARM_CC) -mcpu=cortex-m0 -mthumb -c $< -o $@
$(M0)/ops.o: src/arch/cortex_m0/plaque256_ops.S | $(M0)
	$(ARM_CC) -mcpu=cortex-m0 -mthumb -c $< -o $@
$(M0)/libplaque256.a: $(M0)/plaque256.o $(M0)/perm.o $(M0)/take.o $(PACKET_OBJ)
	rm -f $@
	$(ARM_PREFIX)ar rcs $@ $^
$(M0)/library.elf: $(M0)/libplaque256.a examples/pico/image.ld
	$(ARM_CC) $(M0FLAGS) -nostdlib -Wl,-T,examples/pico/image.ld,--build-id=none,-z,noexecstack \
	  -Wl,--whole-archive $< -Wl,--no-whole-archive -lgcc -o $@
measured: | $(M0)
	$(PYTHON) -B examples/pico/build_image.py $(M0) $(ARM_CC) $(IMAGE_FLAGS)
m0: $(M0)/library.elf measured
	$(ARM_PREFIX)size $(M0)/library.elf $(M0)/measured.elf $(M0)/perm.o
	$(PYTHON) -B tests/test_m0.py $(M0)

# Pico SDK lookup: honor an explicit PICO_SDK_PATH, then probe common checkout
# locations, and fail with a clear message instead of a bare CMake error.
PICO_SDK_PATH ?= $(firstword $(wildcard $(HOME)/pico-sdk \
  $(HOME)/.cache/koe073/pico-sdk /opt/pico-sdk /usr/local/pico-sdk))
ifneq ($(filter pico,$(MAKECMDGOALS)),)
ifeq ($(strip $(PICO_SDK_PATH)),)
$(error PICO_SDK_PATH is not set and no Pico SDK checkout was found under $(HOME)/pico-sdk, $(HOME)/.cache/koe073/pico-sdk, /opt/pico-sdk or /usr/local/pico-sdk)
endif
endif

PLAQUE256_M0_FAST ?= OFF
PICO_PROFILE ?= normal
PICO_DIR := build/pico$(if $(filter ON,$(PLAQUE256_M0_FAST)),-fast)$(if $(filter extra_safe,$(PICO_PROFILE)),-extra_safe)$(if $(PICO_RIVALS),-rivals)

# Host CFLAGS from a Conda environment (e.g. -march=nocona) break the ARM
# cross toolchain, so strip them from the CMake invocation.
PICO_ENV := env -u CFLAGS -u CPPFLAGS -u CXXFLAGS -u LDFLAGS -u CPATH -u LIBRARY_PATH

pico:
	$(PICO_ENV) cmake -S examples/pico -B $(PICO_DIR) -G Ninja -DPICO_BOARD=pico -DPLAQUE256_M0_FAST=$(PLAQUE256_M0_FAST) -DPICO_PROFILE=$(PICO_PROFILE) \
	  -DPICO_RIVALS="$(PICO_RIVALS)" \
	  -DPICO_SDK_PATH="$(PICO_SDK_PATH)" \
	  -DCMAKE_BUILD_TYPE=Release -DPython3_EXECUTABLE="$$($(PYTHON) -c 'import sys; print(sys.executable)')"
	$(PICO_ENV) cmake --build $(PICO_DIR)
.PHONY: check-pico
check-pico:
	$(PYTHON) -B tests/test_pico.py $(PICO_DIR) $(PICO_PROFILE) $(PLAQUE256_M0_FAST)

clean:
	$(RM) -r build

SUPERCOP := supercop/crypto_aead
build/sup_%: tests/test_supercop.c $(SUPERCOP)/plaque256v40%/ref/encrypt.c $(SUPERCOP)/plaque256v40%/ref/plaque256.c $(SUPERCOP)/plaque256v40%/ref/plaque256_perm.c $(SUPERCOP)/plaque256v40%/ref/plaque256.h $(SUPERCOP)/plaque256v40%/ref/api.h tests/supercop_stub/crypto_aead.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(SAN) -Itests/supercop_stub -I$(SUPERCOP)/plaque256v40$*/ref $< $(SUPERCOP)/plaque256v40$*/ref/encrypt.c $(SUPERCOP)/plaque256v40$*/ref/plaque256.c $(SUPERCOP)/plaque256v40$*/ref/plaque256_perm.c $(LDFLAGS) -o $@
.PHONY: supercop
supercop: build/sup_normal build/sup_extrasafe
	build/sup_normal $(LWC) 1089
	build/sup_extrasafe $(FIX) 1089

.PHONY: m0-fast m4 rv32 rv32-c3
m0-fast:
	$(MAKE) m0 M0=build/m0-fast CORE_FLAGS=-DPLAQUE256_M0_FAST IMAGE_FLAGS=--fast PACKET_OBJ=build/m0-fast/ops.o

RV_PREFIX ?= riscv64-unknown-elf-
PLAQUE256_RV_ARCH ?= rv32im_zbb
m4: CROSS := $(ARM_PREFIX)
m4: ISA := -mcpu=cortex-m4 -mthumb
m4: CORE := src/plaque256_m4.S
m4: DEST := build/m4
rv32: CROSS := $(RV_PREFIX)
rv32: ISA := -march=$(PLAQUE256_RV_ARCH) -mabi=ilp32
rv32: CORE := src/plaque256_rv32.S
rv32: DEST := build/$(PLAQUE256_RV_ARCH)
rv32-c3: CROSS := $(RV_PREFIX)
rv32-c3: ISA := -march=rv32imc -mabi=ilp32
rv32-c3: CORE := src/plaque256_rv32_c3.S
rv32-c3: DEST := build/rv32imc-c3
m4 rv32 rv32-c3: $(HDR) src/plaque256.c src/plaque256_rounds.inc
	mkdir -p $(DEST)
	$(CROSS)gcc $(ISA) $(WARN) $(INC) -Os -ffreestanding -c src/plaque256.c -o $(DEST)/aead.o
	$(CROSS)gcc $(ISA) -c $(CORE) -o $(DEST)/perm.o
	rm -f $(DEST)/libplaque256.a
	$(CROSS)ar rcs $(DEST)/libplaque256.a $(DEST)/aead.o $(DEST)/perm.o
	$(CROSS)size $(DEST)/libplaque256.a

ifeq ($(PLAQUE256_CORTEX_M4),ON)
.DEFAULT_GOAL := m4
endif
ifeq ($(PLAQUE256_RISCV32),ON)
.DEFAULT_GOAL := rv32
endif

.PHONY: check-m4 check-rv32
check-m4: m4
	$(ARM_CC) -mcpu=cortex-m4 -mthumb -nostdlib -Wl,-T,examples/pico/image.ld,--build-id=none,-z,noexecstack \
	    -Wl,--whole-archive build/m4/libplaque256.a -Wl,--no-whole-archive -lgcc -o build/m4/library.elf
	$(PYTHON) -B tests/test_m0.py build/m4 --m4

check-rv32: rv32
	$(PYTHON) -B tests/test_rv32.py build/$(PLAQUE256_RV_ARCH) $(PLAQUE256_RV_ARCH) $(RV_PREFIX)gcc

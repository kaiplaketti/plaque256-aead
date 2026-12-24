cmake_minimum_required(VERSION 3.16)
set(PICO_NO_PICOTOOL 1)
if(NOT PICO_SDK_PATH)
    set(PICO_SDK_PATH "$ENV{PICO_SDK_PATH}")
endif()
include("${PICO_SDK_PATH}/external/pico_sdk_import.cmake")
project(plaque256_pico C CXX ASM)
set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
pico_sdk_init()
if(NOT PICO_RP2040)
    message(FATAL_ERROR "Select a Raspberry Pi Pico with RP2040")
endif()
find_package(Python3 REQUIRED COMPONENTS Interpreter)
set(ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../..")
set(CORES "${CMAKE_CURRENT_BINARY_DIR}/cores")
option(PLAQUE256_M0_FAST "Use the unrolled V2_C core" OFF)
set(PICO_PROFILE normal CACHE STRING "PLAQUE-256 packet profile")
if(NOT PICO_PROFILE MATCHES "^(normal|extra_safe)$")
    message(FATAL_ERROR "PICO_PROFILE must be normal or extra_safe")
endif()
set(PICO_PERM V03 CACHE STRING "V03, or research candidate V04_Y1 / V04_Y2 / V04_Y2_XOR")
if(NOT PICO_PERM MATCHES "^(V03|V04_Y1|V04_Y2|V04_Y2_XOR)$")
    message(FATAL_ERROR "PICO_PERM must be V03, V04_Y1, V04_Y2 or V04_Y2_XOR")
endif()
set(IMAGE_ARGS --profile "${PICO_PROFILE}" --perm "${PICO_PERM}")
if(PLAQUE256_M0_FAST)
    list(APPEND IMAGE_ARGS --fast)
endif()
set(PICO_RIVALS "" CACHE PATH "Experiment 168 directory: also measure its Ascon, ChaCha and AES kernels")
if(PICO_RIVALS)
    list(APPEND IMAGE_ARGS --rivals "${PICO_RIVALS}")
endif()
add_custom_command(
    OUTPUT "${CORES}/kernels.s" "${CORES}/kernels.h"
    BYPRODUCTS "${CORES}/measured.elf" "${CORES}/measured.bin"
    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/build_image.py"
            "${CORES}" "${CMAKE_C_COMPILER}" ${IMAGE_ARGS}
    DEPENDS build_image.py packet.c packet.h image.ld
            "${ROOT}/ref/plaque256_ref.py"
            "${ROOT}/src/arch/cortex_m0/plaque256_fast.inc"
            "${ROOT}/src/arch/cortex_m0/plaque256_ops.S"
            "${ROOT}/include/plaque256.h" "${ROOT}/src/plaque256.c"
            "${ROOT}/src/plaque256_rounds.inc"
            "${ROOT}/src/plaque256_m0.S"
            "${ROOT}/src/v04/plaque256_m0_v04.S"
            "${ROOT}/src/v04/plaque256_fast_v04.inc"
            "${ROOT}/src/v04/plaque256_compact_y1.inc"
            "${ROOT}/src/v04/plaque256_compact_y2.inc"
            "${ROOT}/src/v04/plaque256_compact_y3.inc"
            "${ROOT}/cryptanalysis/v04_m0/ref_v04.py"
    VERBATIM)
add_executable(pico_160 main.c probe.s "${CORES}/kernels.s" "${CORES}/kernels.h")
target_include_directories(pico_160 PRIVATE "${CORES}" "${CMAKE_CURRENT_SOURCE_DIR}")
set_source_files_properties(main.c PROPERTIES COMPILE_OPTIONS "-O2;-Wall;-Wextra;-Wformat=2")
target_link_options(pico_160 PRIVATE -Wl,-z,noexecstack)
pico_enable_stdio_usb(pico_160 1)
pico_enable_stdio_uart(pico_160 0)
target_link_libraries(pico_160 PRIVATE pico_stdlib pico_bootrom hardware_xip_cache hardware_clocks)
pico_add_extra_outputs(pico_160)
add_custom_command(TARGET pico_160 POST_BUILD
  COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/elf_to_uf2.py"
          $<TARGET_FILE:pico_160> "${CMAKE_CURRENT_BINARY_DIR}/pico_160.uf2"
  VERBATIM)

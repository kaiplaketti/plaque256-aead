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
add_custom_command(
    OUTPUT "${CORES}/kernels.s" "${CORES}/kernels.h"
    BYPRODUCTS "${CORES}/measured.elf" "${CORES}/measured.bin"
    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/build_image.py"
            "${CORES}" "${CMAKE_C_COMPILER}"
    DEPENDS build_image.py packet.c packet.h image.ld
            "${ROOT}/vectors/experiment_158.txt"
            "${ROOT}/include/plaque256.h" "${ROOT}/src/plaque256.c"
            "${ROOT}/src/arch/cortex_m0/replay_names.h"
            "${ROOT}/src/arch/cortex_m0/plaque256_ops.S"
            "${ROOT}/src/arch/cortex_m0/plaque256_block.S"
            "${ROOT}/src/arch/cortex_m0/plaque256_perm.s"
    VERBATIM)
add_executable(pico_167 main.c probe.s "${CORES}/kernels.s" "${CORES}/kernels.h")
target_include_directories(pico_167 PRIVATE "${CORES}" "${CMAKE_CURRENT_SOURCE_DIR}")
set_source_files_properties(main.c PROPERTIES COMPILE_OPTIONS "-O2;-Wall;-Wextra;-Wformat=2")
target_link_options(pico_167 PRIVATE -Wl,-z,noexecstack)
pico_enable_stdio_usb(pico_167 1)
pico_enable_stdio_uart(pico_167 0)
target_link_libraries(pico_167 PRIVATE pico_stdlib hardware_xip_cache hardware_clocks)
pico_add_extra_outputs(pico_167)
add_custom_command(TARGET pico_167 POST_BUILD
  COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/elf_to_uf2.py"
          $<TARGET_FILE:pico_167> "${CMAKE_CURRENT_BINARY_DIR}/pico_167.uf2"
  VERBATIM)

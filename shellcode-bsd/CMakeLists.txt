cmake_minimum_required(VERSION 3.16)
project(icmp_shellcode_bsd C)

# This builds FreeBSD x64 shellcode for the ICMP listener.
# The output is a raw .bin file containing position-independent code
# that can be loaded and executed by the Tuoni DEF FreeBSD agent.
#
# Build (cross-compile from Linux):
#   mkdir -p build-x64 && cd build-x64
#   cmake ..
#   cmake --build .
#
# Output: icmp_shellcode_bsd_x64.bin (raw shellcode)

set(CMAKE_C_STANDARD 11)

# Monocypher sources (shared with other shellcode variants)
set(MONOCYPHER_DIR "${CMAKE_SOURCE_DIR}/../agent/third_party/monocypher")

# Sources — unity build for PIC (no GOT/PLT cross-TU references)
set(SHELLCODE_SOURCES
    src/shellcode_unity.c
    ${MONOCYPHER_DIR}/monocypher.c
)

# Include paths
include_directories(
    include
    ${MONOCYPHER_DIR}
)

# Compile flags for position-independent shellcode
add_compile_options(
    -Os
    -fPIC
    -fno-stack-protector
    -fno-ident
    -fno-asynchronous-unwind-tables
    -ffunction-sections
    -fdata-sections
    -fno-builtin
    -ffreestanding
    -Wall
    -Wno-unused-function
)

add_executable(icmp_shellcode_bsd ${SHELLCODE_SOURCES})

set(ENTRY_SYMBOL "shellcode_entry")
set(SHELLCODE_OUTPUT "icmp_shellcode_bsd_x64.bin")

target_link_options(icmp_shellcode_bsd PRIVATE
    -nostdlib
    -nostartfiles
    -static
    -Wl,--gc-sections
    -Wl,-e,${ENTRY_SYMBOL}
    -Wl,-s
    -Wl,--build-id=none
)

# Extract raw binary from ELF — just the loadable code
add_custom_command(TARGET icmp_shellcode_bsd POST_BUILD
    COMMAND ${CMAKE_OBJCOPY}
            -O binary
            -j .text
            -j .text.entry
            -j .rodata
            $<TARGET_FILE:icmp_shellcode_bsd>
            ${CMAKE_BINARY_DIR}/${SHELLCODE_OUTPUT}
    COMMENT "Extracting raw BSD shellcode binary"
)

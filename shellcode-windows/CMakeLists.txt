cmake_minimum_required(VERSION 3.16)
project(icmp_listener_shellcode C)

# This builds Windows shellcode for the ICMP listener.
# The output is a raw .bin file containing position-independent code
# that can be loaded and executed by the Tuoni default agent.
#
# Build:
#   mkdir build && cd build
#   cmake .. -DCMAKE_TOOLCHAIN_FILE=../toolchain-mingw64.cmake
#   cmake --build .
#
# Output: icmp_shellcode_x64.bin (raw shellcode)

set(CMAKE_C_STANDARD 11)

# Monocypher sources (reuse from agent third_party)
set(MONOCYPHER_DIR "${CMAKE_SOURCE_DIR}/../agent/third_party/monocypher")

# Sources — unity build eliminates .refptr relocations for cross-TU globals
set(SHELLCODE_SOURCES
    src/shellcode_unity.c
    ${MONOCYPHER_DIR}/monocypher.c
)

# Include paths
include_directories(
    include
    ${MONOCYPHER_DIR}
)

# Compile flags for position-independent shellcode:
# - No CRT startup code (-nostartfiles)
# - No standard library (-nostdlib)
# - No stack protector (not available in shellcode)
# - Position independent code (-fPIC)
# - All code in .text section (-fno-data-sections uses .text for everything)
# - Optimize for size (-Os)
# - No exceptions (-fno-exceptions)
# - No RTTI (-fno-rtti equivalent for C)
add_compile_options(
    -Os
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

# Build as a shared library (DLL) first, then extract shellcode
add_executable(icmp_shellcode ${SHELLCODE_SOURCES})
# target_compile_definitions(icmp_shellcode PRIVATE SC_DEBUG)

if(CMAKE_SYSTEM_PROCESSOR STREQUAL "i686")
    # x86: stdcall decoration adds underscore prefix and @0 suffix
    set(ENTRY_SYMBOL "_shellcode_entry@0")
    set(SHELLCODE_OUTPUT "icmp_shellcode_x86.bin")
else()
    set(ENTRY_SYMBOL "shellcode_entry")
    set(SHELLCODE_OUTPUT "icmp_shellcode_x64.bin")
endif()

target_link_options(icmp_shellcode PRIVATE
    -nostdlib
    -nostartfiles
    -Wl,--gc-sections
    -Wl,-e,${ENTRY_SYMBOL}
    -Wl,--no-seh
    -Wl,-s
    -Wl,--section-alignment,16
    -Wl,--file-alignment,16
    -Wl,--disable-auto-import
    -Wl,--disable-runtime-pseudo-reloc
)

# Strip the PE into a raw .bin containing just the code
# We use objcopy to extract the .text section as flat binary
add_custom_command(TARGET icmp_shellcode POST_BUILD
    COMMAND ${CMAKE_OBJCOPY}
            --remove-section=.idata
            --remove-section=.reloc
            -O binary
            $<TARGET_FILE:icmp_shellcode>
            ${CMAKE_BINARY_DIR}/${SHELLCODE_OUTPUT}
    COMMENT "Extracting raw shellcode binary (stripping empty PE sections)"
)

# NOTE: The Tuoni framework applies its own XOR (0x55) when embedding shellcode in
# the agent TLV (field 0x03). The agent XOR-decodes at runtime to recover raw shellcode.
# We must NOT pre-XOR here — that would result in double-XOR (raw→XOR→framework XOR→raw
# in resource→agent XOR decode→XOR'd=garbage). The Java plugin patches the pipe name
# marker in the raw binary.

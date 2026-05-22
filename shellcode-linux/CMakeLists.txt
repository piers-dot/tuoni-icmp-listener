cmake_minimum_required(VERSION 3.16)
project(icmp_shellcode_linux C)

# This builds a Linux x64 shared library (.so) for the ICMP listener.
# The DEF agent loads it via its ELF loader (memfd + dlopen-style).
#
# Build (on Linux x64):
#   mkdir -p build-x64 && cd build-x64
#   cmake ..
#   cmake --build .
#
# Output: icmp_shellcode_linux_x64.so (ELF shared library)

set(CMAKE_C_STANDARD 11)

# Monocypher sources (shared with Windows shellcode)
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

# Build as shared library (.so) — the DEF agent loads via its ELF loader
add_library(icmp_shellcode_linux SHARED ${SHELLCODE_SOURCES})

set(SHELLCODE_OUTPUT "icmp_shellcode_linux_x64.so")

target_link_options(icmp_shellcode_linux PRIVATE
    -nostdlib
    -nostartfiles
    -Wl,--gc-sections
    -Wl,-s
    -Wl,--build-id=none
    -Wl,--no-undefined
)

# Copy the .so to the build dir with the expected name
add_custom_command(TARGET icmp_shellcode_linux POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy
            $<TARGET_FILE:icmp_shellcode_linux>
            ${CMAKE_BINARY_DIR}/${SHELLCODE_OUTPUT}
    COMMENT "Copying Linux shellcode shared library"
)

cmake_minimum_required(VERSION 3.20)
project(icmp_implant C)

set(CMAKE_C_STANDARD 11)

set(MONOCYPHER_DIR "${CMAKE_SOURCE_DIR}/../agent/third_party/monocypher")

add_library(icmp_implant SHARED
    src/icmp_implant.c
    ${MONOCYPHER_DIR}/monocypher.c
)

target_include_directories(icmp_implant PRIVATE
    include
    ${MONOCYPHER_DIR}
)

set_target_properties(icmp_implant PROPERTIES
    OUTPUT_NAME "icmp_implant"
    SUFFIX ".dylib"
    PREFIX ""
)

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Os -fvisibility=hidden")
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,-dead_strip")

add_custom_command(TARGET icmp_implant POST_BUILD
    COMMAND strip -x $<TARGET_FILE:icmp_implant>
)

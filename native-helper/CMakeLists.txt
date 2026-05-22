cmake_minimum_required(VERSION 3.16)
project(icmp_listener_helper C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_executable(icmp_listener_helper src/main.c)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_libraries(icmp_listener_helper PRIVATE pthread)
    target_link_options(icmp_listener_helper PRIVATE -static)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
    # pthread is part of libc on macOS
elseif(WIN32)
    target_link_libraries(icmp_listener_helper PRIVATE ws2_32)
endif()

if(CMAKE_BUILD_TYPE STREQUAL "Release")
    if(NOT WIN32)
        add_custom_command(TARGET icmp_listener_helper POST_BUILD
            COMMAND ${CMAKE_STRIP} $<TARGET_FILE:icmp_listener_helper>
        )
    endif()
endif()

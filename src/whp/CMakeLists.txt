cmake_minimum_required(VERSION 3.15)
project(animus_whp CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# The WHP backend is a user-mode, driverless path and builds only on Windows,
# where winhvplatform.h and WinHvPlatform.lib exist.
if(WIN32)
    add_executable(whpctl
        whpctl_main.cpp
        whp_transport.cpp
        whp_host.cpp
        whp_vcpu.cpp
        syscall_abi.cpp
        syscall_emulator.cpp
        win_proc.cpp
        whp_result.cpp)
    target_include_directories(whpctl PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/..)
    target_link_libraries(whpctl PRIVATE WinHvPlatform)
else()
    message(STATUS "whpctl: the WHP backend is Windows-only; skipping")
endif()

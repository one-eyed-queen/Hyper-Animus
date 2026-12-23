cmake_minimum_required(VERSION 3.15)
project(animus_tests CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

enable_testing()

add_executable(test_bits unit/test_bits.cpp)
add_executable(test_address unit/test_address.cpp)
add_executable(test_syscall_abi
    unit/test_syscall_abi.cpp
    ../src/whp/syscall_abi.cpp
    ../src/whp/syscall_emulator.cpp
    ../src/whp/whp_vcpu.cpp
    ../src/whp/whp_result.cpp)

add_test(NAME bits COMMAND test_bits)
add_test(NAME address COMMAND test_address)
add_test(NAME syscall_abi COMMAND test_syscall_abi)

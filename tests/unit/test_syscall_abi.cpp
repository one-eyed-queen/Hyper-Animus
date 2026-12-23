// SPDX-License-Identifier: MIT
//
// Unit tests for the WHP syscall ABI mapping and entry-instruction decode.
#include "../../src/whp/syscall_abi.hpp"
#include "../../src/whp/syscall_emulator.hpp"
#include "check.hpp"

using namespace animus;
using namespace animus::whp;

int main() {
    u32 a[SYSCALL_MAX_ARGS];

    // Windows x64: rcx -> r10 for arg 1; number always in rax.
    Abi_Arg_Registers(SyscallAbi::WINDOWS_X64, a);
    CHECK(a[0] == 10 && a[1] == 2 && a[2] == 8 && a[3] == 9 && a[4] == 0 && a[5] == 1);
    CHECK(Abi_Number_Register(SyscallAbi::WINDOWS_X64) == 0);

    // Linux x64: rdi, rsi, rdx, r10, r8, r9.
    Abi_Arg_Registers(SyscallAbi::LINUX_X64, a);
    CHECK(a[0] == 7 && a[1] == 6 && a[2] == 2 && a[3] == 10 && a[4] == 8 && a[5] == 9);

    // compat32 classification.
    CHECK(Abi_Is_Compat32(SyscallAbi::WINDOWS_COMPAT32));
    CHECK(Abi_Is_Compat32(SyscallAbi::LINUX_COMPAT32));
    CHECK(!Abi_Is_Compat32(SyscallAbi::WINDOWS_X64));

    // GS-base heuristic.
    CHECK(Abi_Guess(0, 0x7FFF1234ull, true) == SyscallAbi::WINDOWS_X64);
    CHECK(Abi_Guess(0, 0x1000ull, true) == SyscallAbi::LINUX_X64);
    CHECK(Abi_Guess(0, 0, true) == SyscallAbi::UNKNOWN);          // unbooted
    CHECK(Abi_Guess(0, 0x7FFF1234ull, false) == SyscallAbi::UNKNOWN); // not long mode

    // Entry-instruction decode.
    const u8 aSyscall[8]  = { 0x0F, 0x05, 0, 0, 0, 0, 0, 0 };
    const u8 aSysenter[8] = { 0x0F, 0x34, 0, 0, 0, 0, 0, 0 };
    const u8 aInt2e[8]    = { 0xCD, 0x2E, 0, 0, 0, 0, 0, 0 };
    const u8 aStub[8]     = { 0x65, 0x48, 0x8B, 0x04, 0x25, 0x0F, 0x05, 0 };
    const u8 aJunk[8]     = { 0x90, 0x90, 0, 0, 0, 0, 0, 0 };
    CHECK(Syscall_Decode_Entry_Length(aSyscall, 8) == 2);
    CHECK(Syscall_Decode_Entry_Length(aSysenter, 8) == 2);
    CHECK(Syscall_Decode_Entry_Length(aInt2e, 8) == 2);
    CHECK(Syscall_Decode_Entry_Length(aStub, 8) == 7);   // finds the embedded 0F 05
    CHECK(Syscall_Decode_Entry_Length(aJunk, 8) == 0);   // unrecognised -> cannot resume

    REPORT();
}

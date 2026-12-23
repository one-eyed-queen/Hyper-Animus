// SPDX-License-Identifier: MIT
//
// The guest syscall ABI: how a number and its arguments are extracted.
//
// "How do I get the syscall number out of the guest" has four answers depending
// on the guest:
//
//   Windows x64        syscall    number in eax   args r10, rdx, r8, r9, ...
//   Linux x64          syscall    number in rax   args rdi, rsi, rdx, r10, r8, r9
//   Linux ia32 compat  int 0x80   number in eax   args ebx, ecx, edx, esi, edi, ebp
//   Windows ia32       int 0x2e   number in eax   args edx-return, start at ecx
//
// Two rows catch people out:
//   - Windows x64 moves rcx to r10. The ABI reserves rcx for the return address,
//     so argument 1 arrives in r10. Code that reads args from rcx reads the
//     return address.
//   - Windows ia32 and Linux ia32 both use eax for the number but order their
//     arguments differently, so they can't be told apart from register state
//     alone - the choice is made when interception is armed.
//
// Selecting the ABI at arm time rather than guessing per call is what makes this
// tractable. gpr[] is indexed by architectural register number (rax=0, rcx=1,
// rdx=2, rbx=3, rsp=4, rbp=5, rsi=6, rdi=7, r8=8 .. r15=15).
#pragma once

#include "../shared/types.hpp"

namespace animus::whp {

enum class SyscallAbi {
    UNKNOWN = 0,
    WINDOWS_X64,
    LINUX_X64,
    LINUX_COMPAT32,
    WINDOWS_COMPAT32,
};

// Maximum arguments any supported ABI passes.
constexpr u32 SYSCALL_MAX_ARGS = 6;

// The architectural register index holding the syscall number (rax/eax for
// every supported ABI; the low half is what is read).
constexpr u32 ABI_RETURN_REGISTER = 0;

u32 Abi_Number_Register(SyscallAbi eAbi);

// Fill out[] with the six argument register indices, in argument order.
void Abi_Arg_Registers(SyscallAbi eAbi, u32 auOut[SYSCALL_MAX_ARGS]);

// True if this ABI's entry uses the 32-bit compat register width.
bool Abi_Is_Compat32(SyscallAbi eAbi);

// Guess the ABI from the guest's state at interception time. A heuristic: it
// keys on the GS base, which is stable for the life of a booted guest but wrong
// for an unbooted one or a guest that moves its own GS - hence Syscall_Init
// takes the ABI explicitly and this is only the convenience default.
SyscallAbi Abi_Guess(u64 u64Lstar, u64 u64GsBase, bool bLongMode);

const char* Abi_Name(SyscallAbi eAbi);

} // namespace animus::whp

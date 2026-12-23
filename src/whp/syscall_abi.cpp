// SPDX-License-Identifier: MIT
#include "syscall_abi.hpp"

namespace animus::whp {

u32 Abi_Number_Register(SyscallAbi eAbi) {
    // rax/eax for every supported ABI. Windows x64 leaves the upper 32 bits
    // clear so the number is naturally zero-extended out of eax.
    (void)eAbi;
    return 0;
}

void Abi_Arg_Registers(SyscallAbi eAbi, u32 auOut[SYSCALL_MAX_ARGS]) {
    switch (eAbi) {
    case SyscallAbi::WINDOWS_X64:
        // rcx is clobbered with the return address, so argument 1 is in r10.
        auOut[0] = 10; auOut[1] = 2; auOut[2] = 8; auOut[3] = 9;
        auOut[4] = 0;  auOut[5] = 1;
        break;

    case SyscallAbi::LINUX_X64:
        auOut[0] = 7; auOut[1] = 6; auOut[2] = 2; auOut[3] = 10; auOut[4] = 8; auOut[5] = 9;
        break;

    case SyscallAbi::LINUX_COMPAT32:
        // int 0x80: ebx, ecx, edx, esi, edi, ebp.
        auOut[0] = 3; auOut[1] = 1; auOut[2] = 2; auOut[3] = 6; auOut[4] = 7; auOut[5] = 5;
        break;

    case SyscallAbi::WINDOWS_COMPAT32:
        // int 0x2e: edx holds the return address, so arguments start at ecx.
        auOut[0] = 1; auOut[1] = 0; auOut[2] = 3; auOut[3] = 7; auOut[4] = 6; auOut[5] = 5;
        break;

    case SyscallAbi::UNKNOWN:
    default:
        for (u32 i = 0; i < SYSCALL_MAX_ARGS; ++i) {
            auOut[i] = i;
        }
        break;
    }
}

bool Abi_Is_Compat32(SyscallAbi eAbi) {
    return eAbi == SyscallAbi::LINUX_COMPAT32 || eAbi == SyscallAbi::WINDOWS_COMPAT32;
}

SyscallAbi Abi_Guess(u64 u64Lstar, u64 u64GsBase, bool bLongMode) {
    // The GS base heuristic. Both kernels point GS at a per-thread structure at
    // characteristic addresses; every Windows one is above 0x7FFF0000 on 64-bit,
    // every Linux one below. The gap is enormous, so the exact boundary is not
    // load-bearing - what matters is that the two sides are far apart. Wrong for
    // an unbooted guest or one that moves its GS, both handled by the caller
    // passing the ABI explicitly.
    (void)u64Lstar;

    if (!bLongMode) {
        return SyscallAbi::UNKNOWN;  // 32-bit needs the segment registers too
    }
    if (u64GsBase == 0) {
        return SyscallAbi::UNKNOWN;  // unbooted
    }
    if (u64GsBase >= 0x7FFF0000ull) {
        return SyscallAbi::WINDOWS_X64;
    }
    return SyscallAbi::LINUX_X64;
}

const char* Abi_Name(SyscallAbi eAbi) {
    switch (eAbi) {
    case SyscallAbi::WINDOWS_X64:      return "windows-x64";
    case SyscallAbi::LINUX_X64:        return "linux-x64";
    case SyscallAbi::LINUX_COMPAT32:   return "linux-compat32";
    case SyscallAbi::WINDOWS_COMPAT32: return "windows-compat32";
    case SyscallAbi::UNKNOWN:
    default:                           return "unknown";
    }
}

} // namespace animus::whp

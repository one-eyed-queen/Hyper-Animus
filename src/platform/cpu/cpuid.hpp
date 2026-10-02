// SPDX-License-Identifier: MIT
//
// CPUID wrapper.
#pragma once

#include <intrin.h>
#include "../../shared/types.hpp"

namespace animus::cpu {

struct CpuidResult {
    u32 u32Eax, u32Ebx, u32Ecx, u32Edx;
};

inline CpuidResult Cpuid(u32 u32Leaf, u32 u32Subleaf = 0) {
    int aRegs[4] = {};
    __cpuidex(aRegs, static_cast<int>(u32Leaf), static_cast<int>(u32Subleaf));
    return {static_cast<u32>(aRegs[0]), static_cast<u32>(aRegs[1]),
            static_cast<u32>(aRegs[2]), static_cast<u32>(aRegs[3])};
}

} // namespace animus::cpu

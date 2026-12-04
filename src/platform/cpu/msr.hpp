// SPDX-License-Identifier: MIT
//
// model-specific register read/write.
#pragma once

#include <intrin.h>
#include "../../shared/types.hpp"

namespace animus::cpu {

inline u64 Read_Msr(u32 u32Msr) { return __readmsr(u32Msr); }
inline void Write_Msr(u32 u32Msr, u64 u64Value) { __writemsr(u32Msr, u64Value); }

} // namespace animus::cpu

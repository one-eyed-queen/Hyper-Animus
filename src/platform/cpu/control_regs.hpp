// SPDX-License-Identifier: MIT
//
// control-register accessors.
#pragma once

#include <intrin.h>
#include "../../shared/types.hpp"

namespace animus::cpu {

inline u64 Read_Cr0() { return __readcr0(); }
inline u64 Read_Cr3() { return __readcr3(); }
inline u64 Read_Cr4() { return __readcr4(); }
inline void Write_Cr0(u64 u64Value) { __writecr0(u64Value); }
inline void Write_Cr4(u64 u64Value) { __writecr4(u64Value); }

} // namespace animus::cpu

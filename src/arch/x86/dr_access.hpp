// SPDX-License-Identifier: MIT
//
// Dynamic-index DR0..DR7 access.
//
// __readdr/__writedr are MSVC intrinsics that require a literal constant
// register number; passing a runtime index is C2841. The VM-exit handlers
// learn the index from the exit qualification at runtime, so they dispatch
// through the switch below. DR4/DR5 are never passed here: both backends
// remap them to DR6/DR7 (or inject #UD when CR4.DE is set) before calling.
#pragma once

#include "../../shared/types.hpp"

namespace animus::x86 {

inline u64 Read_Dr(u32 u32Dr) {
    switch (u32Dr) {
    case 0: return __readdr(0);
    case 1: return __readdr(1);
    case 2: return __readdr(2);
    case 3: return __readdr(3);
    case 6: return __readdr(6);
    case 7: return __readdr(7);
    default: return 0;   // DR4/DR5: aliased by the caller, never reaches here
    }
}

inline void Write_Dr(u32 u32Dr, u64 u64Val) {
    switch (u32Dr) {
    case 0: __writedr(0, u64Val); break;
    case 1: __writedr(1, u64Val); break;
    case 2: __writedr(2, u64Val); break;
    case 3: __writedr(3, u64Val); break;
    case 6: __writedr(6, u64Val); break;
    case 7: __writedr(7, u64Val); break;
    default: break;      // DR4/DR5: aliased by the caller, never reaches here
    }
}

} // namespace animus::x86

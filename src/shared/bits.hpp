// SPDX-License-Identifier: MIT
//
// compile-time bit helpers.
#pragma once

#include "types.hpp"

namespace animus {

constexpr u64 Bit(unsigned uN) { return u64(1) << uN; }

constexpr u64 Bits(u64 u64Value, unsigned uHi, unsigned uLo) {
    const unsigned uWidth = uHi - uLo + 1;
    const u64 u64Mask = (uWidth >= 64) ? ~u64(0) : (Bit(uWidth) - 1);
    return (u64Value >> uLo) & u64Mask;
}

constexpr bool Test_Bit(u64 u64Value, unsigned uN) { return (u64Value >> uN) & 1; }

} // namespace animus

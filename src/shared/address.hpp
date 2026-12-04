// SPDX-License-Identifier: MIT
//
// Address validation utilities.
//
// Canonical virtual address checks and physical address width validation.
// Used by MSR exit handlers to validate address-valued MSR writes.
#pragma once

#include "types.hpp"
#include "../arch/x86/cpuid_defs.hpp"

namespace animus::addr {

// A virtual address is canonical if bits [63:N] are all the same as bit N-1,
// where N is the virtual address width (48 or 57 with LA57).
inline bool Is_Canonical(u64 u64Va, u8 u8VirtBits = 48) {
    const u64 u64SignBit = 1ull << (u8VirtBits - 1);
    const u64 u64Mask    = ~((1ull << u8VirtBits) - 1);
    const u64 u64Upper   = u64Va & u64Mask;
    return u64Upper == 0 || u64Upper == u64Mask;
    (void)u64SignBit;
}

// Validate a physical address against MAXPHYADDR.
inline bool Is_Valid_Physical(u64 u64Pa, u8 u8PhysBits) {
    return (u64Pa >> u8PhysBits) == 0;
}

// Query and cache the address widths once.
struct CachedAddrWidth {
    u8 u8PhysBits = 0;
    u8 u8VirtBits = 0;

    void Init() {
        const auto oW = x86::Query_Addr_Width();
        u8PhysBits = oW.u8PhysBits;
        u8VirtBits = oW.u8VirtBits;
    }

    bool Is_Canonical(u64 u64Va) const {
        return addr::Is_Canonical(u64Va, u8VirtBits);
    }

    bool Is_Valid_Physical(u64 u64Pa) const {
        return addr::Is_Valid_Physical(u64Pa, u8PhysBits);
    }
};

} // namespace animus::addr

// SPDX-License-Identifier: MIT
#include "whp_vcpu.hpp"

#include <cstring>

namespace animus::whp {

bool WhpVcpu::Guest_Read(u64 u64Gpa, void* pDst, u64 u64Len) const {
    if (pGuestBase == nullptr || pDst == nullptr) {
        return false;
    }
    // A read that runs off the end of the mapped window is a bug in the caller,
    // not something to paper over by returning partial data.
    if (u64Gpa > u64GuestSize || u64Len > u64GuestSize - u64Gpa) {
        return false;
    }
    std::memcpy(pDst, pGuestBase + u64Gpa, static_cast<size_t>(u64Len));
    return true;
}

u64 WhpVcpu::Translate(u64 u64Linear) const {
    // Standard x86-64 4-level walk. CR3 and every table entry are guest physical
    // addresses, read through the GPA window. No reserved-bit or access/dirty
    // enforcement: this exists to find the physical page an instruction lives on,
    // not to emulate the MMU's fault behaviour.
    constexpr u64 PRESENT = 1ull << 0;
    constexpr u64 PAGE_SIZE_BIT = 1ull << 7;   // PS: large page at this level
    constexpr u64 ADDR_MASK = 0x000FFFFFFFFFF000ull;

    const u64 u64Pml4Base = u64Cr3 & ADDR_MASK;
    auto Index = [](u64 u64Va, u32 u32Shift) -> u64 {
        return (u64Va >> u32Shift) & 0x1FF;
    };

    u64 u64Entry = 0;

    // PML4
    if (!Guest_Read(u64Pml4Base + Index(u64Linear, 39) * 8, &u64Entry, sizeof(u64Entry))) {
        return INVALID_PHYS_ADDR;
    }
    if (!(u64Entry & PRESENT)) return INVALID_PHYS_ADDR;

    // PDPT
    const u64 u64PdptBase = u64Entry & ADDR_MASK;
    if (!Guest_Read(u64PdptBase + Index(u64Linear, 30) * 8, &u64Entry, sizeof(u64Entry))) {
        return INVALID_PHYS_ADDR;
    }
    if (!(u64Entry & PRESENT)) return INVALID_PHYS_ADDR;
    if (u64Entry & PAGE_SIZE_BIT) {  // 1 GiB page
        return (u64Entry & 0x000FFFFFC0000000ull) | (u64Linear & 0x3FFFFFFFull);
    }

    // PD
    const u64 u64PdBase = u64Entry & ADDR_MASK;
    if (!Guest_Read(u64PdBase + Index(u64Linear, 21) * 8, &u64Entry, sizeof(u64Entry))) {
        return INVALID_PHYS_ADDR;
    }
    if (!(u64Entry & PRESENT)) return INVALID_PHYS_ADDR;
    if (u64Entry & PAGE_SIZE_BIT) {  // 2 MiB page
        return (u64Entry & 0x000FFFFFFFE00000ull) | (u64Linear & 0x1FFFFFull);
    }

    // PT
    const u64 u64PtBase = u64Entry & ADDR_MASK;
    if (!Guest_Read(u64PtBase + Index(u64Linear, 12) * 8, &u64Entry, sizeof(u64Entry))) {
        return INVALID_PHYS_ADDR;
    }
    if (!(u64Entry & PRESENT)) return INVALID_PHYS_ADDR;

    return (u64Entry & ADDR_MASK) | (u64Linear & 0xFFFull);
}

} // namespace animus::whp

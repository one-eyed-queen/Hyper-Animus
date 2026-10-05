// SPDX-License-Identifier: MIT
//
// Guest VA translate + read.
//
// walks the guest 4-level page tables with host-side physical reads
// (MmMapIoSpace), never by loading the guest CR3 on the host. everything
// is physical-address mediated: translate to a GPA here, then
// Read_Physical/Write_Physical it. MmMapIoSpace is fine up to
// DISPATCH_LEVEL, but it's a page-table edit + TLB flush each call so it's
// slow next to the rest of an exit, and it assumes the target page is
// locked/non-paged. Read_Physical_Safe (memory_mapper.hpp) is the same
// function under a name that just documents a DISPATCH_LEVEL caller - pass
// it from the exit path for readability, it doesn't behave differently.
//
// only 4-level paging (CR4.LA57=0). a real 5-level address can't be
// canonical under a 48-bit check, so Translate_Gva rejects it outright
// instead of misreading it - clean fail, not a wrong answer.
#pragma once

#include <ntddk.h>
#include "../../shared/types.hpp"
#include "memory_mapper.hpp"

namespace animus::mem {

struct GvaTranslation {
    Paddr paPhys;
    bool  bValid;
    bool  bLargePage;
    bool  bNoExecute;   // NX bit (63) of the leaf PTE/PDE/PDPTE
    u32   u32PageSize;
};

using PhysReadFn = bool (*)(Paddr, void*, SIZE_T);

// pfnRead defaults to Read_Physical (MmMapIoSpace-based, DISPATCH_LEVEL-
// safe but not cheap). Pass Read_Physical_Safe explicitly from a VM-exit
// handler purely to document that call site's IRQL intent - see
// Read_Physical_Safe's comment in memory_mapper.hpp; it is not a faster
// or otherwise different implementation.
inline GvaTranslation Translate_Gva(u64 u64Cr3, u64 u64Va,
                                     PhysReadFn pfnRead = Read_Physical) {
    GvaTranslation r = {};

    // Canonical-address check (sign-extension of bit 47) - also the only
    // thing standing between this 4-level walker and silently misreading
    // a 5-level/LA57 address (see file header). A non-canonical VA is
    // never a reason to fault the guest; it is simply not a valid input.
    const u64 u64Top17 = u64Va >> 47;
    if (u64Top17 != 0 && u64Top17 != 0x1FFFFull)
        return r;

    const u64 u64Pml4Base = u64Cr3 & ~0xFFFull;
    const u32 u32Pml4Idx  = (u64Va >> 39) & 0x1FF;
    const u32 u32PdptIdx  = (u64Va >> 30) & 0x1FF;
    const u32 u32PdIdx    = (u64Va >> 21) & 0x1FF;
    const u32 u32PtIdx    = (u64Va >> 12) & 0x1FF;

    u64 u64Entry = 0;

    // PML4
    if (!pfnRead(u64Pml4Base + u32Pml4Idx * 8, &u64Entry, 8))
        return r;
    if (!(u64Entry & 1)) return r;

    // PDPT
    const u64 u64PdptBase = u64Entry & 0x000FFFFFFFFFF000ull;
    if (!pfnRead(u64PdptBase + u32PdptIdx * 8, &u64Entry, 8))
        return r;
    if (!(u64Entry & 1)) return r;
    if (u64Entry & (1ull << 7)) {
        // 1 GB page
        r.paPhys     = (u64Entry & 0x000FFFFFC0000000ull) | (u64Va & 0x3FFFFFFFull);
        r.bValid     = true;
        r.bLargePage = true;
        r.bNoExecute = !!(u64Entry & (1ull << 63));
        r.u32PageSize = 1u << 30;
        return r;
    }

    // PD
    const u64 u64PdBase = u64Entry & 0x000FFFFFFFFFF000ull;
    if (!pfnRead(u64PdBase + u32PdIdx * 8, &u64Entry, 8))
        return r;
    if (!(u64Entry & 1)) return r;
    if (u64Entry & (1ull << 7)) {
        // 2 MB page
        r.paPhys     = (u64Entry & 0x000FFFFFFFE00000ull) | (u64Va & 0x1FFFFFull);
        r.bValid     = true;
        r.bLargePage = true;
        r.bNoExecute = !!(u64Entry & (1ull << 63));
        r.u32PageSize = 1u << 21;
        return r;
    }

    // PT
    const u64 u64PtBase = u64Entry & 0x000FFFFFFFFFF000ull;
    if (!pfnRead(u64PtBase + u32PtIdx * 8, &u64Entry, 8))
        return r;
    if (!(u64Entry & 1)) return r;

    r.paPhys     = (u64Entry & 0x000FFFFFFFFFF000ull) | (u64Va & 0xFFFull);
    r.bValid     = true;
    r.bLargePage = false;
    r.bNoExecute = !!(u64Entry & (1ull << 63));
    r.u32PageSize = 4096;
    return r;
}

// DISPATCH_LEVEL-safe peek at up to 15 bytes (the architectural maximum
// x86 instruction length) of guest code - the primitive the syscall-hook
// #UD handler uses to confirm a trapped exception is really a SYSCALL
// opcode before emulating it, from inside the VM-exit handler itself.
inline bool Peek_Guest_Opcode(u64 u64Cr3, u64 u64Va, u8* pOut, u32 u32Size) {
    if (!pOut || u32Size == 0 || u32Size > 15)
        return false;

    u32 u32Done = 0;
    while (u32Done < u32Size) {
        const u64 u64CurVa = u64Va + u32Done;
        const GvaTranslation t = Translate_Gva(u64Cr3, u64CurVa, Read_Physical_Safe);
        if (!t.bValid) return false;

        const u32 u32PageOff = static_cast<u32>(t.paPhys & 0xFFF);
        const u32 u32Avail   = 4096 - u32PageOff;
        const u32 u32Chunk   = (u32Size - u32Done < u32Avail) ? (u32Size - u32Done) : u32Avail;

        if (!Read_Physical_Safe(t.paPhys, pOut + u32Done, u32Chunk))
            return false;

        u32Done += u32Chunk;
    }
    return true;
}

inline bool Read_Guest_Virtual(u64 u64Cr3, u64 u64Va, void* pDst, u32 u32Size) {
    if (!pDst || u32Size == 0 || u32Size > 4096)
        return false;

    u32 u32Done = 0;
    while (u32Done < u32Size) {
        const u64 u64CurVa = u64Va + u32Done;
        const GvaTranslation t = Translate_Gva(u64Cr3, u64CurVa);
        if (!t.bValid) return false;

        const u32 u32PageOff  = static_cast<u32>(t.paPhys & 0xFFF);
        const u32 u32Avail    = 4096 - u32PageOff;
        const u32 u32Chunk    = (u32Size - u32Done < u32Avail) ? (u32Size - u32Done) : u32Avail;

        if (!Read_Physical(t.paPhys, static_cast<u8*>(pDst) + u32Done, u32Chunk))
            return false;

        u32Done += u32Chunk;
    }
    return true;
}

inline bool Write_Guest_Virtual(u64 u64Cr3, u64 u64Va, const void* pSrc, u32 u32Size) {
    if (!pSrc || u32Size == 0 || u32Size > 4096)
        return false;

    u32 u32Done = 0;
    while (u32Done < u32Size) {
        const u64 u64CurVa = u64Va + u32Done;
        const GvaTranslation t = Translate_Gva(u64Cr3, u64CurVa);
        if (!t.bValid) return false;

        const u32 u32PageOff  = static_cast<u32>(t.paPhys & 0xFFF);
        const u32 u32Avail    = 4096 - u32PageOff;
        const u32 u32Chunk    = (u32Size - u32Done < u32Avail) ? (u32Size - u32Done) : u32Avail;

        if (!Write_Physical(t.paPhys, static_cast<const u8*>(pSrc) + u32Done, u32Chunk))
            return false;

        u32Done += u32Chunk;
    }
    return true;
}

} // namespace animus::mem
